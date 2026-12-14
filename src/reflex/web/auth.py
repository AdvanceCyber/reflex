"""Operator sessions, CSRF and sign-in (spec 5.9) [REQ-SEC-005, REQ-SEC-006,
REQ-CISO-018, REQ-CISO-019, REQ-CISO-020, REQ-DATA-002].

- Sessions (5.9.2): cookie ``reflex_op_sid`` = ``secrets.token_urlsafe(32)``;
  only ``sha256`` of it is stored. Invalid when revoked, past
  ``absolute_expires_at`` (created + 12 h) or idle more than 30 min; every
  valid request sets ``last_seen_at``. A ``roles_version`` change revokes the
  row and issues a new cookie with the same absolute expiry. Roles are read
  from ``user_roles`` and ``approvers`` on every request, never cached.
- CSRF (5.9.3): the synchroniser token is
  ``b64url(HMAC-SHA256(session_secret, "reflex-csrf-v1|" + raw session ID))``,
  stored as ``sha256``; the sign-in token is bound to the ``reflex_op_login``
  cookie and expires after 600 s.
- Sign-in (5.9.4): per-source throttle outside the loopback class, a dummy
  argon2 verify for unknown, inactive and locked users, the per-username
  lockout (5 failures in 15 min lock 15 min), and the ``next`` redirect rule.
- Startup gateway check (5.9.4 step 2, 1.2): the IPv4 default gateway in
  ``/proc/net/route`` must equal ``REFLEX_OPERATOR_FORWARD_GATEWAY``.

Every database time comparison uses database time (:func:`reflex.services.clock.now_sql`).
"""

from __future__ import annotations

import asyncio
import base64
import collections
import datetime as dt
import hashlib
import hmac
import ipaddress
import logging
import math
import re
import secrets
import socket
import struct
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import psycopg
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from psycopg import sql
from psycopg.rows import dict_row

from reflex import logs
from reflex.cli.commands.user import ARGON2_PARAMS
from reflex.services.clock import now_sql

log = logging.getLogger("reflex.web.auth")

# --------------------------------------------------------------------------
# Fixed values (5.9.2 - 5.9.4)
# --------------------------------------------------------------------------
SESSION_COOKIE: Final = "reflex_op_sid"
LOGIN_COOKIE: Final = "reflex_op_login"
CSRF_FIELD: Final = "csrf_token"
CSRF_HEADER: Final = "x-reflex-csrf"
LOGIN_CSRF_FIELD: Final = "login_csrf"

SESSION_ABSOLUTE: Final = dt.timedelta(hours=12)
SESSION_IDLE_S: Final = 30 * 60
LOGIN_TOKEN_MAX_AGE_S: Final = 600

LOCKOUT_THRESHOLD: Final = 5
LOCKOUT_WINDOW_S: Final = 15 * 60
LOCKOUT_DURATION_S: Final = 15 * 60

SOURCE_FAILURE_LIMIT: Final = 20  # more than 20 failures in the window: 429
SOURCE_WINDOW_S: Final = 15 * 60
_MAX_TRACKED_SOURCES: Final = 4096

USERNAME_MAX: Final = 64
PASSWORD_MAX: Final = 1024
NEXT_MAX: Final = 512
NEXT_RE: Final = re.compile(r"/[^/\\]")
DEFAULT_LANDING: Final = "/pending"
INVALID_NEXT_LANDING: Final = "/"

CSRF_CONTEXT: Final = "reflex-csrf-v1|"
LOGIN_CONTEXT: Final = "reflex-login-v1|"

PROC_NET_ROUTE: Final = Path("/proc/net/route")
_RTF_UP: Final = 0x1
_RTF_GATEWAY: Final = 0x2

_COOKIE_ATTRS: Final = "HttpOnly; Path=/; SameSite=Strict"
_LOGIN_COOKIE_ATTRS: Final = "HttpOnly; Path=/login; SameSite=Strict"


# --------------------------------------------------------------------------
# Tokens and hashes
# --------------------------------------------------------------------------
def b64url(data: bytes) -> str:
    """base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sha256(text: str) -> bytes:
    return hashlib.sha256(text.encode("utf-8")).digest()


def new_session_id() -> str:
    """256 random bits (5.9.2)."""
    return secrets.token_urlsafe(32)


def csrf_token(secret: bytes, raw_session_id: str) -> str:
    """The synchroniser token of one session (5.9.3)."""
    mac = hmac.new(secret, (CSRF_CONTEXT + raw_session_id).encode("utf-8"), hashlib.sha256)
    return b64url(mac.digest())


def csrf_matches(presented: str | None, csrf_hash: bytes) -> bool:
    """``hmac.compare_digest(sha256(presented), session.csrf_hash)``; a missing token fails."""
    if not presented:
        return False
    return hmac.compare_digest(sha256(presented), bytes(csrf_hash))


def _login_mac(secret: bytes, nonce: str, iat: str) -> str:
    msg = (LOGIN_CONTEXT + nonce + "|" + iat).encode("utf-8")
    return b64url(hmac.new(secret, msg, hashlib.sha256).digest())


def new_login_token(secret: bytes, *, now: float | None = None) -> tuple[str, str]:
    """``(cookie value n, form value n.iat.mac)`` for ``GET /login`` (5.9.3, A-24)."""
    nonce = secrets.token_urlsafe(16)
    iat = str(int(time.time() if now is None else now))
    return nonce, f"{nonce}.{iat}.{_login_mac(secret, nonce, iat)}"


def login_token_valid(secret: bytes, cookie: str | None, token: str | None, *,
                      now: float | None = None) -> bool:
    """Cookie present, equal ``n``, valid HMAC and ``time.time() - iat <= 600``."""
    if not cookie or not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    nonce, iat, mac = parts
    if not iat.isascii() or not iat.isdigit() or len(iat) > 12:
        return False
    if not hmac.compare_digest(nonce.encode("utf-8"), cookie.encode("utf-8")):
        return False
    if not hmac.compare_digest(mac.encode("utf-8"), _login_mac(secret, nonce, iat).encode()):
        return False
    current = time.time() if now is None else now
    return current - int(iat) <= LOGIN_TOKEN_MAX_AGE_S


def safe_next(value: str | None) -> str | None:
    """``value`` when it is a same-site path (``^/[^/\\\\]``, at most 512 characters)."""
    if value is None or len(value) > NEXT_MAX or not NEXT_RE.match(value):
        return None
    if any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in value):
        return None
    # The percent-decoded form must pass too, so `/%2f/evil` cannot become `//evil`
    # in a component that decodes before redirecting (QA ADV-WEB-18).
    decoded = urllib.parse.unquote(value)
    if not NEXT_RE.match(decoded) or "\\" in decoded:
        return None
    return value


def landing(next_value: str | None) -> str:
    """5.9.4 step 6: ``next`` if valid, ``/pending`` if absent, ``/`` if present but invalid."""
    if next_value is None:
        return DEFAULT_LANDING
    return safe_next(next_value) or INVALID_NEXT_LANDING


# --------------------------------------------------------------------------
# Cookies (exact attribute spelling, A-31: no Secure, no Domain, no Max-Age)
# --------------------------------------------------------------------------
def session_cookie(raw: str) -> str:
    return f"{SESSION_COOKIE}={raw}; {_COOKIE_ATTRS}"


def clear_session_cookie() -> str:
    return f"{SESSION_COOKIE}=; {_COOKIE_ATTRS}; Max-Age=0"


def login_cookie(nonce: str) -> str:
    return f"{LOGIN_COOKIE}={nonce}; {_LOGIN_COOKIE_ATTRS}"


def clear_login_cookie() -> str:
    return f"{LOGIN_COOKIE}=; {_LOGIN_COOKIE_ATTRS}; Max-Age=0"


# --------------------------------------------------------------------------
# Per-source sign-in throttle (5.9.4 step 2, CISO N-02, A-44)
# --------------------------------------------------------------------------
def parse_peer(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_loopback_class(peer: str,
                      gateway: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """``127.0.0.1``, ``::1`` and the configured forward gateway (1.2)."""
    addr = parse_peer(peer)
    if addr is None:
        return False
    return addr in (ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1"), gateway)


class SourceThrottle:
    """Sliding 15-minute window of sign-in failures per non-loopback peer.

    ``reflex-operator`` runs one uvicorn worker, so this in-process state is
    authoritative (5.9). Loopback-class peers never form a bucket.
    """

    def __init__(self, gateway: ipaddress.IPv4Address | ipaddress.IPv6Address, *,
                 clock: Callable[[], float] = time.monotonic,
                 limit: int = SOURCE_FAILURE_LIMIT, window_s: float = SOURCE_WINDOW_S) -> None:
        self.gateway = gateway
        self.clock = clock
        self.limit = limit
        self.window_s = window_s
        self._lock = threading.Lock()
        self._failures: dict[str, collections.deque[float]] = {}

    def _prune(self, bucket: collections.deque[float], now: float) -> None:
        while bucket and now - bucket[0] >= self.window_s:
            bucket.popleft()

    def retry_after(self, peer: str) -> int | None:
        """Seconds until the oldest failure leaves the window, when the peer is over the limit."""
        if is_loopback_class(peer, self.gateway):
            return None
        now = self.clock()
        with self._lock:
            bucket = self._failures.get(peer)
            if bucket is None:
                return None
            self._prune(bucket, now)
            if len(bucket) < self.limit:
                return None
            return max(1, math.ceil(bucket[0] + self.window_s - now))

    def record_failure(self, peer: str) -> None:
        if is_loopback_class(peer, self.gateway):
            return
        now = self.clock()
        with self._lock:
            bucket = self._failures.setdefault(peer, collections.deque())
            self._prune(bucket, now)
            bucket.append(now)
            if len(self._failures) > _MAX_TRACKED_SOURCES:
                for key in [k for k, b in self._failures.items()
                            if not b or now - b[-1] >= self.window_s]:
                    del self._failures[key]

    def count(self, peer: str) -> int:
        now = self.clock()
        with self._lock:
            bucket = self._failures.get(peer)
            if bucket is None:
                return 0
            self._prune(bucket, now)
            return len(bucket)


# --------------------------------------------------------------------------
# Startup gateway check (5.9.4 step 2)
# --------------------------------------------------------------------------
class GatewayMismatch(Exception):
    """The container's IPv4 default gateway is not ``REFLEX_OPERATOR_FORWARD_GATEWAY``."""


def default_gateway(route_file: Path = PROC_NET_ROUTE) -> ipaddress.IPv4Address | None:
    """The IPv4 default gateway from ``/proc/net/route`` (lowest metric), or ``None``."""
    best: tuple[int, ipaddress.IPv4Address] | None = None
    lines = route_file.read_text(encoding="ascii").splitlines()
    for line in lines[1:]:
        cols = line.split()
        if len(cols) < 8:
            continue
        destination, gateway, flags, metric, mask = cols[1], cols[2], cols[3], cols[6], cols[7]
        try:
            flag_bits = int(flags, 16)
            if int(destination, 16) != 0 or int(mask, 16) != 0:
                continue
            if flag_bits & (_RTF_UP | _RTF_GATEWAY) != (_RTF_UP | _RTF_GATEWAY):
                continue
            addr = ipaddress.IPv4Address(socket.inet_ntoa(struct.pack("<L", int(gateway, 16))))
            rank = int(metric)
        except (ValueError, struct.error, OSError):
            continue
        if best is None or rank < best[0]:
            best = (rank, addr)
    return None if best is None else best[1]


def check_forward_gateway(expected: ipaddress.IPv4Address | ipaddress.IPv6Address,
                          route_file: Path = PROC_NET_ROUTE) -> None:
    """Raise :class:`GatewayMismatch` unless the default gateway equals ``expected``.

    An unreadable route table or no default route also fails closed.
    """
    try:
        actual = default_gateway(route_file)
    except (OSError, UnicodeDecodeError) as exc:
        raise GatewayMismatch(f"cannot read {route_file}: {type(exc).__name__}") from None
    if actual is None or actual != expected:
        raise GatewayMismatch(
            f"default gateway {actual if actual is not None else 'none'} differs from"
            f" REFLEX_OPERATOR_FORWARD_GATEWAY {expected}"
        )


# --------------------------------------------------------------------------
# Sessions (5.9.2) and roles (5.10.1)
# --------------------------------------------------------------------------
@dataclass
class Principal:
    """The signed-in user of one request, with roles read fresh from the database."""

    user_id: str
    username: str
    tenant_id: str
    session_id: str
    csrf_hash: bytes = field(repr=False)
    raw_session: str = field(repr=False)
    operator_tenants: frozenset[str] = frozenset()
    approver_tenants: frozenset[str] = frozenset()
    rotated: bool = False

    @property
    def tenants(self) -> frozenset[str]:
        """Every tenant the user holds a role in (5.10.1, REQ-DATA-002)."""
        return self.operator_tenants | self.approver_tenants

    @property
    def is_operator(self) -> bool:
        return bool(self.operator_tenants)

    def can_view(self, tenant_id: str) -> bool:
        return tenant_id in self.tenants

    def is_approver_of(self, tenant_id: str) -> bool:
        return tenant_id in self.approver_tenants

    def is_operator_of(self, tenant_id: str) -> bool:
        return tenant_id in self.operator_tenants

    def csrf(self, secret: bytes) -> str:
        """The CSRF token to embed in pages rendered for this request."""
        return csrf_token(secret, self.raw_session)


def _sql(text: str, test_mode: bool) -> sql.Composed:
    return sql.SQL(text).format(now=now_sql(test_mode))


_LOAD_SESSION = (
    "SELECT s.id, s.user_id, s.tenant_id, s.csrf_hash, s.roles_version,"
    " s.absolute_expires_at, u.username, u.roles_version AS user_roles_version"
    " FROM reflex.sessions s JOIN reflex.users u ON u.id = s.user_id"
    " WHERE s.session_hash = %(hash)s AND s.revoked_at IS NULL AND u.active"
    " AND {now} <= s.absolute_expires_at"
    " AND {now} - s.last_seen_at <= make_interval(secs => %(idle)s)"
    " FOR UPDATE OF s"
)
_TOUCH_SESSION = "UPDATE reflex.sessions SET last_seen_at = {now} WHERE id = %(id)s"
_REVOKE_SESSION = (
    "UPDATE reflex.sessions SET revoked_at = {now} WHERE id = %(id)s AND revoked_at IS NULL"
)
_REVOKE_BY_HASH = (
    "UPDATE reflex.sessions SET revoked_at = {now}"
    " WHERE session_hash = %(hash)s AND revoked_at IS NULL"
)
_INSERT_SESSION = (
    "INSERT INTO reflex.sessions (tenant_id, user_id, session_hash, csrf_hash, roles_version,"
    " created_at, last_seen_at, absolute_expires_at)"
    " VALUES (%(tenant)s, %(user)s, %(hash)s, %(csrf)s, %(rv)s, {now}, {now},"
    " coalesce(%(abs)s::timestamptz, {now} + make_interval(secs => %(absolute)s)))"
    " RETURNING id"
)
_OPERATOR_TENANTS = (
    "SELECT tenant_id FROM reflex.user_roles WHERE user_id = %s AND role = 'operator'"
)
_APPROVER_TENANTS = "SELECT tenant_id FROM reflex.approvers WHERE user_id = %s AND active"


async def create_session(conn: psycopg.AsyncConnection, secret: bytes, *, user_id: str,
                         tenant_id: str, roles_version: int, test_mode: bool,
                         absolute_expires_at: dt.datetime | None = None) -> tuple[str, str]:
    """Insert a session row; return ``(row id, raw cookie value)``. Caller owns the tx."""
    raw = new_session_id()
    cur = await conn.execute(_sql(_INSERT_SESSION, test_mode), {
        "tenant": tenant_id, "user": user_id, "hash": sha256(raw),
        "csrf": sha256(csrf_token(secret, raw)), "rv": roles_version,
        "abs": absolute_expires_at, "absolute": int(SESSION_ABSOLUTE.total_seconds()),
    })
    row = await cur.fetchone()
    assert row is not None
    return str(row[0]), raw


async def revoke_by_cookie(conn: psycopg.AsyncConnection, raw: str | None, *,
                           test_mode: bool) -> None:
    """Revoke the session a cookie value names, if any (sign-out, sign-in over a session)."""
    if raw:
        await conn.execute(_sql(_REVOKE_BY_HASH, test_mode), {"hash": sha256(raw)})


async def _tenants(conn: psycopg.AsyncConnection, query: str, user_id: str) -> frozenset[str]:
    cur = await conn.execute(query, (user_id,))
    return frozenset(str(r[0]) for r in await cur.fetchall())


async def load_session(conn: psycopg.AsyncConnection, secret: bytes, raw: str | None, *,
                       test_mode: bool) -> Principal | None:
    """Validate a ``reflex_op_sid`` value and return the request's principal (5.9.2).

    Runs its own transaction on ``conn``. On a ``roles_version`` change the old
    row is revoked and a new one is created with the same absolute expiry; the
    returned principal then carries the new raw value (``rotated=True``) and
    the *old* row's ``csrf_hash``, because the token presented with this request
    was bound to the session the browser presented.
    """
    if not raw or len(raw) > 256:
        return None
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_sql(_LOAD_SESSION, test_mode),
                              {"hash": sha256(raw), "idle": SESSION_IDLE_S})
            row = await cur.fetchone()
        if row is None:
            return None
        user_id, tenant_id = str(row["user_id"]), str(row["tenant_id"])
        session_id, current_raw, rotated = str(row["id"]), raw, False
        if row["roles_version"] != row["user_roles_version"]:
            await conn.execute(_sql(_REVOKE_SESSION, test_mode), {"id": row["id"]})
            session_id, current_raw = await create_session(
                conn, secret, user_id=user_id, tenant_id=tenant_id,
                roles_version=row["user_roles_version"], test_mode=test_mode,
                absolute_expires_at=row["absolute_expires_at"])
            rotated = True
            logs.log_event(log, "session_rotated", user_id=user_id)
        else:
            await conn.execute(_sql(_TOUCH_SESSION, test_mode), {"id": row["id"]})
        operator = await _tenants(conn, _OPERATOR_TENANTS, user_id)
        approver = await _tenants(conn, _APPROVER_TENANTS, user_id)
    return Principal(user_id=user_id, username=row["username"], tenant_id=tenant_id,
                     session_id=session_id, csrf_hash=bytes(row["csrf_hash"]),
                     raw_session=current_raw, operator_tenants=operator,
                     approver_tenants=approver, rotated=rotated)


async def sign_out(conn: psycopg.AsyncConnection, principal: Principal, *,
                   test_mode: bool) -> None:
    """``revoked_at = now()`` on the request's session (5.9.2)."""
    async with conn.transaction():
        await conn.execute(_sql(_REVOKE_SESSION, test_mode), {"id": principal.session_id})


# --------------------------------------------------------------------------
# Sign-in (5.9.4 steps 3 to 6)
# --------------------------------------------------------------------------
class Verifier:
    """argon2id verification with the 5.9.4 parameters and a startup dummy hash."""

    def __init__(self, hasher: PasswordHasher | None = None) -> None:
        self.hasher = hasher or PasswordHasher(**ARGON2_PARAMS)
        self.dummy_hash = self.hasher.hash(secrets.token_urlsafe(32))
        self.dummy_verifies = 0
        self._lock = threading.Lock()

    def _verify(self, encoded: str, password: str) -> bool:
        try:
            return self.hasher.verify(encoded, password)
        except (VerificationError, InvalidHashError):
            return False

    async def verify(self, encoded: str, password: str) -> bool:
        return await asyncio.to_thread(self._verify, encoded, password)

    async def verify_dummy(self, password: str) -> None:
        with self._lock:
            self.dummy_verifies += 1
        await asyncio.to_thread(self._verify, self.dummy_hash, password)

    def needs_rehash(self, encoded: str) -> bool:
        try:
            return self.hasher.check_needs_rehash(encoded)
        except InvalidHashError:
            return False

    def hash(self, password: str) -> str:
        return self.hasher.hash(password)


@dataclass(frozen=True)
class SignInResult:
    """``ok`` with the new raw session, or a failure (always the same 401 response)."""

    ok: bool
    raw_session: str | None = field(default=None, repr=False)
    user_id: str | None = None
    reason: str = ""


_LOOKUP_USER = (
    "SELECT id, tenant_id, password_hash, active, roles_version,"
    " (locked_until IS NOT NULL AND locked_until > {now}) AS locked"
    " FROM reflex.users WHERE username = %(username)s"
)
_LOCK_USER = (
    "SELECT id, tenant_id, password_hash, active, roles_version, failed_login_count,"
    " (locked_until IS NOT NULL AND locked_until > {now}) AS locked,"
    " (failed_window_started_at IS NULL OR failed_window_started_at"
    "  < {now} - make_interval(secs => %(window)s)) AS window_expired"
    " FROM reflex.users WHERE id = %(id)s FOR UPDATE"
)
_FAIL_NEW_WINDOW = (
    "UPDATE reflex.users SET failed_window_started_at = {now}, failed_login_count = 1,"
    " updated_at = now() WHERE id = %(id)s"
)
_FAIL_INCREMENT = (
    "UPDATE reflex.users SET failed_login_count = failed_login_count + 1,"
    " locked_until = CASE WHEN failed_login_count + 1 >= %(threshold)s"
    "   THEN {now} + make_interval(secs => %(duration)s) ELSE locked_until END,"
    " updated_at = now() WHERE id = %(id)s RETURNING failed_login_count, locked_until"
)
_SUCCESS_RESET = (
    "UPDATE reflex.users SET failed_login_count = 0, failed_window_started_at = NULL,"
    " locked_until = NULL, updated_at = now() WHERE id = %(id)s"
)
_REHASH = "UPDATE reflex.users SET password_hash = %(hash)s, updated_at = now() WHERE id = %(id)s"


async def _record_failure(conn: psycopg.AsyncConnection, user_id: Any, *,
                          test_mode: bool) -> None:
    """Step 5: open a new 15-minute window or count one more failure; lock at 5."""
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_sql(_LOCK_USER, test_mode),
                              {"id": user_id, "window": LOCKOUT_WINDOW_S})
            row = await cur.fetchone()
        if row is None:
            return
        params = {"id": user_id, "threshold": LOCKOUT_THRESHOLD,
                  "duration": LOCKOUT_DURATION_S}
        if row["window_expired"]:
            await conn.execute(_sql(_FAIL_NEW_WINDOW, test_mode), params)
            return
        cur2 = await conn.execute(_sql(_FAIL_INCREMENT, test_mode), params)
        updated = await cur2.fetchone()
        if updated is not None and updated[0] >= LOCKOUT_THRESHOLD:
            logs.log_event(log, "user_locked", logging.WARNING, user_id=str(user_id))


async def sign_in(conn: psycopg.AsyncConnection, verifier: Verifier, secret: bytes, *,
                  username: str, password: str, previous_cookie: str | None,
                  test_mode: bool) -> SignInResult:
    """Steps 3 to 6 of 5.9.4 (the caller did the token check and the source limit)."""
    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_sql(_LOOKUP_USER, test_mode), {"username": username})
            user = await cur.fetchone()
    if user is None or not user["active"] or user["locked"]:
        await verifier.verify_dummy(password)
        reason = "unknown_user" if user is None else (
            "inactive" if not user["active"] else "locked")
        return SignInResult(ok=False, reason=reason,
                            user_id=None if user is None else str(user["id"]))
    if not await verifier.verify(user["password_hash"], password):
        await _record_failure(conn, user["id"], test_mode=test_mode)
        return SignInResult(ok=False, reason="bad_password", user_id=str(user["id"]))

    async with conn.transaction():
        async with conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(_sql(_LOCK_USER, test_mode),
                              {"id": user["id"], "window": LOCKOUT_WINDOW_S})
            row = await cur.fetchone()
        # Re-checked under the row lock: a lock or deactivation that raced the verify wins.
        if row is None or not row["active"] or row["locked"]:
            return SignInResult(ok=False, reason="locked", user_id=str(user["id"]))
        if row["password_hash"] != user["password_hash"]:
            return SignInResult(ok=False, reason="password_changed", user_id=str(user["id"]))
        await conn.execute(_SUCCESS_RESET, {"id": row["id"]})
        if verifier.needs_rehash(row["password_hash"]):
            new_hash = await asyncio.to_thread(verifier.hash, password)
            await conn.execute(_REHASH, {"hash": new_hash, "id": row["id"]})
        await revoke_by_cookie(conn, previous_cookie, test_mode=test_mode)
        _sid, raw = await create_session(conn, secret, user_id=str(row["id"]),
                                         tenant_id=str(row["tenant_id"]),
                                         roles_version=row["roles_version"],
                                         test_mode=test_mode)
    return SignInResult(ok=True, raw_session=raw, user_id=str(row["id"]))

