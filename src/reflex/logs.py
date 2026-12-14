"""Logging: JSON lines, secret redaction, auth-failure sampling (spec 10.4, 12.1, 5.1).

Every Reflex process calls :func:`configure` once at startup. It installs one
stdout handler on the root logger carrying :class:`RedactingFilter` (10.4) and
:class:`JsonFormatter` (12.1). The filter is attached to the handler as well
as to the root logger: a filter on a logger only sees records logged on that
logger itself, while the handler sees the records of every logger that
propagates to the root, so that is where it must sit to cover them all.

The filter rewrites the message (with its arguments rendered in), the
exception text, the stack text and every extra attribute before any output.
Besides the fixed patterns of 10.4 it masks every secret value that
:mod:`reflex.secretfiles` and :mod:`reflex.config` loaded, verbatim.

[REQ-SEC-009, REQ-CISO-013, REQ-OPS-003, REQ-CISO-018]
"""

from __future__ import annotations

import contextlib
import contextvars
import datetime as dt
import json
import logging
import re
import sys
import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any, Final, TextIO

# --------------------------------------------------------------------------
# Redaction (spec 10.4)
# --------------------------------------------------------------------------
# (pattern, replacement), in the order of the spec table.
REDACTION_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"bot[0-9]+:[A-Za-z0-9_-]{30,}"), "bot<redacted>"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{16,}"), "Bearer <redacted>"),
    (
        re.compile(r"v1;active=k[0-9]{1,4}(;k[0-9]{1,4}=[A-Za-z0-9_-]{43,86})+"),
        "<keyring redacted>",
    ),
    (re.compile(r"(?i)(key|secret|password|token)=[^\s&\"]{8,}"), r"\1=<redacted>"),
    (re.compile(r"v1=[0-9a-f]{64}"), "v1=<redacted>"),
)
REDACTED: Final = "<redacted>"
# Values shorter than this are not registered for verbatim masking: masking
# every occurrence of a very short string would shred unrelated log text, and
# no Reflex secret is that short (keys are at least 43 characters, 5.3.1).
MIN_REGISTERED_SECRET_LEN: Final = 8

_secret_lock = threading.Lock()
_secret_values: set[str] = set()
_secret_pattern: re.Pattern[str] | None = None


def register_secret_value(value: str) -> None:
    """Mask ``value`` verbatim in every later log record (no-op for short values)."""
    global _secret_pattern
    if not isinstance(value, str) or len(value) < MIN_REGISTERED_SECRET_LEN:
        return
    with _secret_lock:
        if value in _secret_values:
            return
        _secret_values.add(value)
        # Longest first, so a value that contains another is masked whole.
        ordered = sorted(_secret_values, key=len, reverse=True)
        _secret_pattern = re.compile("|".join(re.escape(v) for v in ordered))


def clear_registered_secrets() -> None:
    """Forget every registered value (tests only; a process never unloads secrets)."""
    global _secret_pattern
    with _secret_lock:
        _secret_values.clear()
        _secret_pattern = None


def redact(text: str) -> str:
    """Return ``text`` with registered secret values and the 10.4 patterns masked."""
    pattern = _secret_pattern
    if pattern is not None:
        text = pattern.sub(REDACTED, text)
    for regex, replacement in REDACTION_PATTERNS:
        text = regex.sub(replacement, text)
    return text


# Attributes every LogRecord has; anything else on a record is an "extra" field.
_STANDARD_ATTRS: Final = frozenset(
    vars(logging.LogRecord("x", logging.INFO, "x", 0, "x", None, None))
) | {"message", "asctime", "taskName"}
_MARK: Final = "_reflex_redacted"
_SCALARS: Final = (str, int, float, bool, type(None))


def _safe_message(record: logging.LogRecord) -> str:
    try:
        return record.getMessage()
    except Exception:  # a bad format string must not lose the line
        return f"{record.msg!s} {record.args!r}"


class RedactingFilter(logging.Filter):
    """Rewrite a record so that no secret reaches any handler (spec 10.4).

    Message and arguments are rendered together and redacted (``args`` is then
    cleared, so no handler can re-render an unredacted argument). A live
    exception is rendered to ``exc_text``, redacted, and ``exc_info`` dropped,
    so no formatter can render the raw traceback again. ``stack_info`` and every
    extra attribute are redacted; non-scalar extras become redacted strings.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(record, _MARK, False):
            return True
        record.msg = redact(_safe_message(record))
        record.args = None
        if record.exc_info:
            if not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            record.exc_info = None
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        for name, value in list(vars(record).items()):
            if name in _STANDARD_ATTRS or name.startswith("_"):
                continue
            if isinstance(value, str):
                setattr(record, name, redact(value))
            elif not isinstance(value, _SCALARS):
                setattr(record, name, redact(str(value)))
        setattr(record, _MARK, True)
        return True


# --------------------------------------------------------------------------
# Context: request_id and the run/incident/tenant fields (spec 12.1)
# --------------------------------------------------------------------------
CONTEXT_FIELDS: Final = ("request_id", "tenant", "incident_id", "run_id")
_context: contextvars.ContextVar[Mapping[str, str] | None] = contextvars.ContextVar(
    "reflex_log_context", default=None
)
# Lines logged outside any request or task (startup, shutdown) carry the
# process's own task ID, so every line has a request_id (AT-027).
_process_request_id = f"task:main:{uuid.uuid4()}"


def task_request_id(name: str) -> str:
    """A worker-task request ID, ``task:<name>:<uuid4>`` (12.1)."""
    return f"task:{name}:{uuid.uuid4()}"


@contextlib.contextmanager
def bind(**fields: str | None) -> Iterator[None]:
    """Add ``request_id``, ``tenant``, ``incident_id`` or ``run_id`` to lines logged inside."""
    unknown = set(fields) - set(CONTEXT_FIELDS)
    if unknown:
        raise ValueError(f"unknown log context field(s): {sorted(unknown)}")
    merged = dict(_context.get() or {})
    merged.update({k: str(v) for k, v in fields.items() if v is not None})
    token = _context.set(merged)
    try:
        yield
    finally:
        _context.reset(token)


@contextlib.contextmanager
def task(name: str) -> Iterator[str]:
    """Run a worker task iteration under a fresh ``task:<name>:<uuid4>`` request ID."""
    request_id = task_request_id(name)
    with bind(request_id=request_id):
        yield request_id


def current_context() -> dict[str, str]:
    """The bound context fields, with the process request ID as fallback."""
    ctx = dict(_context.get() or {})
    ctx.setdefault("request_id", _process_request_id)
    return ctx


# --------------------------------------------------------------------------
# JSON formatter (spec 12.1)
# --------------------------------------------------------------------------
EVENT_RE: Final = re.compile(r"[a-z][a-z0-9_]{0,63}")
DEFAULT_EVENT: Final = "log"  # lines from third-party loggers that name no event


class JsonFormatter(logging.Formatter):
    """One JSON object per line: ts, level, logger, event, request_id, msg, extras.

    ``ts`` is UTC with microseconds. ``tenant``, ``incident_id`` and ``run_id``
    appear when bound or passed. Extra fields are scalar; anything else is
    rendered as a string. If a record reaches this formatter without having
    passed :class:`RedactingFilter` (a handler added without it), the formatter
    applies the filter itself first, so redaction always precedes output.
    """

    _filter = RedactingFilter()

    def format(self, record: logging.LogRecord) -> str:
        if not getattr(record, _MARK, False):
            self._filter.filter(record)
        ts = dt.datetime.fromtimestamp(record.created, tz=dt.UTC)
        line: dict[str, Any] = {
            "ts": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "level": record.levelname,
            "logger": record.name,
        }
        event = getattr(record, "event", None)
        line["event"] = event if isinstance(event, str) and EVENT_RE.fullmatch(event) else (
            DEFAULT_EVENT
        )
        ctx = current_context()
        for name in CONTEXT_FIELDS:
            value = getattr(record, name, None)
            if value is None:
                value = ctx.get(name)
            if value is not None:
                line[name] = value if isinstance(value, _SCALARS) else str(value)
        line["msg"] = record.getMessage()
        for name, value in vars(record).items():
            if name in _STANDARD_ATTRS or name.startswith("_") or name in line:
                continue
            if name == "event":
                continue
            line[name] = value if isinstance(value, _SCALARS) else str(value)
        if record.exc_text:
            line["exc"] = record.exc_text
        if record.stack_info:
            line["stack"] = record.stack_info
        return json.dumps(line, ensure_ascii=False, separators=(",", ":"), default=str)


# --------------------------------------------------------------------------
# Event helper
# --------------------------------------------------------------------------
_RESERVED_FIELDS: Final = _STANDARD_ATTRS | {"event"}


def log_event(
    logger: logging.Logger, event: str, level: int = logging.INFO, **fields: Any
) -> None:
    """Log one line with the fixed snake_case ``event`` name and scalar ``fields``."""
    if not EVENT_RE.fullmatch(event):
        raise ValueError(f"event name must be snake_case: {event!r}")
    clash = set(fields) & _RESERVED_FIELDS
    if clash:
        raise ValueError(f"log field name(s) reserved by logging: {sorted(clash)}")
    if not logger.isEnabledFor(level):
        return
    message = event
    if fields:
        message += " " + " ".join(f"{k}={v}" for k, v in fields.items())
    logger.log(level, "%s", message, extra={"event": event, **fields})


# --------------------------------------------------------------------------
# configure() (every process)
# --------------------------------------------------------------------------
QUIET_LOGGERS: Final = ("httpx", "httpcore")  # WARNING: their request lines carry URLs (6.1)
_UVICORN_LOGGERS: Final = ("uvicorn", "uvicorn.error", "uvicorn.access")
_HANDLER_NAME: Final = "reflex-json-stdout"


def configure(
    service: str, level: int | str = logging.INFO, stream: TextIO | None = None
) -> logging.Handler:
    """Install the JSON, redacting stdout handler on the root logger; idempotent.

    ``service`` names the process task ID used on lines outside any request or
    task (``task:<service>:<uuid4>``). Existing root handlers are removed, and
    uvicorn's own handlers are removed so its lines propagate through this one.
    """
    global _process_request_id
    if not EVENT_RE.fullmatch(service.replace("-", "_")):
        raise ValueError(f"service name must be simple: {service!r}")
    _process_request_id = task_request_id(service)
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    for flt in list(root.filters):
        if isinstance(flt, RedactingFilter):
            root.removeFilter(flt)
    redacting = RedactingFilter()
    handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    handler.set_name(_HANDLER_NAME)
    handler.addFilter(redacting)
    handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.addFilter(redacting)
    root.setLevel(level)
    for name in QUIET_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    for name in _UVICORN_LOGGERS:
        lg = logging.getLogger(name)
        for h in list(lg.handlers):
            lg.removeHandler(h)
        lg.propagate = True
    logging.captureWarnings(True)
    return handler


# --------------------------------------------------------------------------
# Auth-failure sampler (spec 5.1, 5.3.4, 5.5.5) [REQ-CISO-018]
# --------------------------------------------------------------------------
AUTH_LOG_LIMIT_PER_PEER: Final = 10  # sampled lines per peer per window
AUTH_LOG_WINDOW_S: Final = 60.0
AUTH_SUMMARY_INTERVAL_S: Final = 60.0
_MAX_TRACKED_PEERS: Final = 4096


class AuthFailureSampler:
    """Sampled ``auth_failure`` lines, counters and the 60 s summary line.

    Every failure increments ``auth_failures{route,reason}``; at most 10 lines
    per peer per 60 s window are logged. Successful verifications record the
    key ID used (``auth_kid_used{channel,kid}``, 5.3.4). :meth:`maybe_summarize`
    logs ``auth_failure_summary`` with the counts gathered since the previous
    summary, every 60 s, and only when there is something to report. The
    cumulative counters stay readable through :meth:`failures` and
    :meth:`kids_used`. Thread-safe; ``now`` is a monotonic clock in seconds.
    """

    def __init__(self, logger: logging.Logger | None = None, *, clock=time.monotonic) -> None:
        self._log = logger or logging.getLogger("reflex.auth")
        self._clock = clock
        self._lock = threading.Lock()
        self._failures: Counter[tuple[str, str]] = Counter()
        self._kids: Counter[tuple[str, str]] = Counter()
        self._pending_failures: Counter[tuple[str, str]] = Counter()
        self._pending_kids: Counter[tuple[str, str]] = Counter()
        self._suppressed = 0
        self._peers: dict[str, tuple[float, int]] = {}
        self._last_summary = clock()

    def record_failure(
        self, route: str, reason: str, peer: str, kid: str | None = None
    ) -> bool:
        """Count one 401/403 and log it unless the peer is over its limit; True if logged."""
        now = self._clock()
        with self._lock:
            self._failures[(route, reason)] += 1
            self._pending_failures[(route, reason)] += 1
            start, count = self._peers.get(peer, (now, 0))
            if now - start >= AUTH_LOG_WINDOW_S:
                start, count = now, 0
            log_it = count < AUTH_LOG_LIMIT_PER_PEER
            if log_it:
                count += 1
            else:
                self._suppressed += 1
            self._peers[peer] = (start, count)
            if len(self._peers) > _MAX_TRACKED_PEERS:
                self._prune(now)
        if log_it:
            log_event(
                self._log, "auth_failure", logging.WARNING,
                route=route, reason=reason, peer=peer, kid=kid or "",
            )
        return log_it

    def record_kid_used(self, channel: str, kid: str) -> None:
        """Count one accepted credential by key ID (rotation evidence, 5.3.4)."""
        with self._lock:
            self._kids[(channel, kid)] += 1
            self._pending_kids[(channel, kid)] += 1

    def failures(self) -> dict[tuple[str, str], int]:
        """Cumulative ``auth_failures{route,reason}``."""
        with self._lock:
            return dict(self._failures)

    def kids_used(self) -> dict[tuple[str, str], int]:
        """Cumulative ``auth_kid_used{channel,kid}``."""
        with self._lock:
            return dict(self._kids)

    def maybe_summarize(self) -> bool:
        """Log ``auth_failure_summary`` if 60 s have passed and counts are non-zero."""
        now = self._clock()
        with self._lock:
            if now - self._last_summary < AUTH_SUMMARY_INTERVAL_S:
                return False
            self._last_summary = now
            self._prune(now)
            if not self._pending_failures and not self._pending_kids:
                return False
            failures = {f"{r}|{s}": n for (r, s), n in sorted(self._pending_failures.items())}
            kids = {f"{c}|{k}": n for (c, k), n in sorted(self._pending_kids.items())}
            suppressed = self._suppressed
            self._pending_failures.clear()
            self._pending_kids.clear()
            self._suppressed = 0
        log_event(
            self._log, "auth_failure_summary", logging.INFO,
            total=sum(failures.values()),
            suppressed=suppressed,
            auth_failures=json.dumps(failures, separators=(",", ":")),
            auth_kid_used=json.dumps(kids, separators=(",", ":")),
            interval_s=int(AUTH_SUMMARY_INTERVAL_S),
        )
        return True

    def _prune(self, now: float) -> None:
        stale = [p for p, (start, _) in self._peers.items() if now - start >= AUTH_LOG_WINDOW_S]
        for peer in stale:
            del self._peers[peer]
        # Still over the bound with every window fresh: forget the oldest windows.
        excess = len(self._peers) - _MAX_TRACKED_PEERS
        if excess > 0:
            for peer, _ in sorted(self._peers.items(), key=lambda kv: kv[1][0])[:excess]:
                del self._peers[peer]
