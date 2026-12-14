#!/usr/bin/env python3
"""Validate secrets fetched by render-secrets.sh before anything is rendered (spec 11.3).

[REQ-OPS-006, REQ-SEC-008, REQ-CISO-024, REQ-SEC-004]

Installed as ``/opt/reflex/bin/validate-secrets.py`` (``root:root 0750``) by
``deploy.sh`` and run by ``render-secrets.sh`` as ``python3 -I``. Standard
library only: it runs on the Reflex host, where the ``reflex`` package is not
installed. Modes:

``runtime <workdir>``
    every runtime secret file in ``<workdir>`` (named by its Infisical name)
    is present and well formed: the three rings follow the 5.3.1 grammar, the
    dispatch key and session secret are single keys, the DB password and the
    ``TELEGRAM_BOT_TOKEN`` bot token are non-empty and well formed, and the two optional
    enrichment keys are either empty (sentinel ``none`` already applied) or a
    plausible API key.
``deploy <workdir>``
    the superuser and owner passwords are present, well formed and distinct.
``allocation <mode> <fetched list> <rendered list>``
    the fetched ``path:NAME`` lines and the rendered ``service/file`` lines
    equal the spec 11.2 allocation for ``<mode>`` exactly (no extra, missing
    or repeated entry); AT-021 and AT-076 code-review half.
``enrichment-waivers <waivers.json> <workdir>``
    refuses a non-empty AbuseIPDB (``INT-010``) or GreyNoise (``INT-011``) key
    while the matching ``qa-real-service`` waiver is in the deployed checkout's
    ``security/waivers.json`` (spec 10.6), or when that file is unreadable.

Exit 0 when valid, 1 on any violation, 64 on a usage error. Messages name the
secret and the rule, never a value or any part of one.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

MAX_BYTES = 64 * 1024

# Spec 5.3.1 (mirrors reflex.constants KID_RE, KEY_RE, KEYRING_MAX_ENTRIES).
KID_RE = re.compile(r"k[0-9]{1,4}")
KEY_RE = re.compile(r"[A-Za-z0-9_-]{43,86}")
RING_MAX_ENTRIES = 4
# The bot token must belong to the bot named by REFLEX_TELEGRAM_BOT_ID in
# /opt/reflex/reflex.env (spec 1.1, 6.1, REQ-CISO-012); REFLEX_ENV overrides the path.
REFLEX_ENV_DEFAULT = "/opt/reflex/reflex.env"
TELEGRAM_TOKEN_RE = re.compile(r"(?P<bot>[0-9]{5,12}):[A-Za-z0-9_-]{30,64}")
OPTIONAL_KEY_RE = re.compile(r"[A-Za-z0-9_.-]{16,256}")
PASSWORD_MIN, PASSWORD_MAX = 16, 1024

RINGS = ("REFLEX_INTAKE_HMAC_KEY", "REFLEX_ENGINE_JWT_KEY", "REFLEX_ROLLBACK_TOKEN_KEY")
SINGLE_KEYS = ("REFLEX_DISPATCH_JWT_KEY", "REFLEX_SESSION_SECRET")
OPTIONAL = {"REFLEX_ABUSEIPDB_API_KEY": "INT-010", "REFLEX_GREYNOISE_API_KEY": "INT-011"}

# Spec 11.2: what each mode fetches (path:NAME) and renders (service/file).
ALLOCATION: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "runtime": (
        (
            "runtime:REFLEX_DB_PASSWORD",
            "runtime:REFLEX_SESSION_SECRET",
            "runtime:REFLEX_ROLLBACK_TOKEN_KEY",
            "runtime:REFLEX_ABUSEIPDB_API_KEY",
            "runtime:REFLEX_GREYNOISE_API_KEY",
            "intake:REFLEX_INTAKE_HMAC_KEY",
            "engine:REFLEX_DISPATCH_JWT_KEY",
            "engine:REFLEX_ENGINE_JWT_KEY",
            "telegram:TELEGRAM_BOT_TOKEN",
        ),
        (
            "machine/db_app_password",
            "operator/db_app_password",
            "worker/db_app_password",
            "backup/db_app_password",
            "migrate/db_app_scram_verifier",
            "machine/intake_hmac_keyring",
            "machine/engine_jwt_keyring",
            "machine/rollback_token_keyring",
            "operator/session_secret",
            "worker/dispatch_jwt_key",
            "worker/rollback_token_keyring",
            "worker/telegram_bot_token",
            "worker/abuseipdb_api_key",
            "worker/greynoise_api_key",
        ),
    ),
    "deploy": (
        (
            "migrate:REFLEX_DB_SUPERUSER_PASSWORD",
            "migrate:REFLEX_DB_OWNER_PASSWORD",
        ),
        (
            "db/db_superuser_password",
            "migrate/db_superuser_password",
            "migrate/db_owner_password",
        ),
    ),
}


class Invalid(Exception):
    """A secret or list breaks a rule; the message never holds a value."""


def read_value(workdir: Path, name: str, *, allow_empty: bool = False) -> str:
    """Return the single-line value of ``workdir/name`` (one trailing newline stripped)."""
    path = workdir / name
    if path.is_symlink() or not path.is_file():
        raise Invalid(f"{name}: not fetched (no regular file)")
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise Invalid(f"{name}: larger than {MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid(f"{name}: not UTF-8") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text or "\x00" in text:
        raise Invalid(f"{name}: must be a single line")
    if not text and not allow_empty:
        raise Invalid(f"{name}: empty value for a mandatory secret")
    return text


def check_ring(name: str, value: str) -> None:
    """Spec 5.3.1 ring grammar: ``v1;active=<kid>;<kid>=<key>…`` (1..4 entries)."""
    if not value.isascii() or any(ch.isspace() for ch in value):
        raise Invalid(f"{name}: ring must be one ASCII line without whitespace")
    parts = value.split(";")
    if len(parts) < 3 or parts[0] != "v1" or not parts[1].startswith("active="):
        raise Invalid(f"{name}: ring must start with v1;active=<kid> and list at least one entry")
    active = parts[1][len("active="):]
    if not KID_RE.fullmatch(active):
        raise Invalid(f"{name}: active kid is malformed")
    entries = parts[2:]
    if len(entries) > RING_MAX_ENTRIES:
        raise Invalid(f"{name}: {len(entries)} entries, at most {RING_MAX_ENTRIES}")
    kids: list[str] = []
    for i, entry in enumerate(entries, 1):
        kid, sep, key = entry.partition("=")
        if not sep or not KID_RE.fullmatch(kid):
            raise Invalid(f"{name}: entry {i} has a malformed kid")
        if not KEY_RE.fullmatch(key):
            raise Invalid(f"{name}: entry {kid} key is not 43-86 base64url characters")
        kids.append(kid)
    if len(set(kids)) != len(kids):
        raise Invalid(f"{name}: duplicate kid")
    if active not in kids:
        raise Invalid(f"{name}: active kid {active} is not listed")


def check_single(name: str, value: str) -> None:
    if not KEY_RE.fullmatch(value):
        raise Invalid(f"{name}: single key must be 43-86 base64url characters (no v1; prefix)")


def check_password(name: str, value: str) -> None:
    size = len(value.encode("utf-8"))
    if len(value) < PASSWORD_MIN or size > PASSWORD_MAX:
        raise Invalid(f"{name}: password must be {PASSWORD_MIN} characters to {PASSWORD_MAX} bytes")
    if value != value.strip():
        raise Invalid(f"{name}: password has leading or trailing whitespace")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise Invalid(f"{name}: password holds a control character")


def expected_bot_id() -> str:
    """``REFLEX_TELEGRAM_BOT_ID`` from the installed reflex.env (no secret in that file)."""
    import os

    path = Path(os.environ.get("REFLEX_ENV") or REFLEX_ENV_DEFAULT)
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        raise Invalid(f"cannot read {path} for REFLEX_TELEGRAM_BOT_ID") from None
    values = [ln.split("=", 1)[1].strip() for ln in lines if ln.startswith("REFLEX_TELEGRAM_BOT_ID=")]
    if not values or not re.fullmatch(r"[0-9]{5,12}", values[-1]):
        raise Invalid(f"{path}: REFLEX_TELEGRAM_BOT_ID missing or not a bot id")
    return values[-1]


def check_runtime(workdir: Path) -> None:
    for name in RINGS:
        check_ring(name, read_value(workdir, name))
    for name in SINGLE_KEYS:
        check_single(name, read_value(workdir, name))
    check_password("REFLEX_DB_PASSWORD", read_value(workdir, "REFLEX_DB_PASSWORD"))
    bot_id = expected_bot_id()
    token = TELEGRAM_TOKEN_RE.fullmatch(read_value(workdir, "TELEGRAM_BOT_TOKEN"))
    if token is None:
        raise Invalid("TELEGRAM_BOT_TOKEN: not a Telegram bot token (<bot id>:<secret>)")
    if token["bot"] != bot_id:
        raise Invalid(f"TELEGRAM_BOT_TOKEN: token is not for bot {bot_id} (REQ-CISO-012)")
    for name in OPTIONAL:
        value = read_value(workdir, name, allow_empty=True)
        if value == "none":
            raise Invalid(f"{name}: sentinel 'none' was not converted to an empty file")
        if value and not OPTIONAL_KEY_RE.fullmatch(value):
            raise Invalid(f"{name}: not empty and not a plausible API key")


def check_deploy(workdir: Path) -> None:
    superuser = read_value(workdir, "REFLEX_DB_SUPERUSER_PASSWORD")
    owner = read_value(workdir, "REFLEX_DB_OWNER_PASSWORD")
    check_password("REFLEX_DB_SUPERUSER_PASSWORD", superuser)
    check_password("REFLEX_DB_OWNER_PASSWORD", owner)
    if superuser == owner:
        raise Invalid("REFLEX_DB_SUPERUSER_PASSWORD and REFLEX_DB_OWNER_PASSWORD must differ")


def read_list(path: Path) -> list[str]:
    if not path.is_file():
        raise Invalid(f"{path.name}: list missing")
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line]


def compare(label: str, actual: list[str], expected: tuple[str, ...]) -> list[str]:
    problems = []
    for item in sorted(set(actual) - set(expected)):
        problems.append(f"{label}: unexpected {item}")
    for item in sorted(set(expected) - set(actual)):
        problems.append(f"{label}: missing {item}")
    for item in sorted({x for x in actual if actual.count(x) > 1}):
        problems.append(f"{label}: repeated {item}")
    return problems


def check_allocation(mode: str, fetched: Path, rendered: Path) -> None:
    if mode not in ALLOCATION:
        raise Invalid(f"allocation: no 11.2 allocation for mode {mode!r}")
    want_fetched, want_rendered = ALLOCATION[mode]
    problems = compare("fetched", read_list(fetched), want_fetched)
    problems += compare("rendered", read_list(rendered), want_rendered)
    if problems:
        raise Invalid("allocation differs from spec 11.2: " + "; ".join(problems))


def check_enrichment_waivers(waivers_file: Path, workdir: Path) -> None:
    try:
        data = json.loads(waivers_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Invalid(f"{waivers_file}: unreadable ({exc.__class__.__name__}); "
                      "refusing to decide on enrichment keys") from None
    if not isinstance(data, list):
        raise Invalid(f"{waivers_file}: top level must be a JSON list")
    waived = {w.get("id") for w in data
              if isinstance(w, dict) and w.get("tool") == "qa-real-service"}
    for name, waiver_id in OPTIONAL.items():
        if read_value(workdir, name, allow_empty=True) and waiver_id in waived:
            raise Invalid(f"{name}: a key is stored but waiver qa-real-service {waiver_id} is "
                          "still "
                          "present; replace the waiver with live evidence first (spec 10.6)")


def main(argv: list[str]) -> int:
    usage = ("usage: validate-secrets.py runtime|deploy <workdir> | "
             "allocation <mode> <fetched> <rendered> | enrichment-waivers <waivers.json> <workdir>")
    try:
        if len(argv) == 2 and argv[0] == "runtime":
            check_runtime(Path(argv[1]))
        elif len(argv) == 2 and argv[0] == "deploy":
            check_deploy(Path(argv[1]))
        elif len(argv) == 4 and argv[0] == "allocation":
            check_allocation(argv[1], Path(argv[2]), Path(argv[3]))
        elif len(argv) == 3 and argv[0] == "enrichment-waivers":
            check_enrichment_waivers(Path(argv[1]), Path(argv[2]))
        else:
            print(usage, file=sys.stderr)
            return 64
    except Invalid as exc:
        print(f"validate-secrets: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
