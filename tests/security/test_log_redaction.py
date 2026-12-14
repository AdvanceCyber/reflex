"""Log redaction, JSON lines and the auth-failure sampler (spec 10.4, 12.1, 5.1; QA ADV-LEAK-08).

[REQ-SEC-009, REQ-CISO-013, REQ-OPS-003, REQ-CISO-018] Each 10.4 pattern is fed
through every logger a Reflex process has (its own, uvicorn's, httpx/httpcore,
third-party and the root) in the message, the arguments, an exception, the
stack and an extra field. Every secret-shaped value is generated at test time.
"""

from __future__ import annotations

import io
import json
import logging
import re
import secrets
import string
from pathlib import Path

import httpx
import pytest

from conftest import REQUIRED_SITE_ENV
from reflex import config, logs, secretfiles


@pytest.fixture(autouse=True)
def _isolated_logging():
    root = logging.getLogger()
    saved_root = (list(root.handlers), list(root.filters), root.level)
    names = [*LOGGERS, *logs.QUIET_LOGGERS, "uvicorn", "uvicorn.access"]
    saved = {n: (logging.getLogger(n).level, list(logging.getLogger(n).handlers),
                 logging.getLogger(n).propagate) for n in names if n}
    yield
    root.handlers[:] = saved_root[0]
    root.filters[:] = saved_root[1]
    root.setLevel(saved_root[2])
    for n, (level, handlers, propagate) in saved.items():
        lg = logging.getLogger(n)
        lg.setLevel(level)
        lg.handlers[:] = handlers
        lg.propagate = propagate
    logs.clear_registered_secrets()
    logging.captureWarnings(False)


@pytest.fixture
def stream() -> io.StringIO:
    out = io.StringIO()
    logs.configure("test", stream=out)
    return out


def lines(stream: io.StringIO) -> list[dict]:
    return [json.loads(x) for x in stream.getvalue().splitlines() if x.strip()]


# --------------------------------------------------------------------------
# Secret-shaped samples, one per 10.4 pattern (generated, never committed)
# --------------------------------------------------------------------------
def bot_token() -> str:
    digits = "".join(secrets.choice(string.digits) for _ in range(10))
    return f"{digits}:{secrets.token_urlsafe(32)[:35]}"


def samples() -> list[tuple[str, str, str, str]]:
    """(label, text containing the secret, the secret substring, expected marker)."""
    tok = bot_token()
    bearer = secrets.token_urlsafe(40)
    k1, k2 = secrets.token_urlsafe(32), secrets.token_urlsafe(64)
    ring = f"v1;active=k2;k2={k2};k1={k1}"
    kv = secrets.token_urlsafe(16)
    sig = secrets.token_hex(32)
    return [
        ("bot", f"POST https://api.telegram.org/bot{tok}/getMe failed", tok.split(":")[1],
         "bot<redacted>"),
        ("bearer", f"Authorization: Bearer {bearer}", bearer, "Bearer <redacted>"),
        ("bearer-lower", f"authorization: bearer {bearer}", bearer, "Bearer <redacted>"),
        ("keyring", f"loaded ring {ring} from file", k1, "<keyring redacted>"),
        ("keyring-k2", f"loaded ring {ring} from file", k2, "<keyring redacted>"),
        ("key=", f"url?key={kv}&x=1", kv, "key=<redacted>"),
        ("secret=", f"secret={kv} more", kv, "secret=<redacted>"),
        ("password=", f"host=db password={kv} dbname=reflex", kv, "password=<redacted>"),
        ("token=", f"token={kv}", kv, "token=<redacted>"),
        ("PASSWORD=", f"PASSWORD={kv}", kv, "PASSWORD=<redacted>"),
        ("intake-sig", f"X-Reflex-Signature: v1={sig}", sig, "v1=<redacted>"),
    ]


SAMPLES = samples()
SAMPLE_IDS = [s[0] for s in SAMPLES]
# Every logger a Reflex process writes through; "" is the root logger.
LOGGERS = ["", "reflex", "reflex.web.machine_app", "reflex.worker.dispatcher",
           "reflex.telegram.client", "uvicorn.error", "httpx", "httpcore", "asyncio",
           "some.third.party"]


@pytest.mark.parametrize("label,text,secret,marker", SAMPLES, ids=SAMPLE_IDS)
def test_redact_function(label, text, secret, marker):
    out = logs.redact(text)
    assert secret not in out
    assert marker in out


def test_redact_leaves_plain_text_alone():
    text = "claim_refused reason=duplicate run_id=7e1a0000-0000-4000-8000-000000000001 kid=k2"
    assert logs.redact(text) == text


@pytest.mark.parametrize("logger_name", LOGGERS)
@pytest.mark.parametrize("label,text,secret,marker", SAMPLES, ids=SAMPLE_IDS)
def test_every_pattern_through_every_logger(stream, logger_name, label, text, secret, marker):
    lg = logging.getLogger(logger_name)
    # WARNING passes the httpx/httpcore WARNING floor set by configure() (6.1).
    lg.warning(text)  # in msg
    lg.warning("value: %s", text)  # in args
    lg.warning("value: %(v)s", {"v": text})  # mapping args
    try:
        raise RuntimeError(text)
    except RuntimeError:
        lg.exception("request failed")  # in the exception text and traceback
    lg.warning("with stack", stack_info=True, extra={"detail": text})  # extra field
    lg.warning("object arg %r", RuntimeError(text))  # non-str arg rendered with repr
    out = stream.getvalue()
    assert secret not in out, f"{label} leaked through logger {logger_name or 'root'}"
    assert out.count(marker) >= 5
    parsed = lines(stream)
    assert len(parsed) == 6
    assert any("exc" in p and "RuntimeError" in p["exc"] for p in parsed)


def test_registered_secret_values_masked_verbatim(stream, tmp_path: Path):
    # A value with no recognisable shape (a DB password) is masked once loaded.
    password = secrets.token_hex(12)
    (tmp_path / "db_app_password").write_text(password + "\n")
    assert secretfiles.read_secret("db_app_password", tmp_path) == password
    log = logging.getLogger("reflex.db")
    log.error("connect failed for %s", f"postgresql://reflex_app:{password}@db/reflex")
    log.error("plain %s", password, extra={"conn": password})
    out = stream.getvalue()
    assert password not in out
    assert out.count("<redacted>") >= 3


def test_short_values_not_registered():
    logs.register_secret_value("none")
    assert logs.redact("provider none configured") == "provider none configured"


def test_filter_applies_even_on_a_handler_without_it():
    # A handler added later without the filter still gets redacted output from JsonFormatter.
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(logs.JsonFormatter())
    lg = logging.getLogger("reflex.extra")
    lg.addHandler(handler)
    lg.propagate = False
    try:
        tok = bot_token()
        lg.warning("bot%s", tok)
    finally:
        lg.removeHandler(handler)
        lg.propagate = True
    assert tok.split(":")[1] not in out.getvalue()
    assert "bot<redacted>" in out.getvalue()


# --------------------------------------------------------------------------
# ADV-LEAK-08: forced failures, then read every log
# --------------------------------------------------------------------------
def test_bot_api_401_does_not_leak_token(stream):
    tok = bot_token()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"ok": False, "error_code": 401,
                                         "description": "Unauthorized"})

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        response = client.post(f"https://api.telegram.org/bot{tok}/getMe", json={})
        with pytest.raises(httpx.HTTPStatusError) as info:
            response.raise_for_status()
    log = logging.getLogger("reflex.telegram.client")
    log.error("telegram_error %s", info.value)
    try:
        raise info.value
    except httpx.HTTPStatusError:
        log.exception("telegram_error method=getMe status=401")
    # httpx's own request log at INFO is suppressed (WARNING floor), and even a
    # WARNING line from it would be redacted.
    logging.getLogger("httpx").warning("HTTP Request: POST %s", response.request.url)
    out = stream.getvalue()
    assert tok not in out and tok.split(":")[1] not in out
    assert "bot<redacted>" in out


def test_connect_error_does_not_leak_token(stream):
    tok = bot_token()

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"connection refused for {request.url}", request=request)

    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        try:
            client.post(f"https://api.telegram.org/bot{tok}/getUpdates")
        except httpx.ConnectError:
            logging.getLogger("reflex.telegram.poller").exception("telegram_error transport")
    assert tok.split(":")[1] not in stream.getvalue()


def test_db_down_error_does_not_leak_password(stream):
    password = secrets.token_urlsafe(18)
    try:
        raise ConnectionError(
            f"connection failed: host=db port=5432 user=reflex_app password={password}"
        )
    except ConnectionError:
        logging.getLogger("reflex.db.pool").exception("db_unavailable")
    assert password not in stream.getvalue()


def test_infisical_error_does_not_leak(stream):
    client_secret = secrets.token_urlsafe(32)
    access = "eyJ" + secrets.token_urlsafe(20)
    logging.getLogger("reflex.deploy").error(
        "infisical login failed: client_secret=%s token=%s", client_secret, access
    )
    out = stream.getvalue()
    assert client_secret not in out and access not in out


def test_bad_keyring_failure_does_not_leak(stream, tmp_path: Path):
    k_good = secrets.token_urlsafe(32)
    k_bad = secrets.token_urlsafe(32)[:41]
    (tmp_path / "rollback_token_keyring").write_text(f"v1;active=k1;k1={k_good};k2={k_bad}\n")
    (tmp_path / "db_app_password").write_text(secrets.token_urlsafe(18) + "\n")
    (tmp_path / "dispatch_jwt_key").write_text(secrets.token_urlsafe(32) + "\n")
    for name in ("telegram_bot_token", "abuseipdb_api_key", "greynoise_api_key"):
        (tmp_path / name).write_text("")
    settings = config.load_settings({
        "REFLEX_TEST_AGENT_NAME": "reflex-test-01", "REFLEX_SECRETS_DIR": str(tmp_path),
        **REQUIRED_SITE_ENV,
    })
    with pytest.raises(SystemExit) as info:
        config.load_or_exit(config.load_worker_secrets, settings)
    assert info.value.code == 78
    out = stream.getvalue()
    assert k_good not in out and k_bad not in out
    assert "rollback_token_keyring" in out


# --------------------------------------------------------------------------
# JSON line format (12.1, AT-027)
# --------------------------------------------------------------------------
TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z")


def test_json_line_fields(stream):
    log = logging.getLogger("reflex.web.machine_app")
    logs.log_event(log, "claim_refused", logging.WARNING, reason="duplicate", http_status=409)
    with logs.bind(request_id="req-1", tenant="tenant0", run_id="r-1"):
        log.info("inside a request")
    logging.getLogger("uvicorn.error").info("Started server process")
    p = lines(stream)
    assert len(p) == 3
    for line in p:
        assert TS_RE.fullmatch(line["ts"])
        assert line["request_id"]
        assert set(line) >= {"ts", "level", "logger", "event", "request_id", "msg"}
    assert p[0]["event"] == "claim_refused" and p[0]["reason"] == "duplicate"
    assert p[0]["http_status"] == 409 and p[0]["level"] == "WARNING"
    assert p[0]["request_id"].startswith("task:test:")
    assert p[1]["request_id"] == "req-1" and p[1]["tenant"] == "tenant0"
    assert p[1]["run_id"] == "r-1" and p[1]["event"] == "log"
    assert p[2]["logger"] == "uvicorn.error"


def test_task_request_ids(stream):
    log = logging.getLogger("reflex.worker.scheduler")
    with logs.task("scheduler") as rid:
        log.info("tick")
    assert re.fullmatch(r"task:scheduler:[0-9a-f-]{36}", rid)
    assert lines(stream)[0]["request_id"] == rid


def test_non_scalar_extra_becomes_string(stream):
    logging.getLogger("reflex").info("x", extra={"items": [1, 2], "ok": True})
    p = lines(stream)[0]
    assert p["items"] == "[1, 2]" and p["ok"] is True


def test_log_event_validation():
    log = logging.getLogger("reflex")
    with pytest.raises(ValueError):
        logs.log_event(log, "Not-Snake")
    with pytest.raises(ValueError):
        logs.log_event(log, "ok_event", msg="clashes")
    with pytest.raises(ValueError):
        with logs.bind(user="x"):  # type: ignore[call-arg]
            pass


def test_configure_is_idempotent_and_quiets_httpx(stream):
    logs.configure("test")
    root = logging.getLogger()
    assert len(root.handlers) == 1
    assert sum(isinstance(f, logs.RedactingFilter) for f in root.filters) == 1
    assert logging.getLogger("httpx").level == logging.WARNING
    assert logging.getLogger("httpcore").level == logging.WARNING


# --------------------------------------------------------------------------
# Auth-failure sampler (5.1, 5.5.5, 5.3.4)
# --------------------------------------------------------------------------
class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_sampler_limits_lines_per_peer_and_counts_everything(stream):
    clock = FakeClock()
    sampler = logs.AuthFailureSampler(clock=clock)
    logged = [sampler.record_failure("intake", "bad_signature", "100.64.0.20", "k1")
              for _ in range(25)]
    assert logged.count(True) == 10
    assert sampler.record_failure("intake", "unknown_kid", "100.64.1.2", "k9") is True
    assert sampler.failures() == {("intake", "bad_signature"): 25, ("intake", "unknown_kid"): 1}
    clock.t += 60
    assert sampler.record_failure("intake", "bad_signature", "100.64.0.20") is True
    p = lines(stream)
    assert len(p) == 12
    assert all(x["event"] == "auth_failure" for x in p)
    assert p[0]["route"] == "intake" and p[0]["peer"] == "100.64.0.20" and p[0]["kid"] == "k1"


def test_sampler_summary_every_60s_when_non_zero(stream):
    clock = FakeClock()
    sampler = logs.AuthFailureSampler(clock=clock)
    assert sampler.maybe_summarize() is False  # nothing yet, interval not reached
    clock.t += 61
    assert sampler.maybe_summarize() is False  # interval reached, but zero counts
    for _ in range(12):
        sampler.record_failure("claim", "expired", "100.64.0.20")
    sampler.record_kid_used("intake", "k2")
    assert sampler.maybe_summarize() is False  # under 60 s since the last summary
    clock.t += 60
    assert sampler.maybe_summarize() is True
    summary = [x for x in lines(stream) if x["event"] == "auth_failure_summary"]
    assert len(summary) == 1
    s = summary[0]
    assert s["total"] == 12 and s["suppressed"] == 2
    assert json.loads(s["auth_failures"]) == {"claim|expired": 12}
    assert json.loads(s["auth_kid_used"]) == {"intake|k2": 1}
    clock.t += 60
    assert sampler.maybe_summarize() is False  # counts since the last summary are zero
    assert sampler.failures() == {("claim", "expired"): 12}  # cumulative counter stays
    assert sampler.kids_used() == {("intake", "k2"): 1}


def test_sampler_lines_are_redacted(stream):
    sampler = logs.AuthFailureSampler(clock=FakeClock())
    bearer = secrets.token_urlsafe(30)
    sampler.record_failure("callback", "bad_header", f"Bearer {bearer}")
    assert bearer not in stream.getvalue()
