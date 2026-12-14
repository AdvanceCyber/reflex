"""custom-reflex: Wazuh integratord integration that forwards one alert to Reflex (spec 9.1-9.4).

[REQ-WAZ-001, REQ-WAZ-004, REQ-WAZ-005, REQ-CISO-034]

Runs inside the Wazuh manager container as user ``wazuh`` under the manager's
bundled interpreter (Python 3.10, check P-02), standard library only, through
the ``custom-reflex`` wrapper with ``python3 -I``.

Invocations:

* ``custom-reflex <alert file> ...``      normal delivery; only ``argv[1]`` is read
* ``custom-reflex --drain``                one drain run of the spool without a new alert
* ``custom-reflex --drain --dead-letter``  one pass over the dead-letter file

Each delivery is signed afresh (spec 5.4.1) with the active intake key read from
``KEY_FILE`` on every invocation. 2xx is delivered (then the spool drains), 4xx
is permanent (dead letter), 5xx, a connection error or a timeout spools the
alert. No key, signature or alert body is ever logged, and the exit status is
always 0 so integratord never retries or reports a failure.
"""
import time

_T0 = time.monotonic()  # spec 9.2: elapsed_ms counts from here, before any other import

import collections  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import fcntl  # noqa: E402
import hashlib  # noqa: E402
import hmac  # noqa: E402
import http.client  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import signal  # noqa: E402
import sys  # noqa: E402

# Constants (spec 9.2; none secret). URL_HOST is the Reflex mesh address;
# install-integration.sh --reflex-host writes it in when it installs this file.
URL_HOST = "REFLEX_INTAKE_HOST"
URL_PORT = 8470
URL_PATH = "/api/v1/intake/wazuh"
CONNECT_TIMEOUT = 2.0
TOTAL_TIMEOUT = 3.0
DRAIN_MAX_ALERTS = 20
DRAIN_START_BUDGET = 2.0
DRAIN_HARD_BUDGET = 2.5
DRAIN_MIN_TIMEOUT = 0.3
MAX_BODY = 262144
SPOOL_CAP = 52428800
DEAD_LETTER_CAP = 52428800
KEY_FILE = "/var/ossec/etc/reflex/intake.key"
QUEUE_DIR = "/var/ossec/queue/reflex"
LOG_FILE = "/var/ossec/logs/integrations.log"

USER_AGENT = "custom-reflex/1"
MAC_LABEL = b"reflex-intake-v1"
LOG_TAG = "custom-reflex"
# Timestamp format of the existing integrations.log lines (check P-02.3:
# "2026/12/13 15:10:10 custom-n8n: ..."), container local time (UTC on the Wazuh host).
LOG_TIME_FORMAT = "%Y/%m/%d %H:%M:%S"

_KEY_FILE_RE = re.compile(rb"kid=(k[0-9]{1,4})\nkey=([A-Za-z0-9_-]{43,86})\n?")
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._:-]")

OK = "ok"
CLIENT_ERROR = "client_error"
SERVER_ERROR = "server_error"
CONNECT_ERROR = "connect_error"
TIMEOUT = "timeout"


def _queue_path(name):
    return os.path.join(QUEUE_DIR, name)


def _elapsed_ms():
    return int((time.monotonic() - _T0) * 1000)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


# ----------------------------------------------------------------- logging

def log(message):
    """Append one whole line to LOG_FILE with a single O_APPEND write (spec 9.2)."""
    line = f"{time.strftime(LOG_TIME_FORMAT)} {LOG_TAG}: {message}\n"
    try:
        fd = os.open(LOG_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    except OSError:
        return
    try:
        os.write(fd, line.encode("utf-8", "replace"))
    except OSError:
        pass
    finally:
        os.close(fd)


def safe_alert_id(value):
    """``str(alert.get("id", "unknown"))[:64]`` with characters unsafe in a log line replaced."""
    return _SAFE_ID_RE.sub("?", str(value)[:64]) or "unknown"


def line_alert_id(line):
    try:
        alert = json.loads(line)
    except ValueError:
        return "unknown"
    if isinstance(alert, dict):
        return safe_alert_id(alert.get("id", "unknown"))
    return "unknown"


# --------------------------------------------------------------------- key

def read_key():
    """Return ``(kid, key bytes)`` from KEY_FILE, or None when missing, unreadable or malformed."""
    try:
        with open(KEY_FILE, "rb") as handle:
            data = handle.read(256)
    except OSError:
        return None
    match = _KEY_FILE_RE.fullmatch(data)
    if match is None:
        return None
    return match.group(1).decode("ascii"), match.group(2)


def mac_input(kid, timestamp, body):
    """The bytes the intake MAC covers (spec 5.4.1)."""
    return b"\n".join((
        MAC_LABEL,
        kid.encode("ascii"),
        timestamp.encode("ascii"),
        b"POST",
        URL_PATH.encode("ascii"),
        hashlib.sha256(body).hexdigest().encode("ascii"),
    ))


def signature(key, kid, timestamp, body):
    """The ``X-Reflex-Signature`` value: ``v1=`` + lowercase hex HMAC-SHA256."""
    return "v1=" + hmac.new(key, mac_input(kid, timestamp, body), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- delivery

class DeliveryTimeout(Exception):
    """Raised by SIGALRM when a delivery passes its total time cap."""


def _on_alarm(signum, frame):
    raise DeliveryTimeout()


def classify(status):
    if 200 <= status <= 299:
        return OK
    if 400 <= status <= 499:
        return CLIENT_ERROR
    # 5xx, and any status Reflex never sends, is retryable: the alert is kept.
    return SERVER_ERROR


def deliver(body, key_entry, total_timeout):
    """POST one signed alert; return ``(outcome, status or None)``.

    The whole delivery (connect, send, read) is capped at ``total_timeout`` by
    ``ITIMER_REAL``; each socket operation is capped at CONNECT_TIMEOUT.
    """
    kid, key = key_entry
    timestamp = str(int(time.time()))  # signed at this moment, every attempt (spec 9.2 step 3)
    headers = {
        "Content-Type": "application/json",
        "X-Reflex-Key-Id": kid,
        "X-Reflex-Timestamp": timestamp,
        "X-Reflex-Signature": signature(key, kid, timestamp, body),
        "User-Agent": USER_AGENT,
    }
    status = None
    conn = None
    try:
        signal.setitimer(signal.ITIMER_REAL, total_timeout)
        try:
            conn = http.client.HTTPConnection(
                URL_HOST, URL_PORT, timeout=min(CONNECT_TIMEOUT, total_timeout))
            conn.request("POST", URL_PATH, body=body, headers=headers)
            response = conn.getresponse()
            status = response.status
            response.read(65536)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if conn is not None:
                conn.close()
    except DeliveryTimeout:
        if status is None:
            return TIMEOUT, None
    except TimeoutError:  # socket.timeout
        if status is None:
            return TIMEOUT, None
    except (OSError, http.client.HTTPException):
        if status is None:
            return CONNECT_ERROR, None
    return classify(status), status


def spool_reason(outcome, status):
    if outcome == SERVER_ERROR:
        return f"http_{status}"
    return outcome


# ----------------------------------------------------------- queue files

@contextlib.contextmanager
def flock(name, nonblocking=False):
    """Hold ``fcntl.flock`` on a queue lock file; raises BlockingIOError when busy."""
    fd = os.open(_queue_path(name), os.O_RDWR | os.O_CREAT, 0o640)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the lock


def read_lines(path):
    """Non-empty lines of a queue file, without their newline, oldest first."""
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        return []
    return [line for line in data.split(b"\n") if line]


def _fsync_dir():
    try:
        fd = os.open(QUEUE_DIR, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def rewrite(path, lines):
    """Replace ``path`` atomically: write ``*.tmp``, fsync, rename."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        _write_all(fd, b"".join(line + b"\n" for line in lines))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    _fsync_dir()


def add_dropped(count):
    """Add ``count`` to ``spool.dropped`` (caller holds spool.lock); return the new total."""
    path = _queue_path("spool.dropped")
    try:
        with open(path, "rb") as handle:
            text = handle.read(64).strip()
        total = int(text) if text.isdigit() else 0
    except OSError:
        total = 0
    total += count
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        _write_all(fd, b"%d\n" % total)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, path)
    return total


def append(name, cap, line):
    """Append one line to a queue file under spool.lock, trimming the oldest lines past ``cap``."""
    path = _queue_path(name)
    record = line + b"\n"
    with flock("spool.lock"):
        try:
            size = os.stat(path).st_size
        except FileNotFoundError:
            size = 0
        if size + len(record) > cap:
            lines = read_lines(path)
            total = sum(len(item) + 1 for item in lines)
            drop = 0
            while drop < len(lines) and total + len(record) > cap:
                total -= len(lines[drop]) + 1
                drop += 1
            rewrite(path, lines[drop:])
            size = total
            if drop:
                log(f"spool full, dropped {drop} oldest (total dropped {add_dropped(drop)})")
        fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            # A torn last line (no newline) must not swallow the new record.
            if size > 0 and os.pread(fd, 1, size - 1) not in (b"\n", b""):
                record = b"\n" + record
            _write_all(fd, record)
            os.fsync(fd)
        finally:
            os.close(fd)


def remove_first_occurrences(lines, done):
    """Drop, scanning from the head, the first occurrence of each line in ``done`` (exact bytes)."""
    pending = collections.Counter(done)
    kept = []
    for line in lines:
        if pending[line] > 0:
            pending[line] -= 1
        else:
            kept.append(line)
    return kept


def count_lines(name):
    with flock("spool.lock"):
        return len(read_lines(_queue_path(name)))


# ------------------------------------------------------------------- drain

def drain(key_entry, manual=False):
    """One drain run (spec 9.3). ``manual`` (``--drain``) has no time budget (spec 9.4)."""
    start = time.monotonic()
    delivered = dead_lettered = 0
    stopped = "none"
    try:
        with flock("drain.lock", nonblocking=True):
            if key_entry is None:
                stopped = "key_unavailable"
                remaining = count_lines("spool.jsonl")
            else:
                with flock("spool.lock"):
                    batch = read_lines(_queue_path("spool.jsonl"))[:DRAIN_MAX_ALERTS]
                done = []
                for line in batch:
                    elapsed = time.monotonic() - start
                    if manual:
                        timeout = TOTAL_TIMEOUT
                    else:
                        if elapsed >= DRAIN_START_BUDGET:
                            stopped = "budget"
                            break
                        timeout = max(DRAIN_MIN_TIMEOUT,
                                      min(TOTAL_TIMEOUT, DRAIN_HARD_BUDGET - elapsed))
                    outcome, status = deliver(line, key_entry, timeout)
                    if outcome == OK:
                        done.append(line)
                        delivered += 1
                    elif outcome == CLIENT_ERROR:
                        append("dead-letter.jsonl", DEAD_LETTER_CAP, line)
                        log(f"alert {line_alert_id(line)} dead-lettered: {status}")
                        done.append(line)
                        dead_lettered += 1
                    else:
                        stopped = "http_5xx" if outcome == SERVER_ERROR else outcome
                        break
                with flock("spool.lock"):
                    path = _queue_path("spool.jsonl")
                    lines = read_lines(path)
                    if done:
                        lines = remove_first_occurrences(lines, done)
                        rewrite(path, lines)
                    remaining = len(lines)
    except BlockingIOError:
        stopped = "locked"
        remaining = count_lines("spool.jsonl")
    log(f"drain delivered={delivered} dead_lettered={dead_lettered} remaining={remaining}"
        f" stopped={stopped} elapsed_ms={_elapsed_ms()}")


def drain_dead_letter(key_entry):
    """One pass over dead-letter.jsonl: 2xx removed, 4xx kept, first 5xx or network error stops."""
    delivered = kept = 0
    stopped = "none"
    try:
        with flock("drain.lock", nonblocking=True):
            if key_entry is None:
                stopped = "key_unavailable"
                remaining = count_lines("dead-letter.jsonl")
            else:
                with flock("spool.lock"):
                    entries = read_lines(_queue_path("dead-letter.jsonl"))
                done = []
                for line in entries:
                    outcome, status = deliver(line, key_entry, TOTAL_TIMEOUT)
                    if outcome == OK:
                        done.append(line)
                        delivered += 1
                    elif outcome == CLIENT_ERROR:
                        log(f"alert {line_alert_id(line)} dead-lettered: {status}")
                        kept += 1
                    else:
                        stopped = "http_5xx" if outcome == SERVER_ERROR else outcome
                        break
                with flock("spool.lock"):
                    path = _queue_path("dead-letter.jsonl")
                    lines = read_lines(path)
                    if done:
                        lines = remove_first_occurrences(lines, done)
                        rewrite(path, lines)
                    remaining = len(lines)
    except BlockingIOError:
        stopped = "locked"
        remaining = count_lines("dead-letter.jsonl")
    log(f"drain dead-letter delivered={delivered} dead_lettered={kept} remaining={remaining}"
        f" stopped={stopped} elapsed_ms={_elapsed_ms()}")


# ---------------------------------------------------------- normal delivery

def _reject_constant(name):
    raise ValueError("non-finite JSON constant")


def raw_line(raw):
    """A non-JSON or oversized input as one JSON string line (Reflex answers 422 or 413 to it)."""
    return json.dumps(raw.decode("utf-8", "surrogateescape")).encode("ascii")


def compact_body(alert):
    """Spec 9.2 step 1: ``json.dumps(alert, separators=(",",":"), ensure_ascii=False).encode()``."""
    try:
        return json.dumps(alert, separators=(",", ":"), ensure_ascii=False).encode()
    except UnicodeEncodeError:
        # A lone surrogate escape in the input has no UTF-8 form; keep it escaped.
        return json.dumps(alert, separators=(",", ":")).encode("ascii")


def dead_letter(alert_id, line, reason):
    try:
        append("dead-letter.jsonl", DEAD_LETTER_CAP, line)
    except OSError as exc:
        code = errno.errorcode.get(exc.errno, "unknown")
        log(f"alert {alert_id} error: dead_letter_write_failed {code}")
        return
    log(f"alert {alert_id} dead-lettered: {reason}")


def spool(alert_id, body, reason):
    try:
        append("spool.jsonl", SPOOL_CAP, body)
    except OSError as exc:
        code = errno.errorcode.get(exc.errno, "unknown")
        log(f"alert {alert_id} error: spool_write_failed {code} elapsed_ms={_elapsed_ms()}")
        return
    log(f"alert {alert_id} spooled: {reason} elapsed_ms={_elapsed_ms()}")


def handle_alert(alert_file):
    try:
        with open(alert_file, "rb") as handle:
            raw = handle.read(MAX_BODY + 1)
    except OSError:
        log("alert unknown error: alert_file_unreadable")
        return
    if len(raw) > MAX_BODY:
        dead_letter("unknown", raw_line(raw), "too_large")
        return
    try:
        alert = json.loads(raw, parse_constant=_reject_constant)
    except ValueError:
        alert = None
    if not isinstance(alert, dict):
        dead_letter("unknown", raw_line(raw), "invalid_json")
        return
    alert_id = safe_alert_id(alert.get("id", "unknown"))
    body = compact_body(alert)
    if len(body) > MAX_BODY:
        dead_letter(alert_id, body, "too_large")
        return

    key_entry = read_key()
    if key_entry is None:
        spool(alert_id, body, "key_unavailable")  # nothing is ever sent unsigned
        return

    outcome, status = deliver(body, key_entry, TOTAL_TIMEOUT)
    if outcome == OK:
        log(f"alert {alert_id} sent to reflex: {status}")
        drain(key_entry)
    elif outcome == CLIENT_ERROR:
        dead_letter(alert_id, body, str(status))
    else:
        spool(alert_id, body, spool_reason(outcome, status))


def main(argv):
    os.umask(0o027)
    signal.signal(signal.SIGALRM, _on_alarm)
    args = argv[1:]
    try:
        try:
            os.makedirs(QUEUE_DIR, 0o750, exist_ok=True)
        except OSError:
            pass  # reported by the first queue operation that needs it
        if args == ["--drain"]:
            drain(read_key(), manual=True)
        elif args == ["--drain", "--dead-letter"]:
            drain_dead_letter(read_key())
        elif args and not args[0].startswith("--"):
            handle_alert(args[0])
        else:
            log("invalid invocation (expected <alert file>, --drain or --drain --dead-letter)")
    except Exception as exc:  # never let integratord see a failure; no message text is logged
        log(f"internal error {type(exc).__name__}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
