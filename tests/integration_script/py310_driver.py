"""In-container driver for test_py310_container.py (standard library only).

Runs inside ``python:3.10-slim`` as root and prints one JSON object of named
checks. It lays out the manager paths of spec 9.1 under /var/ossec (owned by
uid/gid 999, the Wazuh manager's wazuh ids, check P-02.4), points the wrapper's
interpreter path at this image's Python 3.10, and runs the shipped wrapper and
script as uid 999 against a loopback mock that checks the MAC with its own
hmac code (independent of the script). Mounted read-only at /t; never collected
by pytest (no ``test_`` prefix).
"""

import base64
import hashlib
import hmac
import http.server
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time

SRC = "/t/wazuh/integrations"
VECTOR = "/t/tests/fixtures/intake_mac_vector.json"
WAZUH_UID = WAZUH_GID = 999
KEY = secrets.token_urlsafe(32)
received = []
answers = [503, 202, 202]


def expected_sig(kid, ts, body):
    msg = b"\n".join([b"reflex-intake-v1", kid.encode(), ts.encode(), b"POST",
                      b"/api/v1/intake/wazuh", hashlib.sha256(body).hexdigest().encode()])
    return "v1=" + hmac.new(KEY.encode(), msg, hashlib.sha256).hexdigest()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (http.server API)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        ts = self.headers["X-Reflex-Timestamp"]
        ok = (self.path == "/api/v1/intake/wazuh"
              and self.headers["X-Reflex-Key-Id"] == "k1"
              and abs(int(ts) - time.time()) <= 300
              and hmac.compare_digest(self.headers["X-Reflex-Signature"],
                                      expected_sig("k1", ts, body)))
        received.append({"ok": ok, "body": body})
        status = answers.pop(0) if answers else 202
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_address[1]

# Manager layout (spec 9.1) with the wrapper's interpreter path pointing at this image's 3.10.
for d in ("/var/ossec/framework/python/bin", "/var/ossec/integrations", "/var/ossec/etc/reflex",
          "/var/ossec/queue", "/var/ossec/logs"):
    os.makedirs(d, exist_ok=True)
os.symlink(sys.executable, "/var/ossec/framework/python/bin/python3")
shutil.copy(f"{SRC}/custom-reflex", "/var/ossec/integrations/custom-reflex")
text = open(f"{SRC}/custom-reflex.py", encoding="utf-8").read()
text, n = re.subn(r"^URL_HOST = .*$", 'URL_HOST = "127.0.0.1"', text, flags=re.MULTILINE)
assert n == 1
text, n = re.subn(r"^URL_PORT = .*$", f"URL_PORT = {port}", text, flags=re.MULTILINE)
assert n == 1
open("/var/ossec/integrations/custom-reflex.py", "w", encoding="utf-8").write(text)
for f in ("custom-reflex", "custom-reflex.py"):
    os.chown(f"/var/ossec/integrations/{f}", 0, WAZUH_GID)
    os.chmod(f"/var/ossec/integrations/{f}", 0o750)
key_path = "/var/ossec/etc/reflex/intake.key"
open(key_path, "w").write(f"kid=k1\nkey={KEY}\n")
os.chown("/var/ossec/etc/reflex", 0, WAZUH_GID)
os.chmod("/var/ossec/etc/reflex", 0o750)
os.chown(key_path, 0, WAZUH_GID)
os.chmod(key_path, 0o640)
for d in ("/var/ossec/queue", "/var/ossec/logs"):
    os.chown(d, WAZUH_UID, WAZUH_GID)
log = "/var/ossec/logs/integrations.log"
N8N_LINE = "2026/12/13 15:10:10 custom-n8n: Alert 150211 (level 10) sent to n8n: 200"
open(log, "w").write(N8N_LINE + "\n")
os.chown(log, WAZUH_UID, WAZUH_GID)
os.chmod(log, 0o640)

alerts = []
for n in (1, 2):
    path = f"/tmp/alert{n}.json"
    alert = {"id": f"1797174609.{n}", "rule": {"level": 10, "id": "101470"},
             "manager": {"name": "wazuh.manager"}, "full_log": "\u00e9"}
    open(path, "w", encoding="utf-8").write(json.dumps(alert, indent=1))
    os.chmod(path, 0o644)
    alerts.append(alert)


def run(path):
    # integratord runs custom-* as user wazuh: the wrapper, then python3 -I custom-reflex.py
    return subprocess.run(["/var/ossec/integrations/custom-reflex", path, "", ""],
                          user=WAZUH_UID, group=WAZUH_GID, capture_output=True, timeout=30)


r1 = run("/tmp/alert1.json")
spool_after_1 = open("/var/ossec/queue/reflex/spool.jsonl", "rb").read()
r2 = run("/tmp/alert2.json")
spool_after_2 = open("/var/ossec/queue/reflex/spool.jsonl", "rb").read()
log_text = open(log, encoding="utf-8").read()
lines = log_text.splitlines()
st_queue = os.stat("/var/ossec/queue/reflex")
st_spool = os.stat("/var/ossec/queue/reflex/spool.jsonl")

spec = importlib.util.spec_from_file_location("cr", f"{SRC}/custom-reflex.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
v = json.load(open(VECTOR))
vector_sig = module.signature(v["key"].encode("ascii"), v["key_id"], v["timestamp"],
                              base64.b64decode(v["body"]))
compact = [json.dumps(a, separators=(",", ":"), ensure_ascii=False).encode() for a in alerts]
TS = r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d "

checks = {
    "python_3_10": sys.version_info[:2] == (3, 10),
    "exit_codes_zero": r1.returncode == 0 and r2.returncode == 0,
    "no_output": not (r1.stdout or r1.stderr or r2.stdout or r2.stderr),
    "mac_vector": vector_sig == v["expected_signature"],
    "three_requests_all_authentic": len(received) == 3 and all(x["ok"] for x in received),
    "bodies": [x["body"] for x in received] == [compact[0], compact[1], compact[0]],
    "spooled_on_503": spool_after_1 == compact[0] + b"\n",
    "drained_after_202": spool_after_2 == b"",
    "log_first_line_untouched": lines[0] == N8N_LINE,
    "log_spooled": re.fullmatch(TS + r"custom-reflex: alert 1797174609\.1 spooled: http_503 "
                                r"elapsed_ms=\d+", lines[1]) is not None,
    "log_sent": re.fullmatch(TS + r"custom-reflex: alert 1797174609\.2 sent to reflex: 202",
                             lines[2]) is not None,
    "log_drain": re.fullmatch(TS + r"custom-reflex: drain delivered=1 dead_lettered=0 "
                              r"remaining=0 stopped=none elapsed_ms=\d+", lines[3]) is not None,
    "queue_owner_mode": (st_queue.st_uid, st_queue.st_gid, st_queue.st_mode & 0o777)
    == (WAZUH_UID, WAZUH_GID, 0o750),
    "spool_owner_mode": (st_spool.st_uid, st_spool.st_mode & 0o777) == (WAZUH_UID, 0o640),
    "key_not_logged": KEY not in log_text,
}
print(json.dumps(checks))
