#!/usr/bin/env python3
"""provision_n8n_reflex.py: credentials and workflows for Reflex in n8n (spec 7.2, 7.5, 7.6).

[REQ-N8N-008, REQ-CISO-024, REQ-CISO-025, REQ-OPS-009, REQ-N8N-010]

Run only by ``provision-n8n-reflex.sh`` (as root on the Wazuh host, ``python3 -I``), which
fetches the secrets from the self-hosted vault into a ``/dev/shm`` work directory
and moves the operator's short-lived n8n API key there. Standard library only; runs on
Python 3.8 or newer. Talks only to n8n's public REST API on ``127.0.0.1``.

Steps (spec 7.6):

1. before-state: SHA-256 of ``docker inspect <container> --format '{{json .Config.Env}}'``
   and ``.State.StartedAt`` must equal the AT-064 baseline file, else exit 1 before
   any API call;
2. read and validate the secret files and the API key from ``--work`` (never printed);
   the engine ring keeps only its active entry;
3. create the four credentials of 7.2 (``POST /api/v1/credentials``); a name already
   in use gets the date suffix, and the old credential is deleted only after no
   workflow references it any more;
4. render each template: the ``@@...@@`` tokens and ``@@CONFIG_JSON@@``; refuse if a
   token remains or the result holds ``$env``, ``process.env``, ``crypto`` or a Code
   node; ``wazuh_logout: false`` in the config removes the "Wazuh logout" node (P-06.1);
5. create (``POST /api/v1/workflows``) or update (``PUT /api/v1/workflows/{id}``) each
   workflow, activate it, and read it back: every node must reference exactly the
   credential IDs created in step 3 (n8n silently re-binds a reference by name, P-05.1);
6. export each workflow into ``--out`` and check the export holds no secret value;
7. after-state equal to the before-state, else exit 1 (``n8n container changed``);
8. print workflow IDs, credential names and the API key deletion reminder.

Protected objects: workflow ``ExampleWorkflow1`` and every workflow not named
"Reflex P1 Act" or "Reflex P1 Rollback" are never written, activated or deleted, and
a credential referenced by any of them is never deleted. Every write goes through
:meth:`N8n.write`, which enforces this. The Wazuh manager configuration (and its
``custom-n8n`` integration block) is not touched by this program at all.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

PROTECTED_WORKFLOW_IDS = frozenset({"ExampleWorkflow1"})
WORKFLOWS = {
    "act": ("Reflex P1 Act", "reflex-p1-act.template.json", "reflex-p1-act.json"),
    "rollback": ("Reflex P1 Rollback", "reflex-p1-rollback.template.json",
                 "reflex-p1-rollback.json"),
}
REFLEX_NAMES = frozenset(v[0] for v in WORKFLOWS.values())
CRED_DISPATCH = "Reflex dispatch JWT (HS256)"
CRED_ENGINE = "Reflex engine JWT (HS256)"
CRED_WAZUH = "Reflex Wazuh API (reflex-n8n)"
CRED_WAZUH_CA = "Reflex Wazuh API CA"
SECRET_FILES = ("REFLEX_DISPATCH_JWT_KEY", "REFLEX_ENGINE_JWT_KEY", "WAZUH_API_REFLEX_USER",
                "WAZUH_API_REFLEX_PASSWORD", "WAZUH_API_CA_PEM")
PRODUCTION_AGENT_IDS = frozenset({"000", "005", "008", "010", "011", "012"})
CONFIG_KEYS = frozenset({"test_agent_id", "reflex_base_url", "wazuh_base_url", "estate_ips",
                         "wazuh_logout"})
KEY_RE = re.compile(r"[A-Za-z0-9_-]{43,86}")
RING_RE = re.compile(r"v1;active=(k[0-9]{1,4})((?:;k[0-9]{1,4}=[A-Za-z0-9_-]{43,86}){1,4})")
PEM_RE = re.compile(
    r"(-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+?\n-----END CERTIFICATE-----\n?)+")
TOKEN_RE = re.compile(r"@@[A-Z_]+@@")
FORBIDDEN = ("$env", "process.env", "crypto")
CODE_NODE_TYPES = frozenset({"n8n-nodes-base.code", "n8n-nodes-base.function",
                             "n8n-nodes-base.functionItem"})
EXIT_FAIL, EXIT_INPUT = 1, 66


class ProvisionError(Exception):
    """A refusal or failure; the message never contains secret material."""

    def __init__(self, message: str, code: int = EXIT_FAIL) -> None:
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- inputs
def read_secret(work: Path, name: str) -> str:
    path = work / name
    try:
        value = path.read_text(encoding="utf-8")
    except OSError:
        raise ProvisionError(f"secret file {name} missing or unreadable in the work directory",
                             EXIT_INPUT) from None
    value = value.strip()
    if not value:
        raise ProvisionError(f"secret file {name} is empty", EXIT_INPUT)
    return value


def active_engine_entry(ring: str) -> tuple[str, str]:
    """The active (kid, key) of a 5.3.1 ring; the other entries are dropped."""
    m = RING_RE.fullmatch(ring)
    if not m:
        raise ProvisionError("REFLEX_ENGINE_JWT_KEY is not a v1 key ring (5.3.1)")
    entries: dict[str, str] = {}
    for item in m.group(2).lstrip(";").split(";"):
        kid, key = item.split("=", 1)
        if kid in entries:
            raise ProvisionError("REFLEX_ENGINE_JWT_KEY lists a kid twice")
        entries[kid] = key
    active = m.group(1)
    if active not in entries:
        raise ProvisionError("REFLEX_ENGINE_JWT_KEY: the active kid is not listed")
    return active, entries[active]


def check_password(password: str) -> None:
    """Wazuh API password policy: 8-64 characters, upper, lower, digit and symbol (7.7)."""
    ok = (8 <= len(password) <= 64 and password.isascii() and password.isprintable()
          and any(c.isupper() for c in password) and any(c.islower() for c in password)
          and any(c.isdigit() for c in password)
          and any(not c.isalnum() and not c.isspace() for c in password)
          and not any(c.isspace() for c in password))
    if not ok:
        raise ProvisionError("WAZUH_API_REFLEX_PASSWORD does not meet the Wazuh password policy")


def normalise_pem(text: str) -> str:
    pem = text.replace("\r\n", "\n").strip() + "\n"
    if len(pem) > 16384 or "PRIVATE KEY" in pem or not PEM_RE.fullmatch(pem):
        raise ProvisionError("WAZUH_API_CA_PEM is not one or more PEM certificates "
                             "(and nothing else)")
    return pem


def load_secrets(work: Path) -> dict[str, str]:
    values = {name: read_secret(work, name) for name in SECRET_FILES}
    api_key = read_secret(work, "api_key")
    if len(api_key) > 4096 or any(c.isspace() for c in api_key) or not api_key.isascii():
        raise ProvisionError("the n8n API key file does not hold a single key", EXIT_INPUT)
    if not KEY_RE.fullmatch(values["REFLEX_DISPATCH_JWT_KEY"]):
        raise ProvisionError("REFLEX_DISPATCH_JWT_KEY is not a single 5.3.1 key")
    kid, key = active_engine_entry(values["REFLEX_ENGINE_JWT_KEY"])
    if values["WAZUH_API_REFLEX_USER"] != "reflex-n8n":
        raise ProvisionError("WAZUH_API_REFLEX_USER is not reflex-n8n (7.7)")
    check_password(values["WAZUH_API_REFLEX_PASSWORD"])
    return {
        "dispatch_key": values["REFLEX_DISPATCH_JWT_KEY"],
        "engine_kid": kid,
        "engine_key": key,
        "wazuh_user": values["WAZUH_API_REFLEX_USER"],
        "wazuh_password": values["WAZUH_API_REFLEX_PASSWORD"],
        "wazuh_ca": normalise_pem(values["WAZUH_API_CA_PEM"]),
        "api_key": api_key,
    }


def load_config(path: Path) -> dict[str, Any]:
    """7.5 config, with the refusals of 7.5 (production or malformed agent ID, non-https)."""
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ProvisionError(f"config {path} unreadable or not JSON", EXIT_INPUT) from None
    if not isinstance(cfg, dict) or set(cfg) - CONFIG_KEYS \
            or not {"test_agent_id", "reflex_base_url", "wazuh_base_url", "estate_ips"} <= set(cfg):
        raise ProvisionError("config must hold exactly test_agent_id, reflex_base_url, "
                             "wazuh_base_url, estate_ips and optionally wazuh_logout")
    agent = cfg["test_agent_id"]
    if not isinstance(agent, str) or not re.fullmatch(r"[0-9]{3,5}", agent) \
            or agent in PRODUCTION_AGENT_IDS:
        raise ProvisionError("config test_agent_id is not a pinned test agent ID "
                             "(^[0-9]{3,5}$, not 000, 005, 008, 010, 011 or 012)")
    wazuh = cfg["wazuh_base_url"]
    if not isinstance(wazuh, str) or not wazuh.startswith("https://") \
            or not _plain_base_url(wazuh, ("https",)):
        raise ProvisionError("config wazuh_base_url must be an https:// base URL")
    reflex = cfg["reflex_base_url"]
    if not isinstance(reflex, str) or not _plain_base_url(reflex, ("http", "https")):
        raise ProvisionError("config reflex_base_url must be an http(s):// base URL")
    ips = cfg["estate_ips"]
    if not isinstance(ips, list) or not ips or not all(isinstance(i, str) for i in ips):
        raise ProvisionError("config estate_ips must be a non-empty list of addresses")
    for ip in ips:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ProvisionError("config estate_ips holds a value that is not an IP address") \
                from None
    logout = cfg.get("wazuh_logout", True)
    if not isinstance(logout, bool):
        raise ProvisionError("config wazuh_logout must be true or false")
    cfg["wazuh_logout"] = logout
    return cfg


def _plain_base_url(url: str, schemes: tuple[str, ...]) -> bool:
    p = urllib.parse.urlsplit(url)
    return (p.scheme in schemes and bool(p.hostname) and p.path in ("", "/")
            and not p.query and not p.fragment and not p.username and not p.password
            and not url.endswith("/"))


# ---------------------------------------------------------------- container state
def container_state(container: str) -> tuple[str, str]:
    """(SHA-256 of the exact ``{{json .Config.Env}}`` output, ``.State.StartedAt``)."""
    def inspect(fmt: str) -> bytes:
        proc = subprocess.run(["docker", "inspect", "--format", fmt, container],
                              capture_output=True, check=False)
        if proc.returncode != 0:
            raise ProvisionError(f"docker inspect {container} failed (exit {proc.returncode})")
        return proc.stdout
    env = inspect("{{json .Config.Env}}")
    started = inspect("{{.State.StartedAt}}").decode("utf-8", "replace").strip()
    return hashlib.sha256(env).hexdigest(), started


def read_baseline(path: Path) -> tuple[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        raise ProvisionError("n8n container differs from the AT-064 baseline "
                             f"(baseline file {path} missing)") from None
    fields = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip()] = v.strip()
    env, started = fields.get("env_sha256", ""), fields.get("started_at", "")
    if not re.fullmatch(r"[0-9a-f]{64}", env) or not started:
        raise ProvisionError("n8n container differs from the AT-064 baseline "
                             "(baseline file has no env_sha256 or started_at)")
    return env, started


# ---------------------------------------------------------------------- n8n client
class N8n:
    """Public REST API client; every write passes the protection check."""

    def __init__(self, base_url: str, api_key: str, scrub: list[str]) -> None:
        p = urllib.parse.urlsplit(base_url)
        if p.scheme != "http" or p.hostname != "127.0.0.1" or not p.port \
                or p.path not in ("", "/"):
            raise ProvisionError("--n8n-url must be http://127.0.0.1:<port>")
        self.base = base_url.rstrip("/")
        self._key = api_key
        self._scrub = [s for s in scrub if s]
        self.reflex_ids: dict[str, str] = {}  # workflow id -> Reflex name, from list_workflows

    def _clean(self, text: str) -> str:
        for s in self._scrub:
            text = text.replace(s, "<redacted>")
        return text[:200]

    def call(self, method: str, path: str, body: Any | None = None) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("X-N8N-API-KEY", self._key)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(req, timeout=30) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read()
        except (urllib.error.URLError, OSError) as exc:
            raise ProvisionError(f"{method} {path}: n8n unreachable "
                                 f"({exc.__class__.__name__})") from None
        text = raw.decode("utf-8", "replace")
        try:
            return status, json.loads(text) if text else None
        except ValueError:
            return status, text

    def expect(self, method: str, path: str, body: Any | None = None,
               ok: tuple[int, ...] = (200,)) -> Any:
        status, payload = self.call(method, path, body)
        if status not in ok:
            msg = payload.get("message", "") if isinstance(payload, dict) else str(payload or "")
            raise ProvisionError(f"{method} {path} -> {status} {self._clean(str(msg))}")
        return payload

    def write(self, method: str, path: str, body: Any | None = None,
              ok: tuple[int, ...] = (200,)) -> Any:
        """A write call; refuses any workflow that is not a Reflex workflow."""
        m = re.match(r"^/api/v1/workflows(?:/([^/?]+))?", path)
        if m:
            wid = m.group(1)
            if wid is not None:
                if wid in PROTECTED_WORKFLOW_IDS:
                    raise ProvisionError(f"refusing to write protected workflow {wid}")
                if wid not in self.reflex_ids:
                    raise ProvisionError(f"refusing to write workflow {wid}: not a Reflex workflow")
            elif (method != "POST" or not isinstance(body, dict)
                  or body.get("name") not in REFLEX_NAMES):
                raise ProvisionError("refusing to create a workflow that is not a Reflex workflow")
        elif not path.startswith("/api/v1/credentials"):
            raise ProvisionError(f"refusing write to {path}: not a credential or workflow path")
        return self.expect(method, path, body, ok)

    def paged(self, path: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        cursor = None
        for _ in range(1000):
            q = {"limit": "250"}
            if cursor:
                q["cursor"] = cursor
            payload = self.expect("GET", f"{path}?{urllib.parse.urlencode(q)}")
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise ProvisionError(f"GET {path}: unexpected response shape")
            out.extend(x for x in payload["data"] if isinstance(x, dict))
            cursor = payload.get("nextCursor")
            if not cursor:
                return out
        raise ProvisionError(f"GET {path}: too many pages")

    def list_workflows(self) -> list[dict[str, Any]]:
        flows = self.paged("/api/v1/workflows")
        self.reflex_ids = {str(w.get("id")): w.get("name") for w in flows
                           if w.get("name") in REFLEX_NAMES
                           and str(w.get("id")) not in PROTECTED_WORKFLOW_IDS}
        return flows


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # never follow
        return None


# ------------------------------------------------------------------- credentials
def credential_refs(workflow: dict[str, Any]) -> dict[str, str]:
    """{credential id: name} referenced by a workflow's nodes."""
    refs: dict[str, str] = {}
    for node in workflow.get("nodes") or []:
        for ref in ((node or {}).get("credentials") or {}).values():
            if isinstance(ref, dict) and ref.get("id"):
                refs[str(ref["id"])] = str(ref.get("name", ""))
    return refs


def free_name(base: str, taken: set, date: str) -> str:
    if base not in taken:
        return base
    for n in range(1, 100):
        name = f"{base} {date}" if n == 1 else f"{base} {date}-{n}"
        if name not in taken:
            return name
    raise ProvisionError(f"no free credential name for {base!r}")


def create_credentials(api: N8n, sec: dict[str, str], date: str) -> dict[str, tuple[str, str]]:
    """Create the 7.2 credentials; returns {role: (id, name)}."""
    taken = {str(c.get("name")) for c in api.paged("/api/v1/credentials")}
    engine_base = CRED_ENGINE if sec["engine_kid"] == "k1" else f"{CRED_ENGINE} {sec['engine_kid']}"
    plan = [
        ("dispatch", CRED_DISPATCH, "jwtAuth",
         {"keyType": "passphrase", "secret": sec["dispatch_key"], "algorithm": "HS256"}),
        ("engine", engine_base, "jwtAuth",
         {"keyType": "passphrase", "secret": sec["engine_key"], "algorithm": "HS256"}),
        ("wazuh", CRED_WAZUH, "httpBasicAuth",
         {"user": sec["wazuh_user"], "password": sec["wazuh_password"]}),
        ("wazuh_ca", CRED_WAZUH_CA, "httpSslAuth", {"ca": sec["wazuh_ca"]}),
    ]
    created: dict[str, tuple[str, str]] = {}
    for role, base, ctype, data in plan:
        name = free_name(base, taken, date)
        taken.add(name)
        payload = api.write("POST", "/api/v1/credentials", {"name": name, "type": ctype,
                                                             "data": data})
        cid = payload.get("id") if isinstance(payload, dict) else None
        if not cid:
            raise ProvisionError(f"POST /api/v1/credentials ({name}) returned no id")
        created[role] = (str(cid), name)
        print(f"provision: credential created: {name!r} ({ctype}) id {cid}")
    return created


# ---------------------------------------------------------------------- rendering
def render(template: dict[str, Any], creds: dict[str, tuple[str, str]],
           cfg: dict[str, Any]) -> dict[str, Any]:
    config_json = json.dumps({k: cfg[k] for k in ("test_agent_id", "reflex_base_url",
                                                  "wazuh_base_url", "estate_ips")},
                             separators=(",", ":"))
    tokens = {"@@CONFIG_JSON@@": config_json}
    for role, tok in (("dispatch", "DISPATCH"), ("engine", "ENGINE"), ("wazuh", "WAZUH"),
                      ("wazuh_ca", "WAZUH_CA")):
        tokens[f"@@CRED_{tok}_ID@@"] = creds[role][0]
        tokens[f"@@CRED_{tok}_NAME@@"] = creds[role][1]

    def sub(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: sub(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [sub(v) for v in obj]
        if isinstance(obj, str) and obj in tokens:
            return tokens[obj]
        return obj

    wf = sub(template)
    if not cfg["wazuh_logout"]:
        drop_logout(wf)
    text = json.dumps(wf)
    left = sorted(set(TOKEN_RE.findall(text)))
    if left or "@@" in text:
        raise ProvisionError(f"template token(s) left after rendering: {left or ['@@']}")
    for word in FORBIDDEN:
        if word in text:
            raise ProvisionError(f"rendered workflow contains {word!r}")
    if any((n or {}).get("type") in CODE_NODE_TYPES for n in wf.get("nodes") or []):
        raise ProvisionError("rendered workflow contains a Code node")
    return wf


def drop_logout(wf: dict[str, Any]) -> None:
    """P-06.1 found no logout endpoint: remove "Wazuh logout", wire Result to Sign callback."""
    wf["nodes"] = [n for n in wf.get("nodes") or [] if n.get("name") != "Wazuh logout"]
    conns = wf.get("connections") or {}
    conns.pop("Wazuh logout", None)
    if "Result" in conns:
        conns["Result"] = {"main": [[{"node": "Sign callback", "type": "main", "index": 0}]]}


# ----------------------------------------------------------------------- workflow
def upsert(api: N8n, name: str, wf: dict[str, Any], existing: str | None) -> str:
    body = {k: wf[k] for k in ("name", "nodes", "connections", "settings")}
    if body["name"] != name:
        raise ProvisionError(f"template name {body['name']!r} is not {name!r}")
    if existing:
        api.write("PUT", f"/api/v1/workflows/{existing}", body)
        wid = existing
        print(f"provision: workflow updated: {name!r} id {wid}")
    else:
        payload = api.write("POST", "/api/v1/workflows", body)
        wid = str(payload.get("id")) if isinstance(payload, dict) and payload.get("id") else ""
        if not wid:
            raise ProvisionError(f"POST /api/v1/workflows ({name}) returned no id")
        api.reflex_ids[wid] = name
        print(f"provision: workflow created: {name!r} id {wid}")
    api.write("POST", f"/api/v1/workflows/{wid}/activate")
    return wid


def verify_bindings(api: N8n, wid: str, wf: dict[str, Any]) -> dict[str, Any]:
    """Read back: active, and every node references exactly the rendered credential IDs."""
    got = api.expect("GET", f"/api/v1/workflows/{wid}")
    if not isinstance(got, dict) or got.get("active") is not True:
        raise ProvisionError(f"workflow {wid} is not active after activation")
    want = {n["name"]: (n.get("credentials") or {}) for n in wf["nodes"]}
    have = {n.get("name"): (n.get("credentials") or {}) for n in got.get("nodes") or []}
    if set(want) != set(have):
        raise ProvisionError(f"workflow {wid}: node set differs after the write")
    for node, refs in want.items():
        for ctype, ref in refs.items():
            seen = (have[node] or {}).get(ctype) or {}
            if str(seen.get("id")) != str(ref["id"]):
                raise ProvisionError(f"workflow {wid}: node {node!r} references credential "
                                     f"{seen.get('id')!r} for {ctype}, expected {ref['id']!r}")
    return got


def export(got: dict[str, Any], out: Path, fname: str, secrets_: list[str]) -> Path:
    text = json.dumps(got, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
    for s in secrets_:
        if s and s in text:
            raise ProvisionError(f"export {fname} would contain a secret value; not written")
    for word in FORBIDDEN:
        if word in text:
            raise ProvisionError(f"export {fname} contains {word!r}; not written")
    out.mkdir(parents=True, exist_ok=True)
    dest = out / fname
    tmp = out / (fname + ".part")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, dest)
    return dest


# --------------------------------------------------------------------------- main
def run(args: argparse.Namespace) -> int:
    modes = ["act", "rollback"] if args.mode == "all" else [args.mode]
    base_env, base_started = read_baseline(args.baseline)
    before = container_state(args.container)
    if before != (base_env, base_started):
        raise ProvisionError("n8n container differs from the AT-064 baseline")
    print(f"provision: container {args.container} matches the AT-064 baseline "
          f"(StartedAt {before[1]})")

    sec = load_secrets(args.work)
    cfg = load_config(args.config)
    secret_values = [sec["dispatch_key"], sec["engine_key"], sec["wazuh_password"],
                     sec["api_key"]]
    templates = {}
    for mode in modes:
        name, tfile, _ = WORKFLOWS[mode]
        try:
            templates[mode] = json.loads((args.templates / tfile).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise ProvisionError(f"template {tfile} unreadable or not JSON", EXIT_INPUT) from None
    api = N8n(args.n8n_url, sec["api_key"], secret_values)

    flows = api.list_workflows()
    existing: dict[str, str | None] = {}
    old_refs: dict[str, str] = {}
    for mode in modes:
        name = WORKFLOWS[mode][0]
        matches = [w for w in flows if w.get("name") == name]
        if any(str(w.get("id")) in PROTECTED_WORKFLOW_IDS for w in matches):
            raise ProvisionError(f"a protected workflow carries the name {name!r}; refusing")
        if len(matches) > 1:
            raise ProvisionError(f"{len(matches)} workflows are named {name!r}; refusing")
        existing[mode] = str(matches[0]["id"]) if matches else None
        if matches:
            current = api.expect("GET", f"/api/v1/workflows/{matches[0]['id']}")
            old_refs.update(credential_refs(current))

    creds = create_credentials(api, sec, args.date)
    rendered = {mode: render(templates[mode], creds, cfg) for mode in modes}
    results = {}
    for mode in modes:
        name, _, efile = WORKFLOWS[mode]
        wid = upsert(api, name, rendered[mode], existing[mode])
        got = verify_bindings(api, wid, rendered[mode])
        dest = export(got, args.out, efile, secret_values)
        results[mode] = (wid, dest)

    # Old credentials: delete only those no workflow references any more, never one a
    # non-Reflex workflow uses, and only Reflex-named ones.
    in_use: set = set()
    for w in api.list_workflows():
        wid = str(w.get("id"))
        full = w if w.get("nodes") is not None else api.expect("GET", f"/api/v1/workflows/{wid}")
        in_use.update(credential_refs(full))
    new_ids = {cid for cid, _ in creds.values()}
    for cid, cname in sorted(old_refs.items()):
        if cid in new_ids or cid in in_use or not cname.startswith("Reflex "):
            if cid not in new_ids:
                print(f"provision: credential kept (still referenced or not Reflex's): "
                      f"{cname!r} id {cid}")
            continue
        api.write("DELETE", f"/api/v1/credentials/{cid}", ok=(200, 204))
        print(f"provision: old credential deleted: {cname!r} id {cid}")

    after = container_state(args.container)
    if after != before:
        raise ProvisionError("n8n container changed")
    for mode in modes:
        wid, dest = results[mode]
        print(f"provision: {WORKFLOWS[mode][0]!r} id {wid} active; export {dest}")
    print("provision: credentials: " + ", ".join(repr(n) for _, n in creds.values()))
    print(f"provision: container unchanged (Env SHA-256 and StartedAt {after[1]})")
    print(f"Delete the API key reflex-provision-{args.date} in n8n Settings now")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Provision Reflex credentials and workflows "
                                             "in n8n (spec 7.6)")
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--mode", required=True, choices=["act", "rollback", "all"])
    ap.add_argument("--templates", required=True, type=Path)
    ap.add_argument("--config", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--baseline", required=True, type=Path)
    ap.add_argument("--n8n-url", default="http://127.0.0.1:5678")
    ap.add_argument("--container", default="n8n")
    ap.add_argument("--date", default=dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d"),  # noqa: UP017 (3.8)
                    help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[0-9]{8}", args.date):
        ap.error("--date must be YYYYMMDD")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", args.container):
        ap.error("--container must be a container name")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        st = args.work.stat()
    except OSError:
        print(f"provision: work directory {args.work} missing", file=sys.stderr)
        return EXIT_INPUT
    if not args.work.is_dir() or st.st_mode & 0o077:
        print("provision: --work must be a directory with mode 0700", file=sys.stderr)
        return EXIT_INPUT
    try:
        return run(args)
    except ProvisionError as exc:
        print(f"provision: {exc}", file=sys.stderr)
        return exc.code


if __name__ == "__main__":
    sys.exit(main())
