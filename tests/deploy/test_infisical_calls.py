"""Static scan of every Infisical caller (spec 11.1 "Rules every caller follows").

[REQ-CISO-024, REQ-SEC-007, REQ-SEC-008]

Scans ``deploy/``, ``scripts/wazuh-host/``, ``scripts/live/`` and ``scripts/preflight/``:

1. no ``infisical`` CLI invocation outside ``deploy/common/infisical-access.sh``,
   except the P-11.1 check (``scripts/preflight/p11-1-infisical-destination.sh``),
   whose negative controls call the CLI on purpose;
2. no credential file (``/etc/reflex/infisical/*`` or ``*.env``) sourced with a
   bare ``.`` or ``source`` outside ``infisical_login``;
3. no ``|| : >`` or other empty-file fallback after a fetch;
4. no ``export NAME="$(…)"`` (its status would mask a failed command);
5. the CLI's stderr is never redirected to ``/dev/null``;
6. every fetch goes through ``infisical_get`` with an exact name, never an
   ``export`` of a folder.

Each rule is also run against a crafted bad line, so the scan cannot pass vacuously.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from deploy_support import ROOT

pytestmark = [pytest.mark.wp11, pytest.mark.at("AT-021"), pytest.mark.at("AT-076")]

SCAN_DIRS = ("deploy", "scripts/wazuh-host", "scripts/live", "scripts/preflight")
ACCESS_BLOCK = "deploy/common/infisical-access.sh"
P11_1_CHECK = "scripts/preflight/p11-1-infisical-destination.sh"
SKIP_PARTS = {"__pycache__", "out"}

SUBCOMMANDS = (
    r"(?:login|secrets|export|run|init|user|vault|token|agent|scan|folders|"
    r"dynamic-secrets|service-token|bootstrap|ssh|kmip|reset|--version|-v)"
)
SHELL_CALL = re.compile(rf"(?:^|[\s;&|(`$]|\$\()infisical\s+{SUBCOMMANDS}\b")
PY_CALL = re.compile(r"""["']infisical["']\s*,""")
SOURCE_CRED = re.compile(
    r"(?:^|[;&|]\s*|\s)(?:\.|source)\s+[\"']?[^\s;]*"
    r"(?:/etc/reflex/infisical/|\.env\b|\$f\b|\$cred\b)"
)
EMPTY_FALLBACK = re.compile(r"\|\|\s*(?::|true)?\s*>|\|\|\s*(?::|true)\s*[;&]+\s*:?\s*>")
EXPORT_SUBST = re.compile(r"\bexport\s+[A-Za-z_][A-Za-z0-9_]*=[\"']?\$\(")
DEVNULL_ERR = re.compile(r"2>\s*/dev/null|&>\s*/dev/null|>\s*/dev/null\s+2>&1")
FETCH_CALL = re.compile(r"\binfisical_(?:get|login)\b")
FOLDER_EXPORT = re.compile(r"\binfisical\s+export\b|secrets\s+(?:list|export)\b")


def _strip_comment(line: str) -> str:
    """Drop a shell comment (a '#' at the start or after whitespace, outside quotes)."""
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
    return "".join(out)


def scanned_files() -> list[Path]:
    files = []
    for d in SCAN_DIRS:
        base = ROOT / d
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or SKIP_PARTS & set(p.relative_to(ROOT).parts):
                continue
            if p.suffix in (".sh", ".py", ".bash") or p.read_bytes()[:2] == b"#!":
                files.append(p)
    return files


def violations(rel: str, text: str) -> list[str]:
    found = []
    is_py = rel.endswith(".py")
    in_login = False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw if is_py else _strip_comment(raw)
        if is_py:
            line = re.sub(r"^\s*#.*$", "", line)
        where = f"{rel}:{n}"
        if not is_py and re.match(r"\s*infisical_login\(\)\s*\{", line):
            in_login = True
        elif in_login and re.match(r"^\}", line):
            in_login = False
        calls_cli = bool(SHELL_CALL.search(line)) or (is_py and bool(PY_CALL.search(line)))
        if calls_cli and rel not in (ACCESS_BLOCK, P11_1_CHECK):
            found.append(f"{where}: infisical CLI invoked outside the access block")
        if not is_py and SOURCE_CRED.search(line) and not (rel == ACCESS_BLOCK and in_login):
            found.append(f"{where}: credential file sourced outside infisical_login")
        if not is_py and FETCH_CALL.search(line) and EMPTY_FALLBACK.search(line):
            found.append(f"{where}: empty-file fallback after a fetch")
        if not is_py and re.search(r"\|\|\s*:\s*>", line):
            found.append(f"{where}: '|| : >' empty-file fallback")
        if not is_py and EXPORT_SUBST.search(line):
            found.append(f'{where}: export NAME="$(...)" masks a failed command')
        if (
            (calls_cli or FETCH_CALL.search(line))
            and DEVNULL_ERR.search(line)
            and rel != P11_1_CHECK
        ):
            found.append(f"{where}: CLI stderr redirected to /dev/null")
        if FOLDER_EXPORT.search(line):
            found.append(f"{where}: folder export or listing instead of an exact-name get")
    return found


def test_scan_covers_the_known_callers():
    rels = {str(p.relative_to(ROOT)) for p in scanned_files()}
    for expected in (
        ACCESS_BLOCK,
        "deploy/reflex-host/render-secrets.sh",
        "deploy/wazuh-host/render-intake-key.sh",
        "deploy/reflex-host/deploy.sh",
    ):
        assert expected in rels


def test_no_caller_breaks_the_rules():
    problems = []
    for p in scanned_files():
        problems += violations(
            str(p.relative_to(ROOT)), p.read_text(encoding="utf-8", errors="replace")
        )
    assert problems == []


def test_access_block_carries_domain_and_project_on_every_call():
    text = (ROOT / ACCESS_BLOCK).read_text(encoding="utf-8")
    calls = [ln for ln in text.splitlines() if SHELL_CALL.search(_strip_comment(ln))]
    assert len(calls) == 2  # login and secrets get
    joined = text.replace("\\\n", " ")
    for m in re.finditer(r"infisical (login|secrets get)[^\n]*", joined):
        assert '--domain "$INFISICAL_API_URL"' in m.group(0)
    get = re.search(r"infisical secrets get[^\n]*", joined).group(0)
    assert '--projectId "$INFISICAL_PROJECT_ID"' in get and '--env "${REFLEX_VAULT_ENV:-prod}"' in get
    assert "^https://" in text and "REFLEX_VAULT_URL=$(sed -n" in text  # site value, https only
    assert '[ "$INFISICAL_API_URL" = "$REFLEX_VAULT_URL" ]' in text
    assert "unset INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET" in text


def test_render_scripts_source_the_installed_access_block():
    for rel, path in (
        ("deploy/reflex-host/render-secrets.sh", "/opt/reflex/bin/infisical-access.sh"),
        ("deploy/wazuh-host/render-intake-key.sh", "/opt/reflex-ops/infisical-access.sh"),
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert re.search(rf"^\. {re.escape(path)}\b", text, re.M), rel


@pytest.mark.parametrize(
    "bad, rule",
    [
        ("tok=$(infisical login --method=universal-auth --plain)", "outside the access block"),
        ('subprocess.run(["infisical", "secrets", "get", "X"])', "outside the access block"),
        (". /etc/reflex/infisical/reflex-runtime.env", "sourced outside infisical_login"),
        ('source "$cred"', "sourced outside infisical_login"),
        ('infisical_get X /p "$d" || : > "$d"', "empty-file fallback"),
        ('fetch_it || : > "$WORK/x"', "'|| : >'"),
        ('export TOKEN="$(get_token)"', "masks a failed command"),
        ('infisical_get X /p "$d" 2>/dev/null', "stderr redirected"),
        ("infisical export --env prod --path /reflex/runtime", "folder export"),
    ],
)
def test_each_rule_catches_a_crafted_violation(bad, rule):
    rel = "deploy/py/x.py" if bad.startswith("subprocess") else "deploy/reflex-host/x.sh"
    found = violations(rel, bad + "\n")
    assert any(rule in f for f in found), found


def test_comments_and_the_access_block_itself_are_not_violations():
    assert violations("deploy/reflex-host/x.sh", "# never run: infisical export --path /x\n") == []
    text = (ROOT / ACCESS_BLOCK).read_text(encoding="utf-8")
    assert violations(ACCESS_BLOCK, text) == []


# Erratum E-07: CLI telemetry is off for every Reflex caller. The opt-out spelling is the one
# `infisical --help` prints for CLI 0.45.21 ("INFISICAL_DISABLE_TELEMETRY=1 or DO_NOT_TRACK=1").
TELEMETRY_OFF = re.compile(r"^export INFISICAL_DISABLE_TELEMETRY=1 DO_NOT_TRACK=1$", re.M)
TELEMETRY_CALLERS = (
    "deploy/reflex-host/render-secrets.sh",
    "deploy/wazuh-host/render-intake-key.sh",
    "deploy/deadman/render-notify.sh",
    "scripts/wazuh-host/provision-n8n-reflex.sh",
    "scripts/live/lib/common.sh",
    "scripts/live/lib/identity-matrix-remote.sh",
    "scripts/live/at021-render-review.sh",
    "scripts/preflight/p11-0-path-scope.sh",
    P11_1_CHECK,
)


def test_access_block_turns_cli_telemetry_off_before_any_call():
    text = (ROOT / ACCESS_BLOCK).read_text(encoding="utf-8")
    m = TELEMETRY_OFF.search(text)
    assert m, "access block must export INFISICAL_DISABLE_TELEMETRY=1 DO_NOT_TRACK=1"
    first_fn = text.index("infisical_login() {")
    assert m.start() < first_fn  # top level: in force as soon as the block is sourced


def test_every_infisical_caller_sources_the_access_block():
    for rel in TELEMETRY_CALLERS:
        if rel.startswith(("scripts/live/", "scripts/preflight/")) and not (ROOT / rel).exists():
            continue  # operator-only drivers, not part of every checkout
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert re.search(r"^\s*\. [^\n]*infisical-access\.sh", text, re.M), rel
        assert "-u INFISICAL_DISABLE_TELEMETRY" not in text, rel
        assert "-u DO_NOT_TRACK" not in text, rel


def test_every_script_that_runs_the_cli_is_a_telemetry_caller():
    """A new direct caller of the CLI must be listed above (and source the access block)."""
    for p in scanned_files():
        rel = str(p.relative_to(ROOT))
        text = p.read_text(encoding="utf-8", errors="replace")
        uses = any(SHELL_CALL.search(_strip_comment(ln)) for ln in text.splitlines()) or bool(
            FETCH_CALL.search(text)
        )
        real = str(p.resolve().relative_to(ROOT))  # scripts/wazuh-host/render-intake-key.sh is a symlink
        if uses and real != ACCESS_BLOCK and p.suffix == ".sh":
            assert real in TELEMETRY_CALLERS, rel
