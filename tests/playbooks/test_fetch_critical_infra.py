"""``scripts/ops/fetch-critical-infra.py`` (spec 10.2) [REQ-CISO-009].

No test reaches the network: the fetch and resolve functions are stubs, and
``socket`` and ``urllib`` are patched to fail if anything tries.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import socket
import urllib.request

import pytest

from conftest import ROOT
from reflex.services.allowlist import AllowlistInputError, load_critical

SCRIPT = ROOT / "scripts" / "ops" / "fetch-critical-infra.py"
NOW = dt.datetime(2026, 12, 13, 12, 0, tzinfo=dt.UTC)
FACTS = {
    "reflex-host": {"resolv_conf_nameservers": ["1.1.1.1", "127.0.0.53"],
           "time_sync": {"source": "chronyc -n sources",
                         "values": ["MS Name/IP address  Stratum", "^* 162.159.200.1  3",
                                    "^- 10.0.0.9  2"]},
           "default_route_v4": ["default via 9.9.9.9 dev eth0"],
           "default_route_v6": ["default via fe80::1 dev eth0"]},
    "wazuh-host": {"resolv_conf_nameservers": ["1.1.1.1", "8.8.8.8"]},
}
PUBLISHED = {
    "https://core.telegram.org/resources/cidr.txt":
        "91.108.4.0/22\n# comment\n\n149.154.160.0/20\n2001:b28:f23d::/48\n",
    "https://www.cloudflare.com/ips-v4": "173.245.48.0/20\n162.158.0.0/15\n",
    "https://www.cloudflare.com/ips-v6": "2400:cb00::/32\n",
}
DNS = {"vault.example.com": ["45.77.12.2"], "netbird.example.com": ["45.77.12.2"],
       "relay.example.com": ["203.0.113.9", "45.77.12.1"]}


@pytest.fixture(scope="module")
def mod():
    spec = importlib.util.spec_from_file_location("fetch_critical_infra", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)


def fetch(url: str) -> str:
    return PUBLISHED[url]


def resolve(host: str) -> list[str]:
    return DNS[host]


@pytest.fixture
def facts_file(tmp_path):
    path = tmp_path / "network-facts.json"
    path.write_text(json.dumps(FACTS), encoding="utf-8")
    return path


def _run(mod, facts_file, out, *extra, fetch=fetch, resolve=resolve):
    return mod.main(["--facts", str(facts_file), "--out", str(out), *extra], fetch=fetch,
                    resolve=resolve, now=NOW)


def test_writes_a_file_the_loader_accepts(mod, facts_file, tmp_path, capsys):
    out = tmp_path / "critical-infra.json"
    assert _run(mod, facts_file, out, "--infisical-host", "vault.example.com",
                "--netbird-host", "netbird.example.com",
                "--netbird-host", "relay.example.com") == 0
    assert "wrote" in capsys.readouterr().out
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["version"] == 1 and doc["generated_at"] == "2026-12-13T12:00:00Z"
    entries = load_critical(out, today=NOW.date())
    by_cidr = {e.cidr: e for e in entries}
    assert set(by_cidr) == {
        "1.1.1.1/32", "8.8.8.8/32", "162.159.200.1/32", "9.9.9.9/32",
        "91.108.4.0/22", "149.154.160.0/20", "2001:b28:f23d::/48", "45.77.12.2/32",
        "45.77.12.1/32", "173.245.48.0/20", "162.158.0.0/15", "2400:cb00::/32",
    }  # 127.0.0.53, 10.0.0.9, fe80::1 and 203.0.113.9 are not global: dropped
    assert all(e.fetched_on == NOW.date() for e in entries)
    assert by_cidr["1.1.1.1/32"].source == "host:reflex-host:/etc/resolv.conf"
    assert by_cidr["1.1.1.1/32"].note == "DNS resolver of reflex-host; DNS resolver of wazuh-host"
    assert by_cidr["162.159.200.1/32"].source == "host:reflex-host:chronyc -n sources"
    assert by_cidr["9.9.9.9/32"].source == "host:reflex-host:ip -4 route show default"
    assert by_cidr["149.154.160.0/20"].source == "https://core.telegram.org/resources/cidr.txt"
    shared = by_cidr["45.77.12.2/32"]  # Infisical and NetBird resolve to one address
    assert shared.source == "dns:vault.example.com"
    assert "Infisical endpoint (vault.example.com)" in shared.note
    assert "netbird.example.com" in shared.note
    assert by_cidr["45.77.12.1/32"].source == "dns:relay.example.com"


def test_dry_run_prints_and_writes_nothing(mod, facts_file, tmp_path, capsys):
    out = tmp_path / "critical-infra.json"
    assert _run(mod, facts_file, out, "--dry-run") == 0
    assert not out.exists()
    assert json.loads(capsys.readouterr().out)["version"] == 1


@pytest.mark.parametrize("broken", ["fetch", "resolve", "empty", "host_bits", "bad_host"])
def test_any_bad_source_fails_and_keeps_the_old_file(mod, facts_file, tmp_path, capsys, broken):
    out = tmp_path / "critical-infra.json"
    out.write_text("OLD", encoding="utf-8")
    fetcher, resolver, extra = fetch, resolve, ()
    if broken == "fetch":
        def fetcher(url):
            raise mod.CollectError(f"{url}: HTTP 503")
    elif broken == "resolve":
        extra = ("--infisical-host", "vault.example.com")

        def resolver(host):
            raise mod.CollectError(f"dns:{host}: gaierror")
    elif broken == "empty":
        def fetcher(url):
            return "# nothing\n" if "telegram" in url else PUBLISHED[url]
    elif broken == "host_bits":
        def fetcher(url):
            return "173.245.48.1/20\n" if url.endswith("ips-v4") else PUBLISHED[url]
    else:
        extra = ("--infisical-host", "vault example com")
    assert _run(mod, facts_file, out, *extra, fetch=fetcher, resolve=resolver) == 1
    assert out.read_text(encoding="utf-8") == "OLD"
    assert capsys.readouterr().err.startswith("fetch-critical-infra: ")


def test_usage_errors_exit_64(mod, facts_file, tmp_path):
    assert mod.main(["--no-such-flag"], fetch=fetch, resolve=resolve, now=NOW) == 64


def test_missing_facts_file_fails(mod, tmp_path):
    out = tmp_path / "x.json"
    assert _run(mod, tmp_path / "absent.json", out) == 1 and not out.exists()


def test_https_only_and_no_redirects(mod):
    with pytest.raises(mod.CollectError, match="only https"):
        mod.https_fetch("http://core.telegram.org/resources/cidr.txt")
    req = urllib.request.Request("https://www.cloudflare.com/ips-v4")
    with pytest.raises(mod.CollectError, match="redirect 301 refused"):
        mod._NoRedirect().redirect_request(req, None, 301, "Moved", {}, "https://evil.example/")


def test_validate_rejects_duplicates_and_future_dates(mod):
    entry = {"cidr": "1.1.1.1/32", "note": "x", "source": "host:reflex-host:/etc/resolv.conf",
             "fetched_on": "2026-12-13"}
    doc = {"version": 1, "generated_at": "2026-12-13T00:00:00Z", "entries": [entry, entry]}
    with pytest.raises(mod.CollectError, match="duplicate"):
        mod.validate(doc, NOW.date())
    doc["entries"] = [dict(entry, fetched_on="2026-12-14")]
    with pytest.raises(mod.CollectError, match="future"):
        mod.validate(doc, NOW.date())


def test_the_committed_seed_is_valid_and_global_only():
    import ipaddress

    path = ROOT / "seeds" / "critical-infra.json"
    try:
        entries = load_critical(path, today=dt.date.today())
    except AllowlistInputError as exc:  # pragma: no cover - the assertion message
        raise AssertionError(str(exc)) from None
    assert entries and all(ipaddress.ip_network(e.cidr).is_global for e in entries)
