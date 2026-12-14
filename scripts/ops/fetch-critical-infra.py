#!/usr/bin/env python3
"""Refresh ``seeds/critical-infra.json`` (spec 10.2) [REQ-CISO-009, REQ-PB-005].

Runs on the builder's machine, never inside Reflex; standard library only.
It collects one group per REQ-CISO-009 bullet and writes the 10.2 format
(``version`` 1, ``generated_at``, ``entries`` of exactly ``cidr``, ``note``,
``source``, ``fetched_on``) with today's ``fetched_on`` for every entry it
refreshed. The diff is reviewed and committed; on the Reflex host, ``reflex
allowlist sync-critical`` loads the copy baked into the image.

Groups and sources:

- DNS resolvers, NTP sources and default gateways of your own hosts, from an
  optional ``--facts`` JSON file keyed by host name (``source``
  ``host:<name>:<file or command>``); the shipped seed has none, because they
  describe one site;
- Telegram Bot API ranges: ``https://core.telegram.org/resources/cidr.txt``;
- Cloudflare published ranges: ``https://www.cloudflare.com/ips-v4`` and
  ``https://www.cloudflare.com/ips-v6``;
- optionally the vault endpoint (``--infisical-host``) and the mesh management,
  signal and relay hosts (``--netbird-host``): their A and AAAA records
  (``source`` ``dns:<host>``), each as /32 or /128.

Addresses that are not global (a resolver on ``127.0.0.53``, the mesh range
``100.64.0.0/10``) are left out: the built-in rule of 10.3 already covers
them. HTTPS fetches use a 10 s timeout and never follow a redirect. Exit codes:
0 written (or printed with ``--dry-run``), 1 a fetch, lookup or validation
failed (nothing written), 64 usage.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import socket
import sys
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUT = ROOT / "seeds" / "critical-infra.json"
TELEGRAM_URL = "https://core.telegram.org/resources/cidr.txt"
CLOUDFLARE_URLS = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")
TIMEOUT_S = 10
MAX_BODY = 1024 * 1024
NOTE_MAX = 200
HOST_RE = re.compile(r"(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}")
GATEWAY_RE = re.compile(r"^default via (\S+)")
CHRONY_RE = re.compile(r"^\^[*+\-?x~ ]\s*(\S+)")
EX_OK, EX_FAIL, EX_USAGE = 0, 1, 64

Fetch = Callable[[str], str]
Resolve = Callable[[str], list[str]]


class CollectError(Exception):
    """A source could not be read or holds an invalid value."""


# --------------------------------------------------------------------------
# Network primitives (replaced by stubs in tests)
# --------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802 (stdlib API)
        raise CollectError(f"{req.full_url}: redirect {code} refused")


def https_fetch(url: str) -> str:
    """GET ``url`` over HTTPS: 10 s timeout, no redirect, 1 MiB cap, 200 only."""
    if not url.startswith("https://"):
        raise CollectError(f"{url}: only https:// sources are fetched")
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(url, headers={"User-Agent": "reflex-fetch-critical-infra"})
    try:
        with opener.open(request, timeout=TIMEOUT_S) as resp:
            if resp.status != 200:
                raise CollectError(f"{url}: HTTP {resp.status}")
            body = resp.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        raise CollectError(f"{url}: HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise CollectError(f"{url}: {type(exc).__name__}") from None
    if len(body) > MAX_BODY:
        raise CollectError(f"{url}: body larger than {MAX_BODY} bytes")
    return body.decode("utf-8")


def dns_resolve(host: str) -> list[str]:
    """A and AAAA records of ``host`` (sorted, unique)."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise CollectError(f"dns:{host}: {type(exc).__name__}") from None
    return sorted({info[4][0] for info in infos})


# --------------------------------------------------------------------------
# Collection
# --------------------------------------------------------------------------
Entry = dict[str, str]


def _network(value: str, where: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        if "/" in value:
            return ipaddress.ip_network(value, strict=True)
        return ipaddress.ip_network(ipaddress.ip_address(value))
    except ValueError:
        raise CollectError(f"{where}: {value!r} is not a normalised address or CIDR") from None


def _keep(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Only global ranges: the 10.3 built-in rule covers every non-global address."""
    return net.is_global


def _entry(net, note: str, source: str, today: dt.date) -> Entry:
    return {"cidr": str(net), "note": note[:NOTE_MAX], "source": source,
            "fetched_on": today.isoformat()}


def published_list(fetch: Fetch, url: str, note: str, today: dt.date) -> list[Entry]:
    """One CIDR per line (blank lines and ``#`` comments ignored)."""
    out = []
    for line in fetch(url).splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        net = _network(text, url)
        if _keep(net):
            out.append(_entry(net, note, url, today))
    if not out:
        raise CollectError(f"{url}: no ranges")
    return out


def resolved_hosts(resolve: Resolve, hosts: Iterable[str], note: str, today: dt.date
                   ) -> list[Entry]:
    out = []
    for host in hosts:
        if not HOST_RE.fullmatch(host):
            raise CollectError(f"{host!r} is not a host name")
        addresses = resolve(host)
        if not addresses:
            raise CollectError(f"dns:{host}: no address")
        for address in addresses:
            net = _network(address, f"dns:{host}")
            if _keep(net):
                out.append(_entry(net, f"{note} ({host})", f"dns:{host}", today))
    return out


def host_facts(facts: dict, today: dt.date) -> list[Entry]:
    """Resolvers, NTP sources and default gateways recorded by H2-F, P-07.2 and P-03.3."""
    out: list[Entry] = []
    for host in sorted(facts):
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", host):
            raise CollectError(f"facts: {host!r} is not a host name")
        data = facts.get(host)
        if not isinstance(data, dict):
            continue
        for value in data.get("resolv_conf_nameservers") or []:
            net = _network(str(value), f"{host} resolv.conf")
            if _keep(net):
                out.append(_entry(net, f"DNS resolver of {host}", f"host:{host}:/etc/resolv.conf",
                                  today))
        time_sync = data.get("time_sync")
        if isinstance(time_sync, dict):
            command = str(time_sync.get("source") or "chronyc -n sources")
            for line in time_sync.get("values") or []:
                match = CHRONY_RE.match(str(line))
                if not match:
                    continue
                net = _network(match.group(1), f"{host} {command}")
                if _keep(net):
                    out.append(_entry(net, f"NTP source of {host}", f"host:{host}:{command}",
                                      today))
        for family, key in (("-4", "default_route_v4"), ("-6", "default_route_v6")):
            for line in data.get(key) or []:
                match = GATEWAY_RE.match(str(line))
                if not match:
                    continue
                net = _network(match.group(1), f"{host} default route")
                if _keep(net):
                    out.append(_entry(net, f"Default gateway of {host}",
                                      f"host:{host}:ip {family} route show default", today))
    return out


def merge(groups: Sequence[list[Entry]]) -> list[Entry]:
    """Concatenate in group order, sorted inside each group.

    A CIDR listed by several groups appears once (the loader rejects duplicates):
    the first entry keeps its source, and later notes are appended to its note
    while the result fits in NOTE_MAX characters, so every group stays visible.
    """
    by_cidr: dict[str, Entry] = {}
    out: list[Entry] = []
    for group in groups:
        for entry in sorted(group, key=lambda e: (ipaddress.ip_network(e["cidr"]).version,
                                                  ipaddress.ip_network(e["cidr"]))):
            first = by_cidr.get(entry["cidr"])
            if first is None:
                kept = dict(entry)
                by_cidr[entry["cidr"]] = kept
                out.append(kept)
                continue
            joined = f"{first['note']}; {entry['note']}"
            if entry["note"] not in first["note"] and len(joined) <= NOTE_MAX:
                first["note"] = joined
    return out


def collect(facts: dict, *, fetch: Fetch, resolve: Resolve, today: dt.date,
            infisical_host: str, netbird_hosts: Sequence[str]) -> list[Entry]:
    """Every group of 10.2, merged."""
    groups = [
        host_facts(facts, today),
        published_list(fetch, TELEGRAM_URL, "Telegram Bot API", today),
        resolved_hosts(resolve, [infisical_host] if infisical_host else [],
                       "Infisical endpoint", today),
        resolved_hosts(resolve, netbird_hosts, "NetBird management, signal or relay", today),
    ]
    groups += [published_list(fetch, url, "Cloudflare published range", today)
               for url in CLOUDFLARE_URLS]
    return merge(groups)


def validate(doc: dict, today: dt.date) -> None:
    """The 10.2 loader rules (``reflex.services.allowlist.load_critical``), restated."""
    if doc.get("version") != 1 or not isinstance(doc.get("entries"), list) \
            or not isinstance(doc.get("generated_at"), str):
        raise CollectError("document shape")
    seen = set()
    for entry in doc["entries"]:
        if set(entry) != {"cidr", "note", "source", "fetched_on"}:
            raise CollectError(f"entry keys {sorted(entry)}")
        if str(ipaddress.ip_network(entry["cidr"], strict=True)) != entry["cidr"]:
            raise CollectError(f"{entry['cidr']} is not normalised")
        if not 1 <= len(entry["note"]) <= NOTE_MAX or not entry["note"].isprintable():
            raise CollectError(f"{entry['cidr']}: bad note")
        if not entry["source"] or not entry["source"].isprintable():
            raise CollectError(f"{entry['cidr']}: bad source")
        if dt.date.fromisoformat(entry["fetched_on"]) > today:
            raise CollectError(f"{entry['cidr']}: fetched_on in the future")
        if entry["cidr"] in seen:
            raise CollectError(f"duplicate {entry['cidr']}")
        seen.add(entry["cidr"])


def build(facts: dict, *, fetch: Fetch, resolve: Resolve, now: dt.datetime,
          infisical_host: str, netbird_hosts: Sequence[str]) -> dict:
    today = now.date()
    doc = {
        "version": 1,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": collect(facts, fetch=fetch, resolve=resolve, today=today,
                           infisical_host=infisical_host, netbird_hosts=netbird_hosts),
    }
    validate(doc, today)
    return doc


def write_atomic(path: Path, doc: dict) -> None:
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".critical-infra.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def main(argv: Sequence[str] | None = None, *, fetch: Fetch = https_fetch,
         resolve: Resolve = dns_resolve, now: dt.datetime | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--facts", type=Path, default=None,
                        help="JSON of host-local network facts, keyed by host name (optional)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--infisical-host", default="",
                        help="host name in INFISICAL_API_URL of the render environment (optional)")
    parser.add_argument("--netbird-host", action="append", dest="netbird_hosts",
                        help="NetBird management, signal or relay host (repeatable)")
    parser.add_argument("--dry-run", action="store_true", help="print, do not write")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EX_USAGE if exc.code else EX_OK
    try:
        facts = json.loads(args.facts.read_text(encoding="utf-8")) if args.facts else {}
        if not isinstance(facts, dict):
            raise CollectError(f"{args.facts}: not a JSON object")
        doc = build(facts, fetch=fetch, resolve=resolve,
                    now=now or dt.datetime.now(dt.UTC),
                    infisical_host=args.infisical_host,
                    netbird_hosts=tuple(args.netbird_hosts or ()))
    except (CollectError, OSError, ValueError) as exc:
        sys.stderr.write(f"fetch-critical-infra: {exc}\n")
        return EX_FAIL
    if args.dry_run:
        sys.stdout.write(json.dumps(doc, indent=2) + "\n")
    else:
        write_atomic(args.out, doc)
        sys.stdout.write(f"wrote {len(doc['entries'])} entries to {args.out}\n")
    return EX_OK


if __name__ == "__main__":
    sys.exit(main())
