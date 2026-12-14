"""Source-address parsing for intake (spec 5.4.3) [REQ-INTAKE-003, REQ-PB-004, REQ-SEC-012].

``data.srcip`` is accepted only as a string of at most 64 characters that
:func:`ipaddress.ip_address` parses exactly: no surrounding whitespace, no
zone ID (``%``), no leading zeros (Python 3.12 already rejects them). An
IPv4-mapped IPv6 address is stored as its IPv4 form. Any other value is kept
as ``srcip_raw`` (first 256 characters of ``str(value)``) with
``srcip_invalid`` set, and such an alert is never eligible for P1.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Final

SRCIP_MAX_CHARS: Final = 64
SRCIP_RAW_MAX_CHARS: Final = 256

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True)
class SrcIp:
    """The stored form of ``data.srcip``.

    ``address`` is the canonical address when valid; ``invalid`` and ``raw``
    follow the ``alerts`` CHECK ``NOT srcip_invalid OR srcip IS NULL``.
    """

    address: IPAddress | None
    invalid: bool
    raw: str | None

    @property
    def text(self) -> str | None:
        """Canonical text of the address, or ``None``."""
        return None if self.address is None else str(self.address)


ABSENT: Final = SrcIp(address=None, invalid=False, raw=None)


def parse_address(value: Any) -> IPAddress | None:
    """Return the canonical address for an exactly parseable string, else ``None``."""
    if not isinstance(value, str) or not value or len(value) > SRCIP_MAX_CHARS:
        return None
    if not value.isascii() or "%" in value or value != value.strip():
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def parse_srcip(present: bool, value: Any = None) -> SrcIp:
    """Classify ``data.srcip``: absent, valid, or stored invalid (5.4.3)."""
    if not present:
        return ABSENT
    address = parse_address(value)
    if address is not None:
        return SrcIp(address=address, invalid=False, raw=None)
    return SrcIp(address=None, invalid=True, raw=str(value)[:SRCIP_RAW_MAX_CHARS])


# --------------------------------------------------------------------------
# Proposal keys (spec 10.3) [REQ-PB-004, REQ-PB-010] (WP-12)
# --------------------------------------------------------------------------
IPV6_KEY_PREFIX: Final = 64


def canonical(value: str | IPAddress) -> IPAddress:
    """``ipaddress.ip_address(s)``, IPv4-mapped IPv6 converted to IPv4 (10.3).

    Raises :class:`ValueError` for anything that is not an address.
    """
    address = value if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address) \
        else ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def srcip_key(value: str | IPAddress) -> str:
    """The IPv4 text, or for IPv6 the ``/64`` network text (checks 6 and 7, REQ-PB-010)."""
    address = canonical(value)
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    return str(ipaddress.ip_network(f"{address}/{IPV6_KEY_PREFIX}", strict=False))
