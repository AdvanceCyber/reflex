"""Key rings and single keys for machine credentials (spec 5.3.1, 5.3.2) [REQ-SEC-004].

Ring grammar (one line, ASCII, no whitespace)::

    ring = "v1" ";" "active=" kid 1*( ";" kid "=" key )
    kid  = "k" 1*4DIGIT
    key  = 43*86( ALPHA / DIGIT / "-" / "_" )

Rules: the active kid must be listed, kids are unique, at most four entries;
every entry verifies, only the active entry signs. A single-key secret is just
``key``. Key bytes are the ASCII bytes of the base64url string itself (A-10).

A violation raises :class:`KeyringError`, whose message never contains key
material; services turn it into exit 78 at startup.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from reflex.constants import KEY_RE, KEYRING_MAX_ENTRIES, KEYRING_VERSION, KID_RE


class KeyringError(ValueError):
    """A ring or single key does not follow section 5.3.1. Carries no key material."""


@dataclass(frozen=True)
class KeyRing:
    """A parsed ring. ``keys`` keeps the order of the secret; ``active`` signs."""

    active: str
    _keys: Mapping[str, bytes] = field(repr=False)

    @property
    def kids(self) -> tuple[str, ...]:
        """Key IDs in ring order."""
        return tuple(self._keys)

    @property
    def active_key(self) -> bytes:
        """The signing key."""
        return self._keys[self.active]

    def get(self, kid: str) -> bytes | None:
        """The key for ``kid``, or ``None`` if the ring does not list it."""
        return self._keys.get(kid)

    def __contains__(self, kid: object) -> bool:
        return kid in self._keys

    def __len__(self) -> int:
        return len(self._keys)

    def candidates(self) -> Iterator[tuple[str, bytes]]:
        """Every entry, active first, for verification without a key ID (5.3.2)."""
        yield self.active, self._keys[self.active]
        for kid, key in self._keys.items():
            if kid != self.active:
                yield kid, key

    def select(self, kid: str | None) -> list[tuple[str, bytes]]:
        """Verification keys for a presented key ID (5.3.2).

        ``None`` (no key ID presented): every entry, active first. A listed kid:
        that entry only. An unlisted kid: no entry (the caller answers 403).
        """
        if kid is None:
            return list(self.candidates())
        key = self._keys.get(kid)
        return [] if key is None else [(kid, key)]

    def describe(self) -> dict[str, object]:
        """Kids and the active kid, never key material (``reflex keys status``)."""
        return {"active": self.active, "kids": list(self._keys)}

    def __repr__(self) -> str:
        return f"KeyRing(active={self.active!r}, kids={list(self._keys)!r})"


def _check_ascii_line(value: str, what: str) -> None:
    if not isinstance(value, str):
        raise KeyringError(f"{what}: not a string")
    if not value:
        raise KeyringError(f"{what}: empty")
    if not value.isascii():
        raise KeyringError(f"{what}: non-ASCII characters")
    if any(ch.isspace() for ch in value):
        raise KeyringError(f"{what}: contains whitespace")


def parse(value: str, *, name: str = "keyring") -> KeyRing:
    """Parse a ring secret value. ``name`` labels errors (e.g. the secret file name)."""
    _check_ascii_line(value, name)
    parts = value.split(";")
    if parts[0] != KEYRING_VERSION:
        raise KeyringError(f"{name}: must start with '{KEYRING_VERSION};'")
    if len(parts) < 2 or not parts[1].startswith("active="):
        raise KeyringError(f"{name}: second field must be 'active=<kid>'")
    active = parts[1][len("active="):]
    if not KID_RE.fullmatch(active):
        raise KeyringError(f"{name}: active kid is not of the form k<1-4 digits>")
    entries = parts[2:]
    if not entries:
        raise KeyringError(f"{name}: no key entries")
    if len(entries) > KEYRING_MAX_ENTRIES:
        raise KeyringError(f"{name}: {len(entries)} entries, at most {KEYRING_MAX_ENTRIES}")
    keys: dict[str, bytes] = {}
    for index, entry in enumerate(entries, 1):
        kid, sep, key = entry.partition("=")
        if not sep:
            raise KeyringError(f"{name}: entry {index} is not '<kid>=<key>'")
        if not KID_RE.fullmatch(kid):
            raise KeyringError(f"{name}: entry {index} kid is not of the form k<1-4 digits>")
        if kid in keys:
            raise KeyringError(f"{name}: duplicate kid {kid}")
        if not KEY_RE.fullmatch(key):
            raise KeyringError(
                f"{name}: key for {kid} must be 43-86 base64url characters without padding"
            )
        keys[kid] = key.encode("ascii")
    if active not in keys:
        raise KeyringError(f"{name}: active kid {active} is not listed")
    return KeyRing(active=active, _keys=MappingProxyType(keys))


def parse_single(value: str, *, name: str = "key") -> bytes:
    """Parse a single-key secret (``key`` only, no ``v1;`` prefix); returns its bytes."""
    _check_ascii_line(value, name)
    if not KEY_RE.fullmatch(value):
        raise KeyringError(f"{name}: must be 43-86 base64url characters without padding")
    return value.encode("ascii")
