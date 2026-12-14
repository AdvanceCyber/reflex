"""Secret files under /run/secrets (spec 1.3, 11.2) [REQ-SEC-008, REQ-SEC-009].

Secrets reach containers only as files, never as environment variables. A file
holds one value on one line; one trailing newline is stripped. An empty file
means "absent" (the optional enrichment keys always exist and are empty when
the provider has no key). Every loaded value is registered with
:mod:`reflex.logs` so the redaction filter also masks it verbatim.

Errors name the file, never its contents.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from reflex import logs

DEFAULT_SECRETS_DIR = Path("/run/secrets")
MAX_SECRET_BYTES = 64 * 1024
_NAME_RE = re.compile(r"[a-z0-9_]{1,64}")


class SecretFileError(Exception):
    """A secret file is missing, empty when required, or malformed."""


def read_secret(name: str, directory: Path | str = DEFAULT_SECRETS_DIR) -> str | None:
    """Return the value of secret file ``name``, or ``None`` if the file is empty.

    Raises :class:`SecretFileError` if the file is missing or unreadable, larger
    than 64 KiB, not UTF-8, or holds more than one line or a NUL byte.
    """
    if not _NAME_RE.fullmatch(name):
        raise SecretFileError(f"invalid secret file name {name!r}")
    path = Path(directory) / name
    try:
        # The rendered files are regular files (11.3); refuse a symlink in their place.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(MAX_SECRET_BYTES + 1)
    except FileNotFoundError:
        raise SecretFileError(f"secret file {name} is missing") from None
    except OSError as exc:
        raise SecretFileError(
            f"secret file {name} is unreadable ({exc.__class__.__name__})"
        ) from None
    if len(raw) > MAX_SECRET_BYTES:
        raise SecretFileError(f"secret file {name} is larger than {MAX_SECRET_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SecretFileError(f"secret file {name} is not UTF-8") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if "\n" in text or "\r" in text or "\x00" in text:
        raise SecretFileError(f"secret file {name} must hold a single line")
    if text == "":
        return None
    logs.register_secret_value(text)
    return text


def require_secret(name: str, directory: Path | str = DEFAULT_SECRETS_DIR) -> str:
    """Like :func:`read_secret`, but an empty file is an error."""
    value = read_secret(name, directory)
    if value is None:
        raise SecretFileError(f"secret file {name} is empty")
    return value
