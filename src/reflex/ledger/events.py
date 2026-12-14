"""Ledger events and their schema check (spec 3.8) [REQ-LED-005, REQ-LED-007].

``schemas/ledger-events.json`` lists, for every event type, the allowed
subject keys and the payload fields: every listed payload field is required
and no other is allowed (``additionalProperties: false``). :func:`prepare`
converts an :class:`Event` to the canonical value forms (spec 3.7) and
validates it against that file before the ledger lock is taken.

The schema file is found the way ``reflex-migrate`` finds ``migrations/``:
``REFLEX_SCHEMAS_DIR`` if set, else the source checkout, else ``/app/schemas``
in the image.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

from reflex.constants import ACTOR_TYPES, LEDGER_EVENTS
from reflex.ledger.canonical import (
    ACTOR_ID_MAX_CHARS,
    CanonicalError,
    normalise_payload,
    normalise_subject,
    uuid_text,
)

SCHEMA_FILE: Final = "ledger-events.json"
_SOURCE_ROOT: Final = Path(__file__).resolve().parents[3]
_IMAGE_ROOT: Final = Path("/app")


class LedgerEventError(ValueError):
    """An event does not match the catalogue (unknown type, missing or extra field, bad value)."""


@dataclass(frozen=True)
class Event:
    """One ledger event as a service hands it to :func:`reflex.ledger.append.append_events`.

    ``subject`` holds only the keys that are relevant (``None`` values are
    dropped); ``payload`` holds exactly the 3.8 fields. No secret, nonce
    value, JWT, signature or rollback token may appear anywhere (REQ-LED-007);
    nonces travel as ``nonce_id``, the ``nonces`` row UUID.
    """

    event_type: str
    tenant_id: uuid.UUID | str
    actor_type: str
    actor_id: str
    subject: Mapping[str, Any] = field(default_factory=dict)
    payload: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PreparedEvent:
    """An event after conversion and validation, ready for canonicalisation."""

    event_type: str
    tenant_id: str
    actor_type: str
    actor_id: str
    subject: dict[str, str]
    payload: dict[str, str | int]


def schema_path(env: Mapping[str, str] | None = None) -> Path:
    """Locate ``ledger-events.json`` (environment, source checkout, image)."""
    env = os.environ if env is None else env
    configured = env.get("REFLEX_SCHEMAS_DIR", "").strip()
    if configured:
        return Path(configured) / SCHEMA_FILE
    source = _SOURCE_ROOT / "schemas" / SCHEMA_FILE
    if source.is_file():
        return source
    return _IMAGE_ROOT / "schemas" / SCHEMA_FILE


@lru_cache(maxsize=4)
def _load(path: Path) -> tuple[dict[str, Any], dict[str, tuple[Any, Any]]]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LedgerEventError(f"cannot load {path}: {exc}") from None
    Draft202012Validator.check_schema(document)
    events = document.get("events")
    if not isinstance(events, dict) or tuple(events) != LEDGER_EVENTS:
        raise LedgerEventError(f"{path}: event list differs from reflex.constants.LEDGER_EVENTS")
    base = document["$id"]
    registry = Registry().with_resource(base, Resource.from_contents(document, DRAFT202012))
    validators: dict[str, tuple[Any, Any]] = {}
    for name in events:
        validators[name] = (
            Draft202012Validator({"$ref": f"{base}#/events/{name}/subject"}, registry=registry),
            Draft202012Validator({"$ref": f"{base}#/events/{name}/payload"}, registry=registry),
        )
    return document, validators


def catalogue(path: Path | None = None) -> dict[str, Any]:
    """The parsed schema document."""
    return _load(path or schema_path())[0]


def _first_error(validator: Any, instance: Any) -> str | None:
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    if not errors:
        return None
    err = errors[0]
    where = ".".join(str(p) for p in err.absolute_path) or "$"
    return f"{where}: {err.message}"


def prepare(event: Event, *, path: Path | None = None) -> PreparedEvent:
    """Convert an event to canonical value forms and validate it (spec 3.7 step 1).

    Raises :class:`LedgerEventError` on any mismatch; nothing is written.
    """
    if not isinstance(event, Event):
        raise LedgerEventError("expected a reflex.ledger.events.Event")
    if event.event_type not in LEDGER_EVENTS:
        raise LedgerEventError(f"unknown event type {event.event_type!r}")
    if event.actor_type not in ACTOR_TYPES:
        raise LedgerEventError(f"{event.event_type}: unknown actor type {event.actor_type!r}")
    if not isinstance(event.actor_id, str) or not 1 <= len(event.actor_id) <= ACTOR_ID_MAX_CHARS:
        raise LedgerEventError(f"{event.event_type}: actor_id must be 1 to 128 characters")
    try:
        tenant_id = uuid_text(event.tenant_id)
        subject = normalise_subject(event.subject)
        payload = normalise_payload(event.payload)
    except CanonicalError as exc:
        raise LedgerEventError(f"{event.event_type}: {exc}") from None
    _, validators = _load(path or schema_path())
    subject_validator, payload_validator = validators[event.event_type]
    problem = _first_error(subject_validator, subject)
    if problem is not None:
        raise LedgerEventError(f"{event.event_type} subject {problem}")
    problem = _first_error(payload_validator, payload)
    if problem is not None:
        raise LedgerEventError(f"{event.event_type} payload {problem}")
    return PreparedEvent(
        event_type=event.event_type,
        tenant_id=tenant_id,
        actor_type=event.actor_type,
        actor_id=event.actor_id,
        subject=subject,
        payload=payload,
    )
