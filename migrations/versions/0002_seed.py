"""Seeds (spec 3.6) [REQ-DATA-002, REQ-PB-001, REQ-PB-005, REQ-CISO-008, REQ-CISO-009].

Tenant zero, playbook P1 version 1 (manifest from ``seeds/playbook-p1-v1.json``,
``manifest_sha256`` over its RFC 8785 form), tenant zero's P1 row (disabled),
the estate ``own_server`` allowlist (``seeds/allowlist-estate.json``), the
``critical_infra`` allowlist (``seeds/critical-infra.json``, section 10.2),
the deployment-wide settings and the Telegram poller state.

The seed files are validated before anything is inserted; any invalid entry
fails the migration (and with it the whole Alembic transaction).

``reflex-migrate`` passes the seed directory in
``config.attributes["seeds_dir"]``; without it the ``seeds/`` directory next
to ``migrations/`` is used.

Revision ID: 0002
Revises: 0001
"""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

import rfc8785
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

TENANT_ZERO_ID = "7e1a0000-0000-4000-8000-000000000000"
TENANT_ZERO_SLUG = "tenant0"
TENANT_ZERO_NAME = "Estate (tenant zero)"
TELEGRAM_STATE_ID = "00000000-0000-4000-8000-00000000a001"
SEED_ACTOR = "seed"

P1_KEY = "P1"
P1_NAME = "Block attacking IP"
P1_RULE_ID = "101470"
P1_RULE_NOTE = (
    "Reflex self-test rule; srcip comes only from the marker written by emit-alert.sh "
    "on the pinned test agent"
)
WEBHOOK_RE = re.compile(r"/webhook/reflex-[a-z0-9-]+")
ALLOWLIST_CATEGORIES = ("own_server", "home_vpn", "critical_infra", "other")
CRITICAL_ENTRY_KEYS = frozenset({"cidr", "note", "source", "fetched_on"})
ESTATE_ENTRY_KEYS = frozenset({"cidr", "category", "note"})

SETTINGS: tuple[tuple[str, Any], ...] = (
    ("dispatch_enabled", False),
    ("integrity_failed", False),
    ("telegram_enabled", True),
    ("action_attestation", False),
    (
        "test_agent_gate",
        {
            "failed": False,
            "alert_id": None,
            "detected_at": None,
            "baseline_received_at": None,
            "baseline_alert_id": None,
        },
    ),
)


class SeedError(ValueError):
    """A seed file is missing or invalid."""


def _telegram_bot_id() -> int:
    """The bot ID from settings (``REFLEX_TELEGRAM_BOT_ID``), passed in by ``reflex-migrate``."""
    value = op.get_context().config.attributes.get("telegram_bot_id")
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise SeedError("telegram_bot_id must be passed by reflex-migrate (REFLEX_TELEGRAM_BOT_ID)")
    return value


def _seeds_dir() -> Path:
    configured = op.get_context().config.attributes.get("seeds_dir")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parents[2] / "seeds"


def _load(name: str) -> Any:
    path = _seeds_dir() / name
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SeedError(f"seed file {name} is missing") from None
    except json.JSONDecodeError as exc:
        raise SeedError(f"seed file {name} is not valid JSON: {exc.msg}") from None


def _cidr(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise SeedError(f"{where}: cidr must be a string")
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise SeedError(f"{where}: invalid CIDR {value!r}") from None
    if str(net) != value:
        raise SeedError(f"{where}: CIDR {value!r} is not normalised (expected {net})")
    return value


def _note(value: Any, where: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 200:
        raise SeedError(f"{where}: note must be 1-200 characters")
    return value


def load_manifest() -> tuple[dict[str, Any], bytes]:
    """Return the P1 v1 manifest and the SHA-256 of its RFC 8785 form."""
    manifest = _load("playbook-p1-v1.json")
    if not isinstance(manifest, dict):
        raise SeedError("playbook-p1-v1.json must be an object")
    if manifest.get("key") != P1_KEY or manifest.get("version") != 1:
        raise SeedError("playbook-p1-v1.json must be key P1, version 1")
    for field in ("act_webhook", "rollback_webhook"):
        value = manifest.get(field)
        if not isinstance(value, str) or not WEBHOOK_RE.fullmatch(value):
            raise SeedError(f"playbook-p1-v1.json: {field} must match ^/webhook/reflex-[a-z0-9-]+$")
    return manifest, hashlib.sha256(rfc8785.dumps(manifest)).digest()


def load_estate() -> list[dict[str, str]]:
    doc = _load("allowlist-estate.json")
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(
        doc.get("entries"), list
    ):
        raise SeedError("allowlist-estate.json must be {version: 1, entries: [...]}")
    out = []
    for i, entry in enumerate(doc["entries"]):
        where = f"allowlist-estate.json entry {i}"
        if not isinstance(entry, dict) or set(entry) != ESTATE_ENTRY_KEYS:
            raise SeedError(f"{where}: keys must be exactly {sorted(ESTATE_ENTRY_KEYS)}")
        if entry["category"] not in ALLOWLIST_CATEGORIES or entry["category"] == "critical_infra":
            raise SeedError(f"{where}: category must be own_server, home_vpn or other")
        out.append(
            {
                "cidr": _cidr(entry["cidr"], where),
                "category": entry["category"],
                "note": _note(entry["note"], where),
            }
        )
    return out


def load_critical(today: dt.date) -> list[dict[str, Any]]:
    """Validate ``critical-infra.json`` (section 10.2 format)."""
    doc = _load("critical-infra.json")
    if not isinstance(doc, dict) or doc.get("version") != 1 or not isinstance(
        doc.get("entries"), list
    ):
        raise SeedError("critical-infra.json must be {version: 1, entries: [...]}")
    if not isinstance(doc.get("generated_at"), str):
        raise SeedError("critical-infra.json: generated_at is missing")
    out = []
    for i, entry in enumerate(doc["entries"]):
        where = f"critical-infra.json entry {i}"
        if not isinstance(entry, dict) or set(entry) != CRITICAL_ENTRY_KEYS:
            raise SeedError(f"{where}: keys must be exactly {sorted(CRITICAL_ENTRY_KEYS)}")
        source = entry["source"]
        if not isinstance(source, str) or not source or len(source) > 512:
            raise SeedError(f"{where}: source must be a non-empty string")
        try:
            fetched_on = dt.date.fromisoformat(entry["fetched_on"])
        except (TypeError, ValueError):
            raise SeedError(f"{where}: fetched_on must be an ISO date") from None
        if fetched_on > today:
            raise SeedError(f"{where}: fetched_on is in the future")
        out.append(
            {
                "cidr": _cidr(entry["cidr"], where),
                "note": _note(entry["note"], where),
                "source": source,
                "fetched_on": fetched_on,
            }
        )
    return out


def upgrade() -> None:
    bind = op.get_bind()
    today = bind.exec_driver_sql("SELECT current_date").scalar_one()
    manifest, manifest_sha256 = load_manifest()
    estate = load_estate()
    critical = load_critical(today)

    bind.exec_driver_sql(
        "INSERT INTO reflex.tenants (id, slug, name) VALUES (%(id)s, %(slug)s, %(name)s)",
        {"id": TENANT_ZERO_ID, "slug": TENANT_ZERO_SLUG, "name": TENANT_ZERO_NAME},
    )
    playbook_id = bind.exec_driver_sql(
        "INSERT INTO reflex.playbooks (key, name) VALUES (%(key)s, %(name)s) RETURNING id",
        {"key": P1_KEY, "name": P1_NAME},
    ).scalar_one()
    bind.exec_driver_sql(
        "INSERT INTO reflex.playbook_versions (playbook_id, version, manifest, manifest_sha256)"
        " VALUES (%(pid)s, 1, %(manifest)s::jsonb, %(sha)s)",
        {"pid": playbook_id, "manifest": json.dumps(manifest), "sha": manifest_sha256},
    )
    bind.exec_driver_sql(
        "INSERT INTO reflex.tenant_playbooks (tenant_id, playbook_id, enabled, block_duration_s,"
        " target_agent_ids, trigger_rule_ids, trigger_rule_notes, updated_by)"
        " VALUES (%(tid)s, %(pid)s, false, 3600, '{}', %(rules)s, %(notes)s::jsonb, %(by)s)",
        {
            "tid": TENANT_ZERO_ID,
            "pid": playbook_id,
            "rules": [P1_RULE_ID],
            "notes": json.dumps({P1_RULE_ID: P1_RULE_NOTE}),
            "by": SEED_ACTOR,
        },
    )
    for entry in estate:
        bind.exec_driver_sql(
            "INSERT INTO reflex.allowlist_entries (tenant_id, cidr, category, note, created_by)"
            " VALUES (%(tid)s, %(cidr)s::cidr, %(category)s, %(note)s, %(by)s)",
            {"tid": TENANT_ZERO_ID, "by": SEED_ACTOR, **entry},
        )
    for entry in critical:
        bind.exec_driver_sql(
            "INSERT INTO reflex.allowlist_entries"
            " (tenant_id, cidr, category, note, source, fetched_on, created_by)"
            " VALUES (%(tid)s, %(cidr)s::cidr, 'critical_infra', %(note)s, %(source)s,"
            " %(fetched_on)s, %(by)s)",
            {"tid": TENANT_ZERO_ID, "by": SEED_ACTOR, **entry},
        )
    for key, value in SETTINGS:
        bind.exec_driver_sql(
            "INSERT INTO reflex.settings (tenant_id, key, value, updated_by)"
            " VALUES (NULL, %(key)s, %(value)s::jsonb, %(by)s)",
            {"key": key, "value": json.dumps(value), "by": SEED_ACTOR},
        )
    bind.exec_driver_sql(
        "INSERT INTO reflex.telegram_state (id, bot_id, update_offset)"
        " VALUES (%(id)s, %(bot)s, 0)",
        {"id": TELEGRAM_STATE_ID, "bot": _telegram_bot_id()},
    )


def downgrade() -> None:
    # Seed rows are referenced by ledger entries once Reflex runs, and the
    # published playbook version is immutable (REQ-PB-001): no downgrade.
    raise RuntimeError("0002 has no downgrade: published playbook versions are immutable")
