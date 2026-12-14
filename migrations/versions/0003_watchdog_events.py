# ruff: noqa: E501  (the CHECK list repeats the 0001 text verbatim, plus the E-04 types)
"""Uptime watchdog ledger events (erratum E-04, WP-29).

Adds the four watchdog event types to the ``ledger.event_type`` CHECK and a
unique partial index on their ``payload->>'event_id'``, the idempotency key
that lets the host watchdog's spool be flushed any number of times without a
duplicate entry (``reflex watchdog sync``) and makes a replayed Telegram
button press detectable (``reflex.watchdog.callbacks``).

The ledger is append-only (3.3 triggers): nothing here rewrites a row. The
new CHECK is validated against the existing rows, which all carry one of the
original 24 types.

Revision ID: 0003
Revises: 0002
"""

from __future__ import annotations

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

UPGRADE_SQL = r"""
SET search_path = reflex, pg_temp;

ALTER TABLE reflex.ledger DROP CONSTRAINT ledger_event_type_check;
ALTER TABLE reflex.ledger ADD CONSTRAINT ledger_event_type_check
  CHECK (event_type IN ('alert_received','incident_opened','incident_closed',
                 'proposal_created','proposal_skipped','decision_accepted','decision_refused','approval_expired',
                 'dispatch_attempted','dispatch_refused_by_engine','dispatch_failed','dispatch_blocked',
                 'nonce_claimed','nonce_claim_refused','callback_received','callback_refused','callback_timeout',
                 'block_expiry_triggered','rollback_requested','rollback_dispatched','rollback_completed',
                 'rollback_failed','config_changed','ledger_head_anchored',
                 'watchdog_alert_sent','watchdog_snoozed','watchdog_resolved','watchdog_button_pressed'));

CREATE UNIQUE INDEX ledger_watchdog_event_id_uq ON reflex.ledger ((payload->>'event_id'))
  WHERE event_type IN ('watchdog_alert_sent','watchdog_snoozed','watchdog_resolved',
                       'watchdog_button_pressed');

-- The button handler names the checks of an alert from its watchdog_alert_sent rows.
CREATE INDEX ledger_watchdog_alert_ref ON reflex.ledger ((payload->>'alert_ref'), seq)
  WHERE event_type IN ('watchdog_alert_sent','watchdog_snoozed','watchdog_resolved',
                       'watchdog_button_pressed');
"""


def upgrade() -> None:
    # Multi-statement script with no parameters (no placeholder parsing), as 0001 runs its SQL.
    op.get_bind().exec_driver_sql(UPGRADE_SQL, execution_options={"no_parameters": True})


def downgrade() -> None:
    raise RuntimeError("0003 is forward-only: the ledger may already hold watchdog entries")
