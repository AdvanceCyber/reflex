"""One valid subject and payload per ledger event (spec 3.8), for the ledger tests."""

from __future__ import annotations

import uuid

from reflex.constants import TENANT_ZERO_ID
from reflex.ledger.events import Event

TS = "2026-12-13T09:41:07.123456Z"
HEX = "ab" * 32


def u() -> str:
    return str(uuid.uuid4())


def sample(event_type: str) -> tuple[dict, dict]:
    """``(subject, payload)`` that satisfy the catalogue for ``event_type``."""
    run = {"run_id": u()}
    samples = {
        "alert_received": ({"alert_id": u(), "incident_id": u()}, {
            "wazuh_alert_id": "1765618867.123456", "manager": "wazuh-manager", "rule_id": "101470",
            "rule_level": 12, "agent_id": "013", "srcip": "198.51.100.23", "srcip_invalid": 0,
            "raw_sha256": HEX}),
        "incident_opened": ({"incident_id": u()}, {"group_key_type": "srcip",
                                                   "group_key": "198.51.100.23"}),
        "incident_closed": ({"incident_id": u()}, {"reason": "idle_24h", "alert_count": 3}),
        "proposal_created": (
            {"incident_id": u(), "run_id": u(), "approval_id": u(), "alert_id": u()},
            {"playbook_version_id": u(), "action_digest": HEX, "srcip": "198.51.100.23",
             "agent_id": "013", "block_duration_s": 3600, "deadline": TS}),
        "proposal_skipped": ({"incident_id": u(), "alert_id": u()}, {
            "reason": "cooldown", "srcip": "198.51.100.23", "agent_id": "013",
            "rule_id": "101470"}),
        "decision_accepted": ({"run_id": u(), "approval_id": u()}, {
            "decision_id": u(), "decision": "approved", "channel": "telegram",
            "approver_id": u(), "telegram_user_id": "4242", "reflex_user_id": "",
            "action_digest": HEX, "decided_at": TS}),
        "decision_refused": ({"run_id": u(), "approval_id": u()}, {
            "decision_id": u(), "decision": "none", "reason": "revalidation:dispatch_disabled",
            "channel": "system", "presented_identifier": "system:revalidation"}),
        "approval_expired": ({"run_id": u(), "approval_id": u()}, {"deadline": TS,
                                                                    "action": "none"}),
        "dispatch_attempted": (run, {"nonce_id": u(), "purpose": "act",
                                     "block_expires_at": TS, "rollback_key_id": "k1"}),
        "dispatch_refused_by_engine": (run, {"nonce_id": u(), "purpose": "act",
                                             "http_status": 401}),
        "dispatch_failed": (run, {"nonce_id": u(), "purpose": "act",
                                  "reason": "retries_exhausted", "attempts": 3}),
        "dispatch_blocked": (run, {"reason": "stale_approval", "decided_at": TS}),
        "nonce_claimed": (run, {"nonce_id": u(), "purpose": "act", "claimed_at": TS}),
        "nonce_claim_refused": ({}, {"nonce_id": "", "purpose": "act",
                                     "reason": "unknown_nonce"}),
        "callback_received": (run, {
            "nonce_id": u(), "purpose": "act", "status": "succeeded", "wazuh_http_status": 200,
            "affected_agents": "013", "failed_agents": "", "late": 0, "block_expires_at": TS}),
        "callback_refused": ({}, {"nonce_id": "", "purpose": "act", "reason": "unknown_nonce"}),
        "callback_timeout": (run, {"nonce_id": u(), "purpose": "act", "started_at": TS}),
        "block_expiry_triggered": (run, {"block_expires_at": TS}),
        "rollback_requested": (run, {"requested_by_type": "approver", "requested_by_id": u(),
                                     "channel": "telegram", "from_state": "active"}),
        "rollback_dispatched": (run, {"nonce_id": u(), "rollback_cycle": 0, "attempt": 1}),
        "rollback_completed": (run, {"nonce_id": u(), "rollback_cycle": 0, "attempt": 1}),
        "rollback_failed": (run, {"rollback_cycle": 0, "attempts": 6,
                                  "last_reason": "retries_exhausted"}),
        "config_changed": ({}, {"setting": "dispatch_enabled", "old": "false", "new": "true",
                                "note": "test"}),
        "ledger_head_anchored": ({}, {"anchored_seq": 7, "anchored_hash": HEX,
                                      "sinks": "telegram,anchor_log"}),
        # Erratum E-04 (uptime watchdog, WP-29).
        "watchdog_alert_sent": ({}, {"event_id": u(), "check_id": "compose-db",
                                     "alert_ref": "AbCdEfGhIjKlMnOp", "kind": "alert",
                                     "consecutive_failures": 2, "detail": "state exited",
                                     "delivered": 1}),
        "watchdog_snoozed": ({}, {"event_id": u(), "check_id": "compose-db",
                                  "alert_ref": "AbCdEfGhIjKlMnOp", "until": TS,
                                  "requested_by": "approver:" + u(), "delivered": 1}),
        "watchdog_resolved": ({}, {"event_id": u(), "check_id": "compose-db",
                                   "alert_ref": "AbCdEfGhIjKlMnOp", "how": "auto", "down_s": 120,
                                   "delivered": 1}),
        "watchdog_button_pressed": ({}, {"event_id": u(), "alert_ref": "AbCdEfGhIjKlMnOp",
                                         "action": "recheck", "outcome": "accepted",
                                         "check_id": "compose-db",
                                         "presented_identifier": "1000000002"}),
    }
    return samples[event_type]


def event(event_type: str = "config_changed", *, note: str | None = None) -> Event:
    subject, payload = sample(event_type)
    if note is not None:
        payload["note"] = note
    return Event(event_type, TENANT_ZERO_ID, "cli", "cli:test", subject, payload)
