"""Fixed values shared by every Reflex component.

States, ledger events, reason strings, advisory lock keys, timers and limits
from the architecture spec (sections 3.2, 3.5, 3.8, 4, 5.3, 10.3, 10.5). SQL
that needs one of these uses the same literal; tests assert they agree.
"""

from __future__ import annotations

import re
from typing import Final

# --------------------------------------------------------------------------
# Process exit codes
# --------------------------------------------------------------------------
EX_CONFIG: Final = 78  # sysexits EX_CONFIG: refuse to start on a configuration error

# --------------------------------------------------------------------------
# Tenants (section 3.6 seeds, 3.2 DDL)
# --------------------------------------------------------------------------
TENANT_ZERO_ID: Final = "7e1a0000-0000-4000-8000-000000000000"
TENANT_ZERO_SLUG: Final = "tenant0"
TENANT_SLUG_RE: Final = re.compile(r"[a-z0-9][a-z0-9-]{1,30}")

# --------------------------------------------------------------------------
# Agents (section 4.5 step 1, 10.3, REQ-CISO-007, REQ-SEC-012)
# --------------------------------------------------------------------------
# The production agent IDs the test-agent pin may never name are site
# configuration (REFLEX_PROTECTED_AGENT_IDS, see reflex.config); the manager
# is always one of them.
MANAGER_AGENT_ID: Final = "000"
AGENT_ID_RE: Final = re.compile(r"[0-9]{3,5}")
TEST_AGENT_NAME_RE: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")
# The identity gate has no row-count window: it scans every alert of the pinned
# agent after the acknowledged baseline (10.3, QA G-18).
# The overlay-mesh range, never a block target regardless of allowlists (10.3
# check 4): the RFC 6598 shared address space that WireGuard meshes such as
# NetBird and Tailscale allocate from.
MESH_CIDR: Final = "100.64.0.0/10"

# --------------------------------------------------------------------------
# Key rings (section 5.3.1)
# --------------------------------------------------------------------------
KEYRING_VERSION: Final = "v1"
KID_RE: Final = re.compile(r"k[0-9]{1,4}")
KEY_RE: Final = re.compile(r"[A-Za-z0-9_-]{43,86}")
KEYRING_MAX_ENTRIES: Final = 4

# --------------------------------------------------------------------------
# Run, approval and related states (sections 3.2 and 4)
# --------------------------------------------------------------------------
RUN_PROPOSED: Final = "proposed"
RUN_APPROVED: Final = "approved"
RUN_DENIED: Final = "denied"
RUN_EXPIRED: Final = "expired"
RUN_DISPATCHED: Final = "dispatched"
RUN_DISPATCH_BLOCKED: Final = "dispatch_blocked"
RUN_DISPATCH_FAILED: Final = "dispatch_failed"
RUN_CALLBACK_TIMEOUT: Final = "callback_timeout"
RUN_ACTIVE: Final = "active"
RUN_FAILED: Final = "failed"
RUN_ROLLBACK_PENDING: Final = "rollback_pending"
RUN_ROLLBACK_DISPATCHED: Final = "rollback_dispatched"
RUN_ROLLED_BACK: Final = "rolled_back"
RUN_ROLLBACK_FAILED: Final = "rollback_failed"

RUN_STATES: Final = (
    RUN_PROPOSED, RUN_APPROVED, RUN_DENIED, RUN_EXPIRED, RUN_DISPATCHED, RUN_DISPATCH_BLOCKED,
    RUN_DISPATCH_FAILED, RUN_CALLBACK_TIMEOUT, RUN_ACTIVE, RUN_FAILED, RUN_ROLLBACK_PENDING,
    RUN_ROLLBACK_DISPATCHED, RUN_ROLLED_BACK, RUN_ROLLBACK_FAILED,
)
# Always terminal. `failed` is terminal only with empty affected_agents (4.1).
RUN_TERMINAL_STATES: Final = frozenset(
    {RUN_DENIED, RUN_EXPIRED, RUN_DISPATCH_BLOCKED, RUN_DISPATCH_FAILED, RUN_ROLLED_BACK}
)
# runs_inflight_uq and REQ-PB-003 check 6 (`already_in_flight`).
RUN_INFLIGHT_STATES: Final = (
    RUN_PROPOSED, RUN_APPROVED, RUN_DISPATCHED, RUN_CALLBACK_TIMEOUT, RUN_ACTIVE,
    RUN_ROLLBACK_PENDING, RUN_ROLLBACK_DISPATCHED, RUN_ROLLBACK_FAILED,
)
# REQ-PB-003 check 7 (`cooldown`).
RUN_COOLDOWN_STATES: Final = (
    RUN_DENIED, RUN_EXPIRED, RUN_FAILED, RUN_DISPATCH_FAILED, RUN_DISPATCH_BLOCKED, RUN_ROLLED_BACK,
)
# States a block can be in, for expiry and rollback requests (T12, runs_expiry index).
RUN_BLOCK_STATES: Final = (RUN_ACTIVE, RUN_CALLBACK_TIMEOUT, RUN_FAILED)
# States without block_expires_at / rollback_key_id (DDL CHECKs).
RUN_PRE_DISPATCH_STATES: Final = (
    RUN_PROPOSED, RUN_APPROVED, RUN_DENIED, RUN_EXPIRED, RUN_DISPATCH_BLOCKED,
)

APPROVAL_PENDING: Final = "pending"
APPROVAL_APPROVED: Final = "approved"
APPROVAL_DENIED: Final = "denied"
APPROVAL_EXPIRED: Final = "expired"
APPROVAL_STATUSES: Final = (APPROVAL_PENDING, APPROVAL_APPROVED, APPROVAL_DENIED, APPROVAL_EXPIRED)

CHANNEL_REFLEX: Final = "reflex"
CHANNEL_TELEGRAM: Final = "telegram"
CHANNEL_SYSTEM: Final = "system"
DECISION_CHANNELS: Final = (CHANNEL_REFLEX, CHANNEL_TELEGRAM, CHANNEL_SYSTEM)

PURPOSE_ACT: Final = "act"
PURPOSE_ROLLBACK: Final = "rollback"
NONCE_PURPOSES: Final = (PURPOSE_ACT, PURPOSE_ROLLBACK)

CALLBACK_SUCCEEDED: Final = "succeeded"
CALLBACK_FAILED: Final = "failed"
CALLBACK_STATUSES: Final = (CALLBACK_SUCCEEDED, CALLBACK_FAILED)

INCIDENT_OPEN: Final = "open"
INCIDENT_CLOSED: Final = "closed"
INCIDENT_STATUSES: Final = (INCIDENT_OPEN, INCIDENT_CLOSED)

POLLER_STATUSES: Final = ("starting", "ok", "conflict", "error", "bot_id_mismatch", "disabled")

# Keys of reflex.settings (3.2).
SETTINGS_KEYS: Final = (
    "dispatch_enabled", "integrity_failed", "telegram_enabled", "action_attestation",
    "last_verify", "verify_requested_at", "intake_stale_notified_at", "scheduler_last_tick_at",
    "last_backup", "last_anchor", "storm_notice_last_at", "backup_notice_last_at", "clock_last",
    "daily_jobs", "test_agent_gate",
)

# System actors written to the ledger and settings.updated_by.
ACTOR_REVALIDATION: Final = "system:revalidation"
ACTOR_BLOCK_EXPIRY: Final = "system:block_expiry"
ACTOR_CLOCK: Final = "system:clock"
ACTOR_TEST_AGENT_GATE: Final = "system:test_agent_gate"
ACTOR_INTEGRITY: Final = "system:integrity"
# ledger.actor_type (3.2).
ACTOR_TYPES: Final = ("system", "user", "approver", "machine", "cli")

# decisions.decision and decisions.outcome (3.2, 3.8).
DECISION_APPROVE: Final = "approve"
DECISION_DENY: Final = "deny"
DECISION_ROLLBACK: Final = "rollback"
DECISION_NONE: Final = "none"  # system variant only (T3r from the tick or the CLI)
DECISION_VALUES: Final = (DECISION_APPROVE, DECISION_DENY, DECISION_ROLLBACK, DECISION_NONE)
OUTCOME_ACCEPTED: Final = "accepted"
OUTCOME_REFUSED: Final = "refused"
DECISION_OUTCOMES: Final = (OUTCOME_ACCEPTED, OUTCOME_REFUSED)

# dispatch_attempts.outcome and error_class (3.2, 4.4).
DISPATCH_ATTEMPT_OUTCOMES: Final = (
    "accepted", "refused", "retryable", "unexpected_2xx", "network_error", "timeout",
)
UNEXPECTED_2XX_ERROR_CLASSES: Final = ("empty_body", "body_mismatch")

# --------------------------------------------------------------------------
# Ledger events (section 3.8)
# --------------------------------------------------------------------------
EV_ALERT_RECEIVED: Final = "alert_received"
EV_INCIDENT_OPENED: Final = "incident_opened"
EV_INCIDENT_CLOSED: Final = "incident_closed"
EV_PROPOSAL_CREATED: Final = "proposal_created"
EV_PROPOSAL_SKIPPED: Final = "proposal_skipped"
EV_DECISION_ACCEPTED: Final = "decision_accepted"
EV_DECISION_REFUSED: Final = "decision_refused"
EV_APPROVAL_EXPIRED: Final = "approval_expired"
EV_DISPATCH_ATTEMPTED: Final = "dispatch_attempted"
EV_DISPATCH_REFUSED_BY_ENGINE: Final = "dispatch_refused_by_engine"
EV_DISPATCH_FAILED: Final = "dispatch_failed"
EV_DISPATCH_BLOCKED: Final = "dispatch_blocked"
EV_NONCE_CLAIMED: Final = "nonce_claimed"
EV_NONCE_CLAIM_REFUSED: Final = "nonce_claim_refused"
EV_CALLBACK_RECEIVED: Final = "callback_received"
EV_CALLBACK_REFUSED: Final = "callback_refused"
EV_CALLBACK_TIMEOUT: Final = "callback_timeout"
EV_BLOCK_EXPIRY_TRIGGERED: Final = "block_expiry_triggered"
EV_ROLLBACK_REQUESTED: Final = "rollback_requested"
EV_ROLLBACK_DISPATCHED: Final = "rollback_dispatched"
EV_ROLLBACK_COMPLETED: Final = "rollback_completed"
EV_ROLLBACK_FAILED: Final = "rollback_failed"
EV_CONFIG_CHANGED: Final = "config_changed"
EV_LEDGER_HEAD_ANCHORED: Final = "ledger_head_anchored"

LEDGER_EVENTS: Final = (
    EV_ALERT_RECEIVED, EV_INCIDENT_OPENED, EV_INCIDENT_CLOSED, EV_PROPOSAL_CREATED,
    EV_PROPOSAL_SKIPPED, EV_DECISION_ACCEPTED, EV_DECISION_REFUSED, EV_APPROVAL_EXPIRED,
    EV_DISPATCH_ATTEMPTED, EV_DISPATCH_REFUSED_BY_ENGINE, EV_DISPATCH_FAILED, EV_DISPATCH_BLOCKED,
    EV_NONCE_CLAIMED, EV_NONCE_CLAIM_REFUSED, EV_CALLBACK_RECEIVED, EV_CALLBACK_REFUSED,
    EV_CALLBACK_TIMEOUT, EV_BLOCK_EXPIRY_TRIGGERED, EV_ROLLBACK_REQUESTED, EV_ROLLBACK_DISPATCHED,
    EV_ROLLBACK_COMPLETED, EV_ROLLBACK_FAILED, EV_CONFIG_CHANGED, EV_LEDGER_HEAD_ANCHORED,
)

# --------------------------------------------------------------------------
# Reason strings (section 3.8)
# --------------------------------------------------------------------------
REVALIDATION_PREFIX: Final = "revalidation:"

# REQ-PB-003 checks 1-9, in check order (10.3).
SKIP_DISPATCH_DISABLED: Final = "dispatch_disabled"
SKIP_RULE_NOT_ELIGIBLE: Final = "rule_not_eligible"
SKIP_NOT_GLOBAL: Final = "not_global"
SKIP_ALLOWLISTED: Final = "allowlisted"
SKIP_TARGET_NOT_ENABLED: Final = "target_not_enabled"
SKIP_ALREADY_IN_FLIGHT: Final = "already_in_flight"
SKIP_COOLDOWN: Final = "cooldown"
SKIP_RATE_LIMITED: Final = "rate_limited"
SKIP_ACTIVE_CAP: Final = "active_cap"
PROPOSAL_SKIP_REASONS: Final = (
    SKIP_DISPATCH_DISABLED, SKIP_RULE_NOT_ELIGIBLE, SKIP_NOT_GLOBAL, SKIP_ALLOWLISTED,
    SKIP_TARGET_NOT_ENABLED, SKIP_ALREADY_IN_FLIGHT, SKIP_COOLDOWN, SKIP_RATE_LIMITED,
    SKIP_ACTIVE_CAP,
)
# Revalidation reruns checks 1-5 (10.3).
REVALIDATION_REASONS: Final = PROPOSAL_SKIP_REASONS[:5]

# decision_refused; plus "revalidation:<proposal skip reason>".
DECISION_REFUSAL_REASONS: Final = (
    "not_approver", "already_decided", "expired", "card_mismatch", "card_stale",
    "action_mismatch", "message_inaccessible", "invalid_state",
)
# nonce_claim_refused; plus "revalidation:<reason>".
CLAIM_REFUSAL_REASONS: Final = (
    "unknown_nonce", "duplicate", "run_mismatch", "purpose_mismatch", "nonce_expired",
    "bad_state", "not_approved", "decided_after_deadline", "stale_approval", "approver_inactive",
    "dispatch_disabled", "rollback_token_mismatch",
)
# callback_refused.
CALLBACK_REFUSAL_REASONS: Final = (
    "unknown_nonce", "duplicate", "unclaimed", "run_mismatch", "purpose_mismatch", "bad_state",
    "rollback_token_mismatch",
)
# dispatch_failed and dispatch_blocked.
DISPATCH_FAILED_REASONS: Final = ("retries_exhausted", "engine_refused", "unclaimed_expired")
DISPATCH_BLOCKED_REASONS: Final = ("stale_approval", "dispatch_disabled")
# incident_closed.
INCIDENT_CLOSE_REASON_IDLE: Final = "idle_24h"
# decision_refused system variant (3.8).
SYSTEM_PRESENTED_IDENTIFIER: Final = "system:revalidation"
# ledger_head_anchored sinks.
ANCHOR_SINKS: Final = "telegram,anchor_log"


def revalidation_reason(skip_reason: str) -> str:
    """Return ``revalidation:<reason>`` for one of the revalidation check reasons."""
    if skip_reason not in REVALIDATION_REASONS:
        raise ValueError(f"not a revalidation reason: {skip_reason!r}")
    return REVALIDATION_PREFIX + skip_reason


# --------------------------------------------------------------------------
# Advisory lock keys (section 3.5)
# --------------------------------------------------------------------------
LOCK_LEDGER_APPEND: Final = 0x5246584C45444752  # "RFXLEDGR", transaction, taken last
LOCK_SCHEDULER: Final = 0x5246585343484544  # "RFXSCHED", session, dedicated connection
LOCK_TELEGRAM_POLLER: Final = 0x524658544C504F4C  # "RFXTLPOL", session, dedicated connection
# Erratum E-01 (docs/spec/errata-phases-1-2.md): the anchor job and `ledger anchor-now`
# serialise on this transaction lock, never on LOCK_SCHEDULER (held by the active worker).
LOCK_ANCHOR: Final = 0x524658414E434852  # "RFXANCHR", transaction, taken before LOCK_LEDGER_APPEND
# Two-int4 lock classes: (class, hashtext(...)).
LOCK_CLASS_GROUPING: Final = 21063  # hashtext(tenant_id || '|' || group_key)
LOCK_CLASS_PROPOSAL: Final = 21062  # hashtext(tenant_id::text)
LOCK_PROBE_TIMEOUT_S: Final = 5  # `SELECT 1` probe on a dedicated lock connection
LOCK_RETRY_INTERVAL_S: Final = 5  # pg_try_advisory_lock(LOCK_SCHEDULER) cadence

# --------------------------------------------------------------------------
# Timers, all compared against database time (section 4.3)
# --------------------------------------------------------------------------
APPROVAL_TIMEOUT_S: Final = 900
DISPATCH_FRESHNESS_S: Final = 60  # decided_at -> T5, else T6 stale_approval
CLAIM_FRESHNESS_S: Final = 300  # decided_at -> act claim, else 409 stale_approval
DISPATCH_TOKEN_LIFETIME_S: Final = 120  # exp = iat + 120
DISPATCH_TOKEN_NBF_BACKDATE_S: Final = 30  # nbf = iat - 30
NONCE_SWEEP_GRACE_S: Final = 30  # T10 at nonces.expires_at + 30 s if unclaimed
CALLBACK_TIMEOUT_S: Final = 180  # act and rollback callbacks
BLOCK_DURATION_MIN_S: Final = 60
BLOCK_DURATION_MAX_S: Final = 86400
BLOCK_DURATION_DEFAULT_S: Final = 3600
ROLLBACK_MAX_ATTEMPTS: Final = 6  # per rollback cycle
ROLLBACK_RETRY_DELAY_S: Final = 300  # attempts 3-6; attempt 2 is immediate
COOLDOWN_S: Final = 900
INCIDENT_IDLE_CLOSE_S: Final = 86400
INTAKE_STALE_AFTER_S_DEFAULT: Final = 86400
COMPLETED_AT_CLAMP_S: Final = 30

# --------------------------------------------------------------------------
# Limits (sections 4.4, 4.5, 5.4, 10.3, 10.5)
# --------------------------------------------------------------------------
INTAKE_MIN_LEVEL_DEFAULT: Final = 10
INTAKE_SKEW_WINDOW_S: Final = 300
JWT_LEEWAY_S: Final = 30
MAX_PENDING_APPROVALS_PER_TENANT: Final = 20  # check 8
ACTIVE_CAP_PER_AGENT: Final = 50  # check 9
DISPATCH_MAX_ATTEMPTS: Final = 3
DISPATCH_RETRY_DELAYS_S: Final = (2, 5)  # before attempts 2 and 3
DISPATCH_MIN_REMAINING_S: Final = 10  # start an attempt only if now < exp - 10 s
DISPATCH_HTTP_TIMEOUT_S: Final = 10.0
DISPATCH_CONCURRENCY: Final = 4
DISPATCH_POLL_INTERVAL_S: Final = 1
SCHEDULER_TICK_S: Final = 5
WEBHOOK_CHECK_INTERVAL_S: Final = 600
CLOCK_BACKWARD_STEP_S: Final = -5  # skew < -5 s is a backward step
CLOCK_FORWARD_STEP_S: Final = 120  # skew > 120 s is a forward step
AUTH_FAILURE_LOG_PER_PEER_PER_MIN: Final = 10  # REQ-CISO-018
AUTH_FAILURE_SUMMARY_INTERVAL_S: Final = 60

# Daily jobs, UTC (4.5).
DAILY_VERIFY_AT: Final = "03:00"
DAILY_ANCHOR_AT: Final = "03:05"
DAILY_RETENTION_AT: Final = "03:30"

# --------------------------------------------------------------------------
# Worker runtime, daily jobs, retention and backups (sections 4.5, 12.3, 12.4) (WP-10)
# --------------------------------------------------------------------------
# System actors of the scheduler's own transitions (T4, incident idle close) and
# of the 03:05 anchor job; the spec names no actor for these.
ACTOR_SCHEDULER: Final = "system:scheduler"
ACTOR_ANCHOR: Final = "system:anchor"
# Actor of the dispatcher's own transitions (T5, T6, T10 at the end of delivery) (WP-14).
ACTOR_DISPATCHER: Final = "system:dispatcher"
# NOTIFY channels.
CHANNEL_DISPATCH: Final = "reflex_dispatch"
CHANNEL_INTEGRITY: Final = "reflex_integrity"  # 12.5.1: a process saw LedgerAppendError
# Daily job names in settings.daily_jobs.
DAILY_JOB_VERIFY: Final = "verify"
DAILY_JOB_ANCHOR: Final = "anchor"
DAILY_JOB_RETENTION: Final = "retention"
DAILY_JOBS_INTERVAL_S: Final = 15  # how often the daily-jobs task checks what is due
HEARTBEAT_INTERVAL_S: Final = 5
HEARTBEAT_ACTIVE_MAX_TICK_AGE_S: Final = 30  # the active worker beats only while ticking
ANCHOR_NOW_LOCK_WAIT_S: Final = 30  # `ledger anchor-now` waits this long for LOCK_ANCHOR (E-01)
# Retention (REQ-DATA-005).
RETENTION_RAW_DAYS: Final = 180
RETENTION_BATCH: Final = 1000
RETENTION_SESSION_DAYS: Final = 7
# Backups (REQ-OPS-004, REQ-OPS-005, REQ-CISO-037).
BACKUP_DAILY_AT: Final = "02:30"
BACKUP_LOOP_INTERVAL_S: Final = 30
BACKUP_KEEP_DAYS: Final = 14
BACKUP_STATUS_FILE: Final = "backup-status.json"
BACKUP_NOTICE_INTERVAL_S: Final = 86400  # "once per 24 h while the condition holds" (6.7)
BACKUP_STALE_S: Final = 26 * 3600
AGE_HEADER: Final = b"age-encryption.org/v1"

# --------------------------------------------------------------------------
# Uptime watchdog (erratum E-04, WP-29; docs/spec/errata-phases-1-2.md)
# --------------------------------------------------------------------------
# Ledger events of the host watchdog and of its Telegram buttons. They are
# appended to LEDGER_EVENTS (and to the ledger.event_type CHECK by migration
# 0003); the payload field `event_id` is each event's idempotency key, unique
# across these four types (index ledger_watchdog_event_id_uq).
EV_WATCHDOG_ALERT_SENT: Final = "watchdog_alert_sent"
EV_WATCHDOG_SNOOZED: Final = "watchdog_snoozed"
EV_WATCHDOG_RESOLVED: Final = "watchdog_resolved"
EV_WATCHDOG_BUTTON_PRESSED: Final = "watchdog_button_pressed"
WATCHDOG_EVENTS: Final = (
    EV_WATCHDOG_ALERT_SENT, EV_WATCHDOG_SNOOZED, EV_WATCHDOG_RESOLVED, EV_WATCHDOG_BUTTON_PRESSED,
)
# The host watchdog may spool only these; presses come from the Reflex handler alone.
WATCHDOG_HOST_EVENTS: Final = (EV_WATCHDOG_ALERT_SENT, EV_WATCHDOG_SNOOZED, EV_WATCHDOG_RESOLVED)
LEDGER_EVENTS = LEDGER_EVENTS + WATCHDOG_EVENTS  # type: ignore[misc]  # E-04 additions, in order
ACTOR_WATCHDOG: Final = "system:watchdog"
ACTOR_WATCHDOG_CALLBACK: Final = "system:watchdog_callback"  # a refused press (no approver)
# Telegram callback_data namespace of the watchdog buttons (6.3 step 4 routes it, WP-17).
WATCHDOG_CALLBACK_PREFIX: Final = "wd1:"
WATCHDOG_ACTION_RECHECK: Final = "recheck"
WATCHDOG_ACTION_SNOOZE: Final = "snooze"
WATCHDOG_ALERT_KINDS: Final = ("alert", "realert", "recheck_failed", "snooze_expired")
WATCHDOG_RESOLVE_HOW: Final = ("auto", "recheck")
WATCHDOG_PRESS_OUTCOMES: Final = ("accepted", "refused:wrong_chat", "refused:not_approver")
# Label of the HMAC subkey derived from each rollback-token ring entry (E-04).
WATCHDOG_CALLBACK_KDF_LABEL: Final = b"reflex-watchdog-callback-v1"
WATCHDOG_ALERT_AFTER_DEFAULT: Final = 2  # consecutive failures before the first alert
WATCHDOG_REALERT_S_DEFAULT: Final = 1800  # at most one repeat per 30 min while still failing
WATCHDOG_SNOOZE_S_DEFAULT: Final = 3600  # "Snooze 1 h"
