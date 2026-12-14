# ruff: noqa: E501  (the SQL is the spec 3.2-3.4 text verbatim)
"""Schema, triggers and grants (spec 3.2, 3.3, 3.4).

Executed by reflex-migrate as ``reflex_migrate`` under ``SET ROLE
reflex_owner`` (spec 3.1), so ``reflex_owner`` owns every object created here.
The SQL is the spec text verbatim; ``tests/db`` checks the result
(AT-016, AT-012, AT-017, AT-083).

[REQ-DATA-001..004, REQ-DATA-006, REQ-LED-002, REQ-CISO-023, REQ-CISO-003, REQ-PB-001]

Revision ID: 0001
Revises: (none)
"""

from __future__ import annotations

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

# --------------------------------------------------------------------------
# 3.2 Schema DDL
# --------------------------------------------------------------------------
SCHEMA_SQL = r"""
SET search_path = reflex, pg_temp;

CREATE FUNCTION reflex.valid_agent_ids(a text[]) RETURNS boolean
  LANGUAGE sql IMMUTABLE SET search_path = reflex, pg_temp AS
$$ SELECT coalesce(bool_and(x IS NOT NULL AND x ~ '^[0-9]{3,5}$' AND x <> '000'), true) FROM pg_catalog.unnest(a) AS x $$;  -- NULL element -> false, never passes

CREATE FUNCTION reflex.valid_rule_ids(a text[]) RETURNS boolean
  LANGUAGE sql IMMUTABLE SET search_path = reflex, pg_temp AS
$$ SELECT pg_catalog.cardinality(a) >= 1 AND coalesce(bool_and(x IS NOT NULL AND x ~ '^[0-9]{1,6}$'), false) FROM pg_catalog.unnest(a) AS x $$;  -- NULL element -> false (critic L-1)

CREATE TABLE reflex.tenants (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,30}$'),
  name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reflex.users (
  id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id                uuid NOT NULL REFERENCES reflex.tenants(id),
  username                 text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9._-]{2,31}$'),
  password_hash            text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
  active                   boolean NOT NULL DEFAULT true,
  roles_version            integer NOT NULL DEFAULT 1,
  failed_login_count       integer NOT NULL DEFAULT 0 CHECK (failed_login_count >= 0),
  failed_window_started_at timestamptz,
  locked_until             timestamptz,
  created_at               timestamptz NOT NULL DEFAULT now(),
  updated_at               timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reflex.user_roles (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES reflex.tenants(id),
  user_id     uuid NOT NULL REFERENCES reflex.users(id) ON DELETE CASCADE,
  role        text NOT NULL CHECK (role IN ('operator')),   -- approver role lives in approvers; viewer is Phase 3
  granted_by  text NOT NULL,
  granted_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, user_id, role)
);

CREATE TABLE reflex.approvers (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES reflex.tenants(id),
  user_id           uuid REFERENCES reflex.users(id),
  telegram_user_id  bigint CHECK (telegram_user_id > 0),
  display_name      text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 64),
  active            boolean NOT NULL DEFAULT true,
  attest_2sv_at     timestamptz NOT NULL,
  attest_2sv_note   text NOT NULL CHECK (char_length(attest_2sv_note) BETWEEN 1 AND 200),
  created_at        timestamptz NOT NULL DEFAULT now(),
  deactivated_at    timestamptz,
  CHECK (user_id IS NOT NULL OR telegram_user_id IS NOT NULL),
  CHECK (active = (deactivated_at IS NULL))
);
CREATE UNIQUE INDEX approvers_tg_active   ON reflex.approvers (tenant_id, telegram_user_id) WHERE active AND telegram_user_id IS NOT NULL;
CREATE UNIQUE INDEX approvers_user_active ON reflex.approvers (tenant_id, user_id) WHERE active AND user_id IS NOT NULL;

CREATE TABLE reflex.incidents (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES reflex.tenants(id),
  status          text NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
  group_key_type  text NOT NULL CHECK (group_key_type IN ('srcip','rule_agent')),
  srcip           inet,
  rule_agent_key  text,                                   -- '<rule.id>|<agent.id>'
  first_seen      timestamptz NOT NULL,
  last_seen       timestamptz NOT NULL,
  alert_count     integer NOT NULL DEFAULT 0 CHECK (alert_count >= 0),
  max_level       integer NOT NULL CHECK (max_level BETWEEN 0 AND 16),
  rule_ids        text[] NOT NULL DEFAULT '{}',
  agent_ids       text[] NOT NULL DEFAULT '{}',
  closed_at       timestamptz,
  close_reason    text CHECK (close_reason IN ('idle_24h')),
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK ((group_key_type = 'srcip' AND srcip IS NOT NULL AND rule_agent_key IS NULL)
      OR (group_key_type = 'rule_agent' AND rule_agent_key IS NOT NULL AND srcip IS NULL)),
  CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX incidents_open_srcip ON reflex.incidents (tenant_id, srcip, last_seen DESC) WHERE status = 'open' AND group_key_type = 'srcip';
CREATE INDEX incidents_open_ra    ON reflex.incidents (tenant_id, rule_agent_key, last_seen DESC) WHERE status = 'open' AND group_key_type = 'rule_agent';
CREATE INDEX incidents_idle       ON reflex.incidents (last_seen) WHERE status = 'open';

CREATE TABLE reflex.alerts (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         uuid NOT NULL REFERENCES reflex.tenants(id),
  incident_id       uuid NOT NULL REFERENCES reflex.incidents(id),
  manager_name      text NOT NULL,
  wazuh_alert_id    text NOT NULL,
  wazuh_timestamp   timestamptz NOT NULL,
  rule_id           text NOT NULL CHECK (rule_id ~ '^[0-9]{1,6}$'),
  rule_level        integer NOT NULL CHECK (rule_level BETWEEN 0 AND 16),
  rule_description  text NOT NULL,
  agent_id          text NOT NULL CHECK (agent_id ~ '^[0-9]{3,5}$'),
  agent_name        text NOT NULL,
  srcip             inet,
  srcip_raw         text,
  srcip_invalid     boolean NOT NULL DEFAULT false,
  raw               jsonb,
  raw_sha256        bytea NOT NULL CHECK (octet_length(raw_sha256) = 32),
  raw_purged_at     timestamptz,
  received_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, manager_name, wazuh_alert_id),               -- REQ-INTAKE-002
  CHECK ((raw IS NULL) = (raw_purged_at IS NOT NULL)),            -- REQ-DATA-005
  CHECK (NOT srcip_invalid OR srcip IS NULL)                      -- REQ-INTAKE-003
);
CREATE INDEX alerts_srcip_hist ON reflex.alerts (tenant_id, srcip, received_at DESC) WHERE srcip IS NOT NULL;
CREATE INDEX alerts_received   ON reflex.alerts (received_at);
CREATE INDEX alerts_incident   ON reflex.alerts (incident_id);
CREATE INDEX alerts_agent_recv ON reflex.alerts (agent_id, received_at, id);   -- test-agent gate scan (10.3)

CREATE TABLE reflex.playbooks (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  key         text NOT NULL UNIQUE CHECK (key ~ '^P[0-9]{1,3}$'),
  name        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reflex.playbook_versions (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  playbook_id      uuid NOT NULL REFERENCES reflex.playbooks(id),
  version          integer NOT NULL CHECK (version > 0),
  manifest         jsonb NOT NULL,
  manifest_sha256  bytea NOT NULL CHECK (octet_length(manifest_sha256) = 32),
  status           text NOT NULL DEFAULT 'published' CHECK (status IN ('published')),
  published_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (playbook_id, version),
  CHECK (coalesce(manifest->>'act_webhook', '')      ~ '^/webhook/reflex-[a-z0-9-]+$'),   -- REQ-PB-001; missing key fails (no NULL pass)
  CHECK (coalesce(manifest->>'rollback_webhook', '') ~ '^/webhook/reflex-[a-z0-9-]+$')
);

CREATE TABLE reflex.tenant_playbooks (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           uuid NOT NULL REFERENCES reflex.tenants(id),
  playbook_id         uuid NOT NULL REFERENCES reflex.playbooks(id),
  enabled             boolean NOT NULL DEFAULT false,
  block_duration_s    integer NOT NULL DEFAULT 3600 CHECK (block_duration_s BETWEEN 60 AND 86400),
  target_agent_ids    text[] NOT NULL DEFAULT '{}' CHECK (reflex.valid_agent_ids(target_agent_ids)),
  trigger_rule_ids    text[] NOT NULL CHECK (reflex.valid_rule_ids(trigger_rule_ids)),
  trigger_rule_notes  jsonb NOT NULL DEFAULT '{}'::jsonb,       -- {"<rule_id>": "<decoder review note>"}
  updated_at          timestamptz NOT NULL DEFAULT now(),
  updated_by          text NOT NULL,
  UNIQUE (tenant_id, playbook_id)
);

CREATE TABLE reflex.allowlist_entries (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid NOT NULL REFERENCES reflex.tenants(id),
  cidr        cidr NOT NULL,
  category    text NOT NULL CHECK (category IN ('own_server','home_vpn','critical_infra','other')),
  note        text NOT NULL CHECK (char_length(note) BETWEEN 1 AND 200),
  source      text,
  fetched_on  date,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, cidr, category),
  CHECK (category <> 'critical_infra' OR (source IS NOT NULL AND fetched_on IS NOT NULL))   -- REQ-CISO-009
);
CREATE INDEX allowlist_cidr ON reflex.allowlist_entries USING gist (cidr inet_ops);

CREATE TABLE reflex.runs (
  id                       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id                uuid NOT NULL REFERENCES reflex.tenants(id),
  incident_id              uuid NOT NULL REFERENCES reflex.incidents(id),
  playbook_version_id      uuid NOT NULL REFERENCES reflex.playbook_versions(id),
  trigger_alert_id         uuid NOT NULL REFERENCES reflex.alerts(id),
  state                    text NOT NULL CHECK (state IN ('proposed','approved','denied','expired',
                             'dispatched','dispatch_blocked','dispatch_failed','callback_timeout','active',
                             'failed','rollback_pending','rollback_dispatched','rolled_back','rollback_failed')),
  state_reason             text,
  srcip                    inet NOT NULL,
  srcip_key                text NOT NULL,             -- IPv4 exact; IPv6 /64 prefix (REQ-PB-010)
  agent_id                 text NOT NULL CHECK (agent_id ~ '^[0-9]{3,5}$' AND agent_id <> '000'),
  action                   jsonb NOT NULL,            -- REQ-CISO-003 snapshot
  action_digest            bytea NOT NULL CHECK (octet_length(action_digest) = 32),
  rollback_key_id          text CHECK (rollback_key_id ~ '^k[0-9]{1,4}$'),
  dispatched_at            timestamptz,
  block_started_at         timestamptz,
  block_expires_at         timestamptz,
  affected_agents          text[] NOT NULL DEFAULT '{}',
  failed_agents            text[] NOT NULL DEFAULT '{}',
  wazuh_http_status        integer,
  rollback_cycle           smallint NOT NULL DEFAULT 1 CHECK (rollback_cycle >= 1),   -- +1 per T13 request (REQ-RB-003, REQ-RB-005)
  rollback_attempts        integer NOT NULL DEFAULT 0 CHECK (rollback_attempts BETWEEN 0 AND 6),   -- attempts in the current cycle
  rollback_next_attempt_at timestamptz,
  enrichment               jsonb,
  created_at               timestamptz NOT NULL DEFAULT now(),
  updated_at               timestamptz NOT NULL DEFAULT now(),
  CHECK (state IN ('proposed','approved','denied','expired','dispatch_blocked') OR block_expires_at IS NOT NULL),  -- REQ-RB-001
  CHECK (state IN ('proposed','approved','denied','expired','dispatch_blocked') OR rollback_key_id IS NOT NULL),
  CHECK (state <> 'rollback_pending' OR rollback_next_attempt_at IS NOT NULL)
);
CREATE UNIQUE INDEX runs_inflight_uq ON reflex.runs (tenant_id, srcip_key)
  WHERE state IN ('proposed','approved','dispatched','callback_timeout','active',
                  'rollback_pending','rollback_dispatched','rollback_failed');            -- REQ-PB-003 check 6 backstop
CREATE INDEX runs_state       ON reflex.runs (state, updated_at);
CREATE INDEX runs_cooldown    ON reflex.runs (tenant_id, srcip_key, updated_at DESC);
CREATE INDEX runs_agent_state ON reflex.runs (agent_id, state);
CREATE INDEX runs_expiry      ON reflex.runs (block_expires_at) WHERE state IN ('active','callback_timeout','failed');

CREATE TABLE reflex.approvals (
  id                      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id               uuid NOT NULL REFERENCES reflex.tenants(id),
  run_id                  uuid NOT NULL UNIQUE REFERENCES reflex.runs(id),
  tier                    text NOT NULL DEFAULT 'one_tap' CHECK (tier IN ('one_tap')),
  status                  text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied','expired')),
  created_at              timestamptz NOT NULL DEFAULT now(),
  deadline                timestamptz NOT NULL,
  decided_at              timestamptz,
  decided_by_approver_id  uuid REFERENCES reflex.approvers(id),
  decided_channel         text CHECK (decided_channel IN ('reflex','telegram','system')),
  decided_reason          text,
  CHECK (deadline > created_at),
  CHECK ((status = 'pending') = (decided_at IS NULL))
);
CREATE INDEX approvals_pending ON reflex.approvals (deadline) WHERE status = 'pending';

CREATE TABLE reflex.decisions (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id             uuid NOT NULL REFERENCES reflex.tenants(id),
  approval_id           uuid REFERENCES reflex.approvals(id),
  run_id                uuid REFERENCES reflex.runs(id),
  channel               text NOT NULL CHECK (channel IN ('reflex','telegram','system')),
  decision              text NOT NULL CHECK (decision IN ('approve','deny','rollback','none')),
  reflex_user_id        uuid REFERENCES reflex.users(id),
  telegram_user_id      bigint,
  approver_id           uuid REFERENCES reflex.approvers(id),
  presented_identifier  text NOT NULL CHECK (char_length(presented_identifier) <= 128),
  outcome               text NOT NULL CHECK (outcome IN ('accepted','refused')),
  reason                text CHECK (outcome = 'accepted' OR reason IS NOT NULL),
  action_digest         bytea,
  telegram_update_id    bigint,
  decided_at            timestamptz NOT NULL DEFAULT now(),
  CHECK ((decision = 'none') = (channel = 'system'))            -- 'system'/'none' only for tick or CLI revalidation (T3r, section 4.2)
);
CREATE INDEX decisions_run ON reflex.decisions (run_id, decided_at);

CREATE TABLE reflex.nonces (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES reflex.tenants(id),
  run_id       uuid NOT NULL REFERENCES reflex.runs(id),
  purpose      text NOT NULL CHECK (purpose IN ('act','rollback')),
  rollback_cycle smallint NOT NULL DEFAULT 1 CHECK (rollback_cycle >= 1),          -- runs.rollback_cycle at issue (REQ-RB-005)
  attempt      integer NOT NULL DEFAULT 1 CHECK (attempt BETWEEN 1 AND 6),          -- attempt within the cycle
  jti          text NOT NULL UNIQUE CHECK (jti ~ '^[A-Za-z0-9_-]{22,64}$'),       -- REQ-DSP-003
  claims_json  text NOT NULL,                     -- exact payload text minus rollback_token (section 5.5)
  issued_at    timestamptz NOT NULL,
  expires_at   timestamptz NOT NULL,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '300 seconds'),
  CHECK (NOT (claims_json::jsonb ? 'rollback_token')),
  CHECK (purpose = 'rollback' OR (rollback_cycle = 1 AND attempt = 1)),            -- one act nonce per run (REQ-DSP-004)
  UNIQUE (run_id, purpose, rollback_cycle, attempt)                                -- a T13 retry starts cycle n+1, so attempt 1 never collides (critic H-1)
);

CREATE TABLE reflex.nonce_claims (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       uuid NOT NULL REFERENCES reflex.tenants(id),
  nonce_id        uuid NOT NULL UNIQUE REFERENCES reflex.nonces(id),
  dispatch_jti    text NOT NULL UNIQUE,                                  -- REQ-DSP-007 UNIQUE
  claim_jti       text NOT NULL UNIQUE,
  run_id          uuid NOT NULL REFERENCES reflex.runs(id),
  purpose         text NOT NULL CHECK (purpose IN ('act','rollback')),
  outcome         text NOT NULL CHECK (outcome IN ('accepted','refused')),
  refusal_reason  text CHECK (outcome = 'accepted' OR refusal_reason IS NOT NULL),
  claimed_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (claim_jti = 'claim:' || dispatch_jti)
);
CREATE INDEX nonce_claims_timer ON reflex.nonce_claims (claimed_at) WHERE outcome = 'accepted';

CREATE TABLE reflex.callback_receipts (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          uuid NOT NULL REFERENCES reflex.tenants(id),
  callback_jti       text NOT NULL UNIQUE,
  nonce_id           uuid NOT NULL UNIQUE REFERENCES reflex.nonces(id),
  run_id             uuid NOT NULL REFERENCES reflex.runs(id),
  purpose            text NOT NULL CHECK (purpose IN ('act','rollback')),
  status             text NOT NULL CHECK (status IN ('succeeded','failed')),
  wazuh_http_status  integer,
  affected_agents    text[] NOT NULL DEFAULT '{}',
  failed_agents      text[] NOT NULL DEFAULT '{}',
  error              text CHECK (char_length(error) <= 200),
  completed_at       timestamptz NOT NULL,
  late               boolean NOT NULL DEFAULT false,
  applied            boolean NOT NULL,
  received_at        timestamptz NOT NULL DEFAULT now(),
  CHECK (callback_jti LIKE 'cb:%')
);

CREATE TABLE reflex.dispatch_attempts (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    uuid NOT NULL REFERENCES reflex.tenants(id),
  nonce_id     uuid NOT NULL REFERENCES reflex.nonces(id),
  attempt      integer NOT NULL CHECK (attempt BETWEEN 1 AND 3),
  started_at   timestamptz NOT NULL,
  finished_at  timestamptz NOT NULL,
  http_status  integer,                         -- NULL on network error or timeout
  outcome      text NOT NULL CHECK (outcome IN ('accepted','refused','retryable','unexpected_2xx','network_error','timeout')),
  error_class  text,                            -- for unexpected_2xx: 'empty_body' or 'body_mismatch' (4.4)
  UNIQUE (nonce_id, attempt)
);

CREATE TABLE reflex.telegram_messages (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id        uuid NOT NULL REFERENCES reflex.tenants(id),
  kind             text NOT NULL CHECK (kind IN ('card','notice','anchor')),
  run_id           uuid REFERENCES reflex.runs(id),
  approval_id      uuid REFERENCES reflex.approvals(id),
  chat_id          bigint NOT NULL,
  message_id       bigint,
  desired_text     text NOT NULL CHECK (char_length(desired_text) BETWEEN 1 AND 3500),
  desired_buttons  jsonb NOT NULL DEFAULT '[]'::jsonb,     -- [{"label":..,"action":"a|d|r","ref":..}]
  desired_version  integer NOT NULL DEFAULT 1,
  sent_version     integer NOT NULL DEFAULT 0,
  text_hashes      jsonb NOT NULL DEFAULT '[]'::jsonb,     -- last 3 Reflex-authored: [{"sha256","at","version","refs"}]
  history_sha256   text[] NOT NULL DEFAULT '{}'
                   CHECK (pg_catalog.cardinality(history_sha256) <= 32),  -- every text sent for this row, hex, oldest dropped past 32 (6.5 rules 3a and 3b)
  markup_sha256    bytea,
  priority         smallint NOT NULL CHECK (priority IN (0,1,2)),   -- 0 edit/expiry, 1 card, 2 notice
  attempts         integer NOT NULL DEFAULT 0,
  next_attempt_at  timestamptz NOT NULL DEFAULT now(),
  last_error       text,
  failed           boolean NOT NULL DEFAULT false,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (chat_id, message_id)
);
CREATE INDEX telegram_outbox ON reflex.telegram_messages (priority, next_attempt_at) WHERE sent_version < desired_version AND NOT failed;
CREATE UNIQUE INDEX telegram_card_per_run ON reflex.telegram_messages (run_id) WHERE kind = 'card';

CREATE TABLE reflex.telegram_state (
  id                     uuid PRIMARY KEY DEFAULT '00000000-0000-4000-8000-00000000a001'
                         CHECK (id = '00000000-0000-4000-8000-00000000a001'),
  bot_id                 bigint NOT NULL,
  update_offset          bigint NOT NULL DEFAULT 0,
  ignored_count          bigint NOT NULL DEFAULT 0,
  poller_status          text NOT NULL DEFAULT 'starting'
                         CHECK (poller_status IN ('starting','ok','conflict','error','bot_id_mismatch','disabled')),
  last_poll_at           timestamptz,
  last_webhook_check_at  timestamptz,
  updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE reflex.sessions (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id            uuid NOT NULL REFERENCES reflex.tenants(id),
  user_id              uuid NOT NULL REFERENCES reflex.users(id) ON DELETE CASCADE,
  session_hash         bytea NOT NULL UNIQUE CHECK (octet_length(session_hash) = 32),
  csrf_hash            bytea NOT NULL CHECK (octet_length(csrf_hash) = 32),
  roles_version        integer NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  last_seen_at         timestamptz NOT NULL DEFAULT now(),
  absolute_expires_at  timestamptz NOT NULL,
  revoked_at           timestamptz
);
CREATE INDEX sessions_user ON reflex.sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE reflex.enrichment_cache (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  provider    text NOT NULL CHECK (provider IN ('abuseipdb','greynoise')),
  ip          inet NOT NULL,
  result      jsonb NOT NULL,
  fetched_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  UNIQUE (provider, ip)
);

CREATE TABLE reflex.settings (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   uuid REFERENCES reflex.tenants(id),          -- NULL = deployment-wide
  key         text NOT NULL CHECK (key IN ('dispatch_enabled','integrity_failed','telegram_enabled',
                'action_attestation','last_verify','verify_requested_at','intake_stale_notified_at',
                'scheduler_last_tick_at','last_backup','last_anchor','storm_notice_last_at',
                'backup_notice_last_at','clock_last','daily_jobs','test_agent_gate')),
  value       jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  updated_by  text NOT NULL,
  UNIQUE NULLS NOT DISTINCT (tenant_id, key)
);

CREATE TABLE reflex.ledger (
  seq          bigint PRIMARY KEY CHECK (seq >= 1),
  occurred_at  timestamptz NOT NULL,
  tenant_id    uuid NOT NULL REFERENCES reflex.tenants(id),
  event_type   text NOT NULL CHECK (event_type IN ('alert_received','incident_opened','incident_closed',
                 'proposal_created','proposal_skipped','decision_accepted','decision_refused','approval_expired',
                 'dispatch_attempted','dispatch_refused_by_engine','dispatch_failed','dispatch_blocked',
                 'nonce_claimed','nonce_claim_refused','callback_received','callback_refused','callback_timeout',
                 'block_expiry_triggered','rollback_requested','rollback_dispatched','rollback_completed',
                 'rollback_failed','config_changed','ledger_head_anchored')),
  actor_type   text NOT NULL CHECK (actor_type IN ('system','user','approver','machine','cli')),
  actor_id     text NOT NULL CHECK (char_length(actor_id) BETWEEN 1 AND 128),
  subject      jsonb NOT NULL,
  payload      jsonb NOT NULL,
  canonical    text NOT NULL,
  prev_hash    bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  hash         bytea NOT NULL UNIQUE CHECK (octet_length(hash) = 32)
);
CREATE INDEX ledger_run ON reflex.ledger ((subject->>'run_id'), seq);

CREATE TABLE reflex.ledger_head (
  id          uuid PRIMARY KEY DEFAULT '00000000-0000-4000-8000-00000000c0de'
              CHECK (id = '00000000-0000-4000-8000-00000000c0de'),
  seq         bigint NOT NULL CHECK (seq >= 0),
  hash        bytea NOT NULL CHECK (octet_length(hash) = 32),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO reflex.ledger_head (seq, hash) VALUES (0, decode(repeat('00', 32), 'hex'));   -- genesis: 32 zero bytes
"""

# --------------------------------------------------------------------------
# 3.3 Triggers
# --------------------------------------------------------------------------
TRIGGERS_SQL = r"""
-- Link guard: SECURITY DEFINER, owned by reflex_owner (REQ-CISO-023)
CREATE FUNCTION reflex.ledger_link_guard() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = reflex, pg_temp AS
$$
DECLARE
  h_seq  bigint;
  h_hash bytea;
  c      jsonb;
BEGIN
  SELECT lh.seq, lh.hash INTO h_seq, h_hash
    FROM reflex.ledger_head lh
   WHERE lh.id = '00000000-0000-4000-8000-00000000c0de'
   FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'ledger_head_missing' USING ERRCODE = 'P0001'; END IF;
  IF NEW.seq <> h_seq + 1 THEN RAISE EXCEPTION 'ledger_seq_mismatch' USING ERRCODE = 'P0001'; END IF;
  IF NEW.prev_hash <> h_hash THEN RAISE EXCEPTION 'ledger_prev_hash_mismatch' USING ERRCODE = 'P0001'; END IF;
  IF NEW.hash <> pg_catalog.sha256(NEW.prev_hash || pg_catalog.convert_to(NEW.canonical, 'UTF8')) THEN
    RAISE EXCEPTION 'ledger_hash_mismatch' USING ERRCODE = 'P0001';
  END IF;
  c := NEW.canonical::jsonb;
  IF (c->>'seq')::bigint IS DISTINCT FROM NEW.seq
     OR c->>'event_type' IS DISTINCT FROM NEW.event_type
     OR c->>'tenant_id'  IS DISTINCT FROM NEW.tenant_id::text
     OR c->>'prev_hash'  IS DISTINCT FROM pg_catalog.encode(NEW.prev_hash, 'hex')
     OR c->>'occurred_at' IS DISTINCT FROM
        pg_catalog.to_char(NEW.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
     OR c->'actor'->>'type' IS DISTINCT FROM NEW.actor_type
     OR c->'actor'->>'id'   IS DISTINCT FROM NEW.actor_id
     OR c->'subject' IS DISTINCT FROM NEW.subject
     OR c->'payload' IS DISTINCT FROM NEW.payload THEN
    RAISE EXCEPTION 'ledger_canonical_mismatch' USING ERRCODE = 'P0001';
  END IF;
  UPDATE reflex.ledger_head
     SET seq = NEW.seq, hash = NEW.hash, updated_at = pg_catalog.now()
   WHERE id = '00000000-0000-4000-8000-00000000c0de';
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION reflex.ledger_link_guard() FROM PUBLIC;
CREATE TRIGGER ledger_link_guard BEFORE INSERT ON reflex.ledger
  FOR EACH ROW EXECUTE FUNCTION reflex.ledger_link_guard();

-- Append-only for every role (REQ-LED-002)
CREATE FUNCTION reflex.reject_mutation() RETURNS trigger
  LANGUAGE plpgsql SET search_path = reflex, pg_temp AS
$$ BEGIN RAISE EXCEPTION '%: % is not allowed', TG_TABLE_NAME, TG_OP USING ERRCODE = 'P0001'; END $$;
CREATE TRIGGER ledger_no_update_delete BEFORE UPDATE OR DELETE ON reflex.ledger
  FOR EACH ROW EXECUTE FUNCTION reflex.reject_mutation();
CREATE TRIGGER ledger_no_truncate BEFORE TRUNCATE ON reflex.ledger
  FOR EACH STATEMENT EXECUTE FUNCTION reflex.reject_mutation();
CREATE TRIGGER ledger_head_no_delete BEFORE DELETE ON reflex.ledger_head
  FOR EACH ROW EXECUTE FUNCTION reflex.reject_mutation();
CREATE TRIGGER ledger_head_no_truncate BEFORE TRUNCATE ON reflex.ledger_head
  FOR EACH STATEMENT EXECUTE FUNCTION reflex.reject_mutation();

-- ledger_head may change only from inside the link guard (trigger depth 2)
CREATE FUNCTION reflex.ledger_head_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = reflex, pg_temp AS
$$ BEGIN
  IF pg_catalog.pg_trigger_depth() < 2 THEN
    RAISE EXCEPTION 'ledger_head is advanced only by the link guard' USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER ledger_head_update_guard BEFORE UPDATE ON reflex.ledger_head
  FOR EACH ROW EXECUTE FUNCTION reflex.ledger_head_guard();

-- Immutable published playbook versions (REQ-PB-001)
CREATE TRIGGER playbook_versions_immutable BEFORE UPDATE OR DELETE ON reflex.playbook_versions
  FOR EACH ROW EXECUTE FUNCTION reflex.reject_mutation();

-- Run guard: immutable snapshot and legal transitions (REQ-CISO-003, REQ-DATA-003)
CREATE FUNCTION reflex.runs_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = reflex, pg_temp AS
$$
BEGIN
  IF NEW.action IS DISTINCT FROM OLD.action OR NEW.action_digest IS DISTINCT FROM OLD.action_digest
     OR NEW.srcip IS DISTINCT FROM OLD.srcip OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.playbook_version_id IS DISTINCT FROM OLD.playbook_version_id
     OR (OLD.rollback_key_id IS NOT NULL AND NEW.rollback_key_id IS DISTINCT FROM OLD.rollback_key_id) THEN
    RAISE EXCEPTION 'run_snapshot_immutable' USING ERRCODE = 'P0001';
  END IF;
  -- rollback_cycle grows by exactly 1, and only on rollback_failed -> rollback_pending (T13, critic H-1)
  IF NEW.rollback_cycle IS DISTINCT FROM OLD.rollback_cycle
     AND NOT (OLD.state = 'rollback_failed' AND NEW.state = 'rollback_pending'
              AND NEW.rollback_cycle = OLD.rollback_cycle + 1) THEN
    RAISE EXCEPTION 'rollback_cycle_change_not_allowed' USING ERRCODE = 'P0001';
  END IF;
  IF NEW.state IS DISTINCT FROM OLD.state THEN
    IF NOT ((OLD.state, NEW.state) IN (
        ('proposed','approved'), ('proposed','denied'), ('proposed','expired'),
        ('approved','dispatched'), ('approved','dispatch_blocked'),
        ('dispatched','active'), ('dispatched','failed'), ('dispatched','callback_timeout'), ('dispatched','dispatch_failed'),
        ('callback_timeout','active'), ('callback_timeout','failed'), ('callback_timeout','rollback_pending'),
        ('failed','rollback_pending'), ('active','rollback_pending'),
        ('rollback_pending','rollback_dispatched'),
        ('rollback_dispatched','rolled_back'), ('rollback_dispatched','rollback_pending'), ('rollback_dispatched','rollback_failed'),
        ('rollback_failed','rollback_pending'))) THEN
      RAISE EXCEPTION 'illegal_transition %->%', OLD.state, NEW.state USING ERRCODE = 'P0001';
    END IF;
    IF OLD.state = 'dispatched' AND NEW.state = 'dispatch_failed' AND EXISTS (
         SELECT 1 FROM reflex.nonce_claims c JOIN reflex.nonces n ON n.id = c.nonce_id
          WHERE n.run_id = NEW.id AND n.purpose = 'act' AND c.outcome = 'accepted') THEN
      RAISE EXCEPTION 'claimed_run_cannot_fail_dispatch' USING ERRCODE = 'P0001';
    END IF;
    IF OLD.state = 'failed' AND NEW.state = 'rollback_pending' AND pg_catalog.cardinality(NEW.affected_agents) = 0 THEN
      RAISE EXCEPTION 'failed_run_without_affected_agents' USING ERRCODE = 'P0001';
    END IF;
  END IF;
  NEW.updated_at := pg_catalog.now();
  RETURN NEW;
END
$$;
CREATE TRIGGER runs_guard BEFORE UPDATE ON reflex.runs FOR EACH ROW EXECUTE FUNCTION reflex.runs_guard();
CREATE TRIGGER runs_no_delete BEFORE DELETE ON reflex.runs FOR EACH ROW EXECUTE FUNCTION reflex.reject_mutation();
"""

# --------------------------------------------------------------------------
# 3.4 Grants
# --------------------------------------------------------------------------
GRANTS_SQL = r"""
ALTER FUNCTION reflex.ledger_link_guard() OWNER TO reflex_owner;      -- all objects already owned via SET ROLE
GRANT SELECT, INSERT ON reflex.ledger TO reflex_app;                  -- \dp ledger: reflex_app=ar
GRANT SELECT ON reflex.ledger_head TO reflex_app;                     -- \dp ledger_head: reflex_app=r
GRANT SELECT ON reflex.tenants, reflex.playbooks, reflex.playbook_versions, reflex.alembic_version TO reflex_app;
GRANT SELECT, INSERT ON reflex.decisions, reflex.nonces, reflex.nonce_claims,
                        reflex.callback_receipts, reflex.dispatch_attempts TO reflex_app;
GRANT SELECT, INSERT, UPDATE ON reflex.users, reflex.approvers, reflex.incidents, reflex.alerts,
                                reflex.tenant_playbooks, reflex.runs, reflex.approvals,
                                reflex.telegram_messages, reflex.settings TO reflex_app;
GRANT SELECT, UPDATE ON reflex.telegram_state TO reflex_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON reflex.user_roles, reflex.allowlist_entries,
                                        reflex.sessions, reflex.enrichment_cache TO reflex_app;
GRANT EXECUTE ON FUNCTION reflex.valid_agent_ids(text[]), reflex.valid_rule_ids(text[]) TO reflex_app;
"""


def _execute_script(script: str) -> None:
    """Run a multi-statement script with no parameters (no placeholder parsing)."""
    op.get_bind().exec_driver_sql(script, execution_options={"no_parameters": True})


def upgrade() -> None:
    _execute_script(SCHEMA_SQL)
    _execute_script(TRIGGERS_SQL)
    _execute_script(GRANTS_SQL)


def downgrade() -> None:
    # The ledger is append-only for every role (REQ-LED-002): no migration
    # drops it. Recovery from a bad schema is a restore (spec 12.3).
    raise RuntimeError("0001 has no downgrade: the ledger is append-only (REQ-LED-002)")
