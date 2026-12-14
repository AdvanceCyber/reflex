# Reflex

Reflex is an approvals-first response console for [Wazuh](https://wazuh.com). It turns
Wazuh alerts into proposed actions, asks a named human to approve each one (in the web
console or on Telegram), runs the approved action through a prebuilt
[n8n](https://n8n.io) playbook, and keeps a rollback for every action it takes.

Operators trigger, approve, deny and roll back. They never edit the playbooks: each
playbook is a reviewed, versioned workflow that Reflex calls with a signed, single-use
request.

> **Status:** early (0.1.0, Phases 1 and 2). One playbook ships: **P1, block an attacking
> IP** on a Wazuh agent with a firewall drop, with rollback and expiry. Expect breaking
> changes.

## How it works

```
Wazuh manager ──custom-reflex integration (HMAC-signed)──▶ Reflex intake (mesh :8470)
                                                              │
                                     incident + proposed run  │
                                                              ▼
                                Operator console / Telegram card ──approve──▶ worker
                                                                                │
                                   signed JWT, timestamp, single-use nonce      ▼
                                                     n8n playbook (mesh :8471 via nginx)
                                                                                │
                                         Wazuh API: active response on the agent
                                                                                │
                              callback with a rollback token ◀──────────────────┘
```

* **Intake.** A Wazuh custom integration (`wazuh/integrations/custom-reflex.py`) posts
  alerts at or above a set level to Reflex, signed with a rotating HMAC keyring.
* **Proposals and approvals.** Reflex groups alerts into incidents, applies guards (never
  block private, reserved or critical-infrastructure addresses, never act on protected
  agents) and proposes a run. A human approves or denies it in the console or with a
  Telegram button. Cards are integrity-checked, so an altered or foreign card is refused.
* **Dispatch.** The worker calls the n8n playbook with a short-lived JWT, a timestamp and
  a single-use nonce. n8n runs the Wazuh active response and calls back with the result
  and a rollback token.
* **Rollback and expiry.** Every action can be rolled back from the console or Telegram,
  and blocks expire on schedule.
* **Ledger.** Every state change is written to an append-only, hash-chained ledger in
  PostgreSQL, anchored periodically into Wazuh so tampering is detectable.
* **Watchdog.** A host watchdog checks the stack and reports through its own path, and a
  separate dead-man host alerts if the watchdog itself goes quiet.

## Layout

| Path | What it is |
| --- | --- |
| `src/reflex/` | The application: intake, console, Telegram, worker, ledger, CLI, watchdog |
| `migrations/` | Alembic migrations and seed data |
| `n8n/workflows/` | Playbook templates (P1 act and rollback) and their provisioning config |
| `wazuh/` | Integration script, rules, decoders, active-response scripts, RBAC role |
| `deploy/reflex-host/` | Docker Compose stack, secret rendering, firewall and deploy scripts |
| `deploy/wazuh-host/` | Integration installer and the nginx listener in front of n8n |
| `deploy/deadman/` | The independent dead-man check |
| `deploy/test-agent/` | A disposable Wazuh agent container for end-to-end tests |
| `scripts/` | CI gates, operations, test-agent and Wazuh-host helpers |
| `tests/` | Unit, integration and container tests |
| `tools/export-oss.py` | Builds this public tree from a private deployment checkout |

## Requirements

* A Wazuh 4.x manager, and the ability to add an integration, rules and an active
  response to it.
* n8n, reachable from Reflex only over a private network.
* A Linux host with Docker Compose for Reflex itself (PostgreSQL 16 runs in the stack).
* An overlay mesh between the hosts (NetBird, Tailscale or WireGuard). Reflex publishes
  its machine API only on the mesh address. Nothing is exposed to the internet.
* A self-hosted [Infisical](https://infisical.com) vault for secrets. Secrets reach the
  containers as files under `/run/secrets`, never as environment variables.
* A Telegram bot and an approval chat, if you want approvals on Telegram.

## Configuration

Every value that describes *your* installation lives in local, uncommitted files:

* `/etc/reflex/site.env` (from `deploy/site.env.example`): mesh addresses, SSH port,
  vault URL, identities and folders. The scripts read it as data and never source it.
* `/etc/reflex/reflex.env` (from `deploy/reflex-host/reflex.env.example`; the options
  are listed in `.env.example`): application settings and secret *names* only.
* `/etc/reflex/watchdog.env` and, on the dead-man host, `/etc/reflex/deadman.env`.
* `/etc/reflex/backup-age-recipient.txt`: the public `age` recipient for backups.

The shipped examples use documentation-only values (RFC 5737 and RFC 6598 addresses,
`example.com`, placeholder IDs). Replace them all. In particular:

* `deploy/wazuh-host/nginx/reflex-8471.conf` allows one mesh address. Set it to your
  Reflex host's mesh IP before installing.
* `deploy/wazuh-host/install-integration.sh` renders the integration's target host and
  the anchor rule's agent name with `--reflex-host` and `--reflex-agent-name`.
* `REFLEX_PROTECTED_AGENT_IDS` must list every production agent. Reflex refuses to act
  on, or enrol a test agent as, any of them.

## Running the tests

```sh
python3.12 -m venv .venv
.venv/bin/pip install --no-deps --require-hashes \
  -r requirements/runtime.txt -r requirements/dev.txt
.venv/bin/pip install --no-deps --no-build-isolation -e .
.venv/bin/python -m pytest
```

Many tests start containers (PostgreSQL, nginx, a Wazuh manager), so Docker must be
running. `scripts/ci/run-all.sh` runs the same gates as CI: lint, type checks, the
test suite, secret scanning, dependency and image scanning.

## Known limitations

* `install-integration.sh` adds Reflex beside an existing `custom-n8n` integration block
  in `ossec.conf` and expects that block to be present.
* Only playbook P1 (block an IP) exists so far.
* Code comments cite sections of the project's design specification (`spec 7.8`,
  `REQ-…`, `AT-…`). The specification itself is not part of this repository.

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`. Copyright 2026 AdvanceCyber.

## Security

Please report vulnerabilities privately through GitHub's security advisories for this
repository rather than in a public issue.
