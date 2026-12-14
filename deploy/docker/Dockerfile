# One image for every Reflex service (spec 2.4). Build context: repository root.
#   docker build -f deploy/docker/Dockerfile -t reflex:<version>-<gitsha> .
# The base is pinned by digest (deploy/reflex-host/image-lock.json, checked by
# scripts/ci/check-digests.py) [REQ-CISO-029]. Compose sets every `command`, so
# there is no ENTRYPOINT; the image holds no curl and no compiler (spec 2.4).

# ---------------------------------------------------------------- build
# python:3.12-slim-trixie
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv

# Hash-locked dependencies only (REQ-SEC-011, REQ-CISO-029).
COPY requirements/runtime.txt /build/requirements/runtime.txt
RUN /opt/venv/bin/pip install --no-deps --require-hashes -r /build/requirements/runtime.txt

# The package itself; the build backend (setuptools) comes from the lock above.
COPY pyproject.toml /build/pyproject.toml
COPY src /build/src
RUN /opt/venv/bin/pip install --no-deps --no-build-isolation /build

# The stage ends unprivileged (trivy config DS-0002, spec 10.6).
USER 10001

# ------------------------------------------------------- PGDG signing key
# The PostgreSQL apt repository key is committed (deploy/docker/pgdg-ACCC4CF8.asc)
# and accepted only if its fingerprint equals the one pinned here (spec 2.4).
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS pgdg-key

ARG PGDG_FINGERPRINT=B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
COPY deploy/docker/pgdg-ACCC4CF8.asc /tmp/pgdg.asc
# gnupg lives in this throwaway stage only; the runtime stage receives the dearmored keyring.
# hadolint ignore=DL3008
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends gnupg; \
    export GNUPGHOME=/tmp/gnupg; mkdir -m 0700 "$GNUPGHOME"; \
    fprs="$(gpg --batch --show-keys --with-colons /tmp/pgdg.asc | awk -F: '$1 == "fpr" { print $10 }')"; \
    [ "$fprs" = "$PGDG_FINGERPRINT" ] || { echo "PGDG key fingerprint mismatch: $fprs" >&2; exit 1; }; \
    gpg --batch --dearmor -o /pgdg.gpg /tmp/pgdg.asc; \
    rm -rf /var/lib/apt/lists/* "$GNUPGHOME"
USER 10001

# -------------------------------------------------------------- runtime
FROM python:3.12-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

# Package versions verified at WP-11 for amd64 and arm64 against the
# trixie-pgdg and Debian trixie indexes on 2026-12-13.
ARG PG_CLIENT_VERSION=16.16-1.pgdg13+1
ARG AGE_VERSION=1.2.1-1+b5

COPY --from=pgdg-key /pgdg.gpg /usr/share/keyrings/pgdg.gpg

# pg_dump 16 for reflex-backup (Debian's own client is another major) and age
# for the encrypted dumps (spec 12.3); user reflex (uid 10001, no shell).
# `apt-get upgrade` takes the Debian security fixes released after the pinned
# base was built (the 10.6 image-scan gate fails on any fixable HIGH/CRITICAL);
# the resulting image is pinned by image ID in image-lock.json at deploy.
RUN set -eu; \
    chmod 0644 /usr/share/keyrings/pgdg.gpg; \
    echo "deb [signed-by=/usr/share/keyrings/pgdg.gpg] https://apt.postgresql.org/pub/repos/apt trixie-pgdg main" \
      > /etc/apt/sources.list.d/pgdg.list; \
    apt-get update; \
    apt-get upgrade -y --no-install-recommends; \
    apt-get install -y --no-install-recommends \
      "postgresql-client-16=${PG_CLIENT_VERSION}" "age=${AGE_VERSION}"; \
    apt-get clean; rm -rf /var/lib/apt/lists/*; \
    groupadd --system --gid 10001 reflex; \
    useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent \
      --shell /usr/sbin/nologin reflex; \
    /usr/lib/postgresql/16/bin/pg_dump --version | grep -q ' 16\.'; \
    age --version >/dev/null

COPY --from=build /opt/venv /opt/venv
# Read at run time from /app (reflex-migrate resolve_paths, ledger schema, 10.2 seeds, 12.3).
COPY migrations /app/migrations
COPY seeds /app/seeds
COPY schemas /app/schemas

# Root-owned and read-only for the service user; the root filesystem is
# read-only at run time anyway (compose `read_only: true`).
RUN set -eu; \
    find /app -type d -exec chmod 0755 {} +; \
    find /app -type f -exec chmod 0644 {} +; \
    find /app -name __pycache__ -prune -exec rm -rf {} +

# Mount points of the named volumes, owned by the service user: an empty named volume
# takes the owner and mode of the image directory it is first mounted on, and without
# these Docker creates it root-owned 0755, so reflex-backup (uid 10001) could not write
# /status (backup-status volume, both compose files) or /backups (scratch volume).
# The worker's read-only mount of the same status volume gets the same owner, whichever
# container mounts it first. deploy.sh bind-mounts /var/backups/reflex (10001 0700).
RUN set -eu; \
    install -d -o 10001 -g 10001 -m 0755 /status /var/lib/reflex-backup-status; \
    install -d -o 10001 -g 10001 -m 0700 /backups

ENV PATH=/opt/venv/bin:/usr/lib/postgresql/16/bin:/usr/local/bin:/usr/bin:/bin \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    REFLEX_MIGRATIONS_DIR=/app/migrations \
    REFLEX_SEEDS_DIR=/app/seeds \
    REFLEX_SCHEMAS_DIR=/app/schemas

WORKDIR /app
USER 10001
