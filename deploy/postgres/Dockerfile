# Reflex's derived PostgreSQL 16 image (erratum E-02, docs/spec/errata-phases-1-2.md).
# Build context: repository root.
#   docker build -f deploy/postgres/Dockerfile -t reflex-postgres:16-<gitsha> .
#
# The stock postgres:16 image fails the 10.6 image-scan gate (AT-023 part 2):
# fixable HIGH/CRITICAL findings in gosu's Go standard library and in Debian
# packages, with no newer upstream build. This image starts FROM the same
# digest-pinned base (deploy/reflex-host/image-lock.json, checked by
# scripts/ci/check-digests.py) [REQ-CISO-029] and changes exactly three things:
#   1. Debian updates released after the base was built (`apt-get upgrade`, no
#      new packages; the PostgreSQL packages are held at the base's PG_VERSION,
#      so the server binaries are the ones the digest pins);
#   2. gosu is removed. docker-entrypoint.sh calls gosu only when it runs as
#      uid 0, to step down to postgres; the db service runs as 999:999 from the
#      start (spec 1.3), so the entrypoint never reaches that branch. Started as
#      root, the entrypoint now fails closed ("gosu: command not found");
#   3. the Debian snakeoil key pair that the base generated at its own build is
#      removed: its private key ships to everyone who pulls the public digest
#      (Trivy secret finding, HIGH), and Reflex never uses it (initdb leaves
#      ssl off; db is reached only on the internal backend network).
# Deleting a file in a later layer leaves it in the base layer, so the patched
# filesystem is copied into a single layer (stage 2) and the base's runtime
# configuration is restated verbatim, without GOSU_VERSION.
# The image is pinned by image ID in /opt/reflex/image-lock.json at deploy.

# ------------------------------------------------------------- patched
# postgres:16
FROM postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a AS patched

USER root
# hadolint ignore=DL3005
RUN set -eu; \
    dpkg-query -W -f '${Package}\n' | sort > /tmp/pkgs.before; \
    held="$(dpkg-query -W -f '${Package} ${db:Status-Abbrev}\n' \
      | awk '$2 == "ii" && $1 ~ /^(postgresql|libpq)/ { print $1 }')"; \
    [ -n "$held" ] || { echo "no PostgreSQL packages found to hold" >&2; exit 1; }; \
    apt-mark hold $held >/dev/null; \
    apt-get update; \
    apt-get upgrade -y --no-install-recommends; \
    apt-get clean; rm -rf /var/lib/apt/lists/*; \
    apt-mark unhold $held >/dev/null; \
    dpkg-query -W -f '${Package}\n' | sort > /tmp/pkgs.after; \
    cmp -s /tmp/pkgs.before /tmp/pkgs.after \
      || { echo "apt-get upgrade changed the package set" >&2; diff /tmp/pkgs.before /tmp/pkgs.after >&2; exit 1; }; \
    [ "$(dpkg-query -W -f '${Version}' "postgresql-${PG_MAJOR}")" = "$PG_VERSION" ] \
      || { echo "postgresql-${PG_MAJOR} is not the base's ${PG_VERSION}" >&2; exit 1; }; \
    rm -f /tmp/pkgs.before /tmp/pkgs.after /usr/local/bin/gosu \
      /etc/ssl/private/ssl-cert-snakeoil.key /etc/ssl/certs/ssl-cert-snakeoil.pem; \
    if command -v gosu >/dev/null 2>&1; then echo "gosu still present" >&2; exit 1; fi; \
    [ "$(id -u postgres):$(id -g postgres)" = "999:999" ] \
      || { echo "postgres is not 999:999 in the base" >&2; exit 1; }
USER 999:999

# --------------------------------------------------------------- final
FROM scratch
COPY --from=patched / /

# The base's configuration (docker image inspect of the pinned digest), minus
# GOSU_VERSION; tests/deploy/test_postgres_image.py compares the two.
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/postgresql/16/bin \
    LANG=en_US.utf8 \
    PG_MAJOR=16 \
    PG_VERSION=16.16-1.pgdg13+1 \
    PGDATA=/var/lib/postgresql/data
VOLUME /var/lib/postgresql/data
STOPSIGNAL SIGINT
EXPOSE 5432
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postgres"]

# The db service sets `user: "999:999"` too; the image default matches, so a
# plain `docker run` never starts the entrypoint as root (trivy config DS-0002).
USER 999:999
RUN [ "$(dpkg-query -W -f '${Version}' "postgresql-${PG_MAJOR}")" = "$PG_VERSION" ] \
    && [ ! -e /usr/local/bin/gosu ] && [ ! -e /etc/ssl/certs/ssl-cert-snakeoil.pem ]
