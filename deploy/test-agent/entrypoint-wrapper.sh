#!/bin/sh
# reflex-entrypoint: create the Reflex chains, supervise the sweeper, then hand over to the image's own entrypoint.
set -eu
/var/ossec/active-response/bin/reflex-fw --init
( while :; do /usr/local/sbin/reflex-fw-sweeper || true; sleep 5; done ) &   # sweeper loops every 15 s (8.4)
exec /init "$@"   # the base image's ENTRYPOINT (P-03.2, preflight record, build session, 2026-12-13)
