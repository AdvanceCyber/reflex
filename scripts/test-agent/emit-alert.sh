#!/bin/bash
# emit-alert.sh <ip> — write one self-test marker inside reflex-test-agent (raises rule 101470 at level 10).
# Spec 8.5 [REQ-TEST-003]. Run as root on the Reflex host. Live addresses come only from the signed pool (13.6) through
# scripts/live/lib/test-ip.sh, which refuses any other address before this script is called.
set -euo pipefail
ip=${1:?usage: emit-alert.sh <ip>}
python3 -I -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); sys.exit(0 if a.is_global and str(a)==sys.argv[1] else 3)' "$ip" \
  || { echo "emit-alert: $ip is not a canonical global unicast address" >&2; exit 3; }
id=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
printf 'reflex-selftest: marker srcip=%s nonce=%s\n' "$ip" "$id" \
  | docker exec -i reflex-test-agent sh -c 'cat >> /var/log/reflex-selftest.log'
echo "emit-alert: marker written srcip=$ip nonce=$id"
