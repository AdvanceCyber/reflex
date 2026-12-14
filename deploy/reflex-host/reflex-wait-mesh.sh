#!/bin/bash
# reflex-wait-mesh.sh <mesh IPv4> <interface> <seconds> — REQ-OPS-011 (spec 1.7)
# ExecStartPre of reflex-compose.service: wait until the NetBird mesh address is
# on its interface, so the <mesh IP>:8470 publish can bind at boot.
# Polls once per second; exit 0 as soon as the address is present, else exit 1.
set -euo pipefail
ip_addr=${1:?usage: reflex-wait-mesh.sh <mesh IPv4> <interface> <seconds>}
dev=${2:?usage: reflex-wait-mesh.sh <mesh IPv4> <interface> <seconds>}
limit=${3:?usage: reflex-wait-mesh.sh <mesh IPv4> <interface> <seconds>}
[[ "$ip_addr" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "reflex-wait-mesh: not an IPv4 address: $ip_addr" >&2; exit 64; }
[[ "$dev" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "reflex-wait-mesh: not an interface name: $dev" >&2; exit 64; }
[[ "$limit" =~ ^[0-9]{1,4}$ ]] || { echo "reflex-wait-mesh: seconds must be 0..9999" >&2; exit 64; }
for ((i = 0; i <= limit; i++)); do
  # `ip` failing (interface not created yet) counts as "not yet", never as an error.
  if ip -4 -o addr show dev "$dev" 2>/dev/null | grep -qF "inet $ip_addr/"; then
    exit 0
  fi
  [ "$i" -lt "$limit" ] && sleep 1
done
echo "mesh IP not on $dev after $limit s" >&2
exit 1
