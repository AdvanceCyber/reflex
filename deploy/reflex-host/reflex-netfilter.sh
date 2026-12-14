#!/bin/bash
# reflex-netfilter.sh apply|remove|check  — idempotent; REQ-CISO-017 mechanism (a)
set -euo pipefail
# Site values come from the environment or, when unset, from the site file
# (deploy/site.env.example). The file is read as data, never sourced.
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "$(basename "$0"): $1 is not set (environment or $SITE_ENV)" >&2; exit 78; }
  printf '%s' "$v"
}
MESH_IP=$(site REFLEX_MESH_IP); ENGINE_MESH=$(site REFLEX_ENGINE_MESH_IP); MESH_IF=$(site REFLEX_MESH_IF); PORT=8470
mode=${1:-apply}
if ! iptables -w -nL DOCKER-USER >/dev/null 2>&1; then
  echo "reflex-netfilter: DOCKER-USER chain missing (Docker nftables backend?): stop and escalate" >&2; exit 2
fi
match=(-p tcp -m conntrack --ctstate NEW --ctorigdst "$MESH_IP" --ctorigdstport "$PORT")
out=(-d 10.247.72.0/24 -p tcp -m multiport --dports '8470,8472' -j ACCEPT)   # E-14: host -> edge (docker-proxy for the loopback publishes, where the host OUTPUT policy is DROP)
case "$mode" in
  apply)
    iptables -w -C OUTPUT "${out[@]}" 2>/dev/null || iptables -w -I OUTPUT 1 "${out[@]}"   # E-14
    iptables -w -N REFLEX-8470 2>/dev/null || true
    iptables -w -F REFLEX-8470
    iptables -w -A REFLEX-8470 -i "$MESH_IF" -s "$ENGINE_MESH" -j RETURN
    iptables -w -A REFLEX-8470 -j DROP
    iptables -w -C DOCKER-USER "${match[@]}" -j REFLEX-8470 2>/dev/null \
      || iptables -w -I DOCKER-USER 1 "${match[@]}" -j REFLEX-8470
    for IF in docker0 'br+'; do                          # userland-proxy path
      iptables -w -C INPUT -i "$IF" -p tcp -d "$MESH_IP" --dport "$PORT" -j DROP 2>/dev/null \
        || iptables -w -I INPUT 1 -i "$IF" -p tcp -d "$MESH_IP" --dport "$PORT" -j DROP
    done ;;
  remove)
    iptables -w -D OUTPUT "${out[@]}" 2>/dev/null || true   # E-14
    iptables -w -D DOCKER-USER "${match[@]}" -j REFLEX-8470 2>/dev/null || true
    for IF in docker0 'br+'; do iptables -w -D INPUT -i "$IF" -p tcp -d "$MESH_IP" --dport "$PORT" -j DROP 2>/dev/null || true; done
    iptables -w -F REFLEX-8470 2>/dev/null || true; iptables -w -X REFLEX-8470 2>/dev/null || true ;;
  check)
    iptables -w -C OUTPUT "${out[@]}"   # E-14
    iptables -w -C DOCKER-USER "${match[@]}" -j REFLEX-8470
    for IF in docker0 'br+'; do iptables -w -C INPUT -i "$IF" -p tcp -d "$MESH_IP" --dport "$PORT" -j DROP; done ;;
  *) echo "usage: $0 apply|remove|check" >&2; exit 64 ;;
esac
