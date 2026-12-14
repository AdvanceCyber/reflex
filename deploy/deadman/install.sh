#!/bin/bash
# install.sh — errata E-04 and E-08. Run as root on the dead-man host from a clean checkout.
#
#   1. install /usr/local/sbin/reflex-deadman, the unit and timer, and
#      /etc/reflex-deadman/deadman.env from the site copy
#      /etc/reflex/deadman.env (deploy/deadman/deadman.env.example; never in git);
#   2. create the dead-man SSH key if absent (/etc/reflex-deadman/id_ed25519,
#      0600, never leaves this host) and print its public half for
#      deploy/reflex-host/install-deadman-access.sh on the Reflex host;
#   3. record the Reflex host's mesh host key in /etc/reflex-deadman/known_hosts
#      from ssh-keyscan, printing its fingerprint for comparison with
#      `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the Reflex host (VERIFY);
#   4. render notify.env (render-notify.sh: Telegram bot token and chat id,
#      E-08) unless it already holds a bot token;
#   5. enable the timer.
set -euo pipefail
umask 027
[ "$(id -u)" -eq 0 ] || { echo "install: must run as root" >&2; exit 1; }
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
ETC=/etc/reflex-deadman
SITE_DEADMAN=${REFLEX_DEADMAN_SITE_ENV:-/etc/reflex/deadman.env}
[ -f "$SITE_DEADMAN" ] || { echo "install: $SITE_DEADMAN missing (copy deploy/deadman/deadman.env.example)" >&2; exit 78; }
setting() { sed -n "s/^$1=//p" "$SITE_DEADMAN" | tail -n 1; }   # read as data, never sourced
REFLEX_MESH=$(setting DEADMAN_REFLEX_MESH_IP)
SSH_PORT=$(setting DEADMAN_SSH_PORT)
[[ "$REFLEX_MESH" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "install: DEADMAN_REFLEX_MESH_IP is not an IPv4 address" >&2; exit 78; }
[[ "$SSH_PORT" =~ ^[0-9]{1,5}$ ]] || { echo "install: DEADMAN_SSH_PORT is not a port" >&2; exit 78; }

install -d -o root -g root -m 0700 "$ETC" /var/lib/reflex-deadman
install -o root -g root -m 0750 "$REPO/deploy/deadman/reflex-deadman.py" /usr/local/sbin/reflex-deadman
install -o root -g root -m 0644 "$REPO/deploy/deadman/reflex-deadman.service" /etc/systemd/system/reflex-deadman.service
install -o root -g root -m 0644 "$REPO/deploy/deadman/reflex-deadman.timer" /etc/systemd/system/reflex-deadman.timer
install -o root -g root -m 0640 "$SITE_DEADMAN" "$ETC/deadman.env"

if [ ! -f "$ETC/id_ed25519" ]; then
  ssh-keygen -q -t ed25519 -N '' -C "reflex-deadman" -f "$ETC/id_ed25519"
fi
chmod 0600 "$ETC/id_ed25519"
echo "install: public key for deploy/reflex-host/install-deadman-access.sh on the Reflex host:"
cat "$ETC/id_ed25519.pub"

if [ ! -s "$ETC/known_hosts" ]; then
  ssh-keyscan -T 10 -t ed25519 -p "$SSH_PORT" "$REFLEX_MESH" > "$ETC/known_hosts.new" 2>/dev/null \
    || { echo "install: ssh-keyscan of $REFLEX_MESH:$SSH_PORT failed" >&2; exit 1; }
  [ -s "$ETC/known_hosts.new" ] || { echo "install: no host key from $REFLEX_MESH" >&2; exit 1; }
  mv -f "$ETC/known_hosts.new" "$ETC/known_hosts"
fi
chmod 0644 "$ETC/known_hosts"
echo "install: Reflex host key recorded (compare with ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub there):"
ssh-keygen -lf "$ETC/known_hosts"

# A notify.env from before E-08 (bridge URL, no bot token) is re-rendered.
grep -q '^TELEGRAM_BOT_TOKEN=' "$ETC/notify.env" 2>/dev/null || "$REPO/deploy/deadman/render-notify.sh"
systemctl daemon-reload
systemctl enable --now reflex-deadman.timer
echo "install: reflex-deadman.timer enabled; first run: systemctl start reflex-deadman.service"
