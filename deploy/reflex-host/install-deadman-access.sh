#!/bin/bash
# install-deadman-access.sh <dead-man public key file> — erratum E-04
#
# Run as root on the Reflex host, once, with the public key that the dead-man
# host's deploy/deadman/install.sh printed. Gives the dead-man check the narrowest
# read of the watchdog status that needs no new firewall opening: SSH over the
# mesh, as a dedicated user whose only key is restricted to the dead-man host's
# mesh address (REFLEX_DEADMAN_MESH_IP in site.env) and forced to one command that
# prints /var/lib/reflex-watchdog-status/status.json. 8470 stays n8n-host-only
# (spec 1.7): its /livez and /healthz bodies may not carry anything else (5.8.2).
#
# Idempotent: re-running replaces the key line; the user is created once.
set -euo pipefail
umask 077

pub=${1:?usage: install-deadman-access.sh <dead-man public key file>}
[ "$(id -u)" -eq 0 ] || { echo "install-deadman-access: must run as root" >&2; exit 1; }
# Site values come from the environment or, when unset, from the site file
# (deploy/site.env.example). The file is read as data, never sourced.
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "$(basename "$0"): $1 is not set (environment or $SITE_ENV)" >&2; exit 78; }
  printf '%s' "$v"
}
C2_MESH=$(site REFLEX_DEADMAN_MESH_IP)
SSH_PORT=$(site REFLEX_SSH_PORT)
USER_NAME=reflex-deadman
HOME_DIR=/var/lib/reflex-deadman
FORCED=/usr/local/sbin/reflex-watchdog-status

key=$(tr -d '\r' < "$pub")
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}(\ [^[:space:]\"]{1,64})?$ ]] \
  || { echo "install-deadman-access: $pub is not one ssh-ed25519 public key line" >&2; exit 65; }
[ -x "$FORCED" ] || { echo "install-deadman-access: $FORCED missing (run deploy.sh first)" >&2; exit 1; }

if ! id "$USER_NAME" >/dev/null 2>&1; then
  useradd --system --home-dir "$HOME_DIR" --create-home --shell /bin/sh \
    --comment "Reflex dead-man status read (E-04)" "$USER_NAME"
  passwd -l "$USER_NAME" >/dev/null
fi
install -d -o root -g "$USER_NAME" -m 0750 "$HOME_DIR"
install -d -o root -g "$USER_NAME" -m 0750 "$HOME_DIR/.ssh"
line="restrict,from=\"$C2_MESH\",command=\"$FORCED\" $key"
printf '%s\n' "$line" > "$HOME_DIR/.ssh/authorized_keys.new"
chown root:"$USER_NAME" "$HOME_DIR/.ssh/authorized_keys.new"
chmod 0640 "$HOME_DIR/.ssh/authorized_keys.new"
mv -f "$HOME_DIR/.ssh/authorized_keys.new" "$HOME_DIR/.ssh/authorized_keys"
echo "install-deadman-access: $USER_NAME may run only $FORCED, only from $C2_MESH"
echo "VERIFY: sshd allows $USER_NAME (AllowUsers/AllowGroups in sshd -T), port $SSH_PORT on the mesh"
