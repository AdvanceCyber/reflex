#!/bin/bash
# render-notify.sh — errata E-04 and E-08. Run as root on the dead-man host from the checkout.
#
# Writes /etc/reflex-deadman/notify.env (root:root 0600) with two lines,
# TELEGRAM_BOT_TOKEN=... and TELEGRAM_CHAT_ID=..., which reflex-deadman reads
# through DEADMAN_NOTIFY_CONFIG to call the Telegram Bot API directly (E-08:
# the dead-man bot and the operator's chat). Both are fetched by exact name from
# the self-hosted vault folder REFLEX_DEADMAN_NOTIFY_PATH (site.env); the values
# are never echoed, never in argv, and the work files in /dev/shm are shredded
# at exit. The vault identity's credential file is
# /etc/reflex-deadman/infisical.env (WP-22 creates it; variables as in spec 11.1).
set -euo pipefail
umask 077
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
# Site values come from the environment or, when unset, from the site file
# (deploy/site.env.example). The file is read as data, never sourced.
SITE_ENV=${REFLEX_SITE_ENV:-/etc/reflex/site.env}
site() {  # site <KEY>: the value from the environment, else the last KEY= line of $SITE_ENV
  local v=${!1:-}
  if [ -z "$v" ] && [ -r "$SITE_ENV" ]; then v=$(sed -n "s/^$1=//p" "$SITE_ENV" | tail -n 1); fi
  [ -n "$v" ] || { echo "$(basename "$0"): $1 is not set (environment or $SITE_ENV)" >&2; exit 78; }
  printf '%s' "$v"
}
FOLDER=$(site REFLEX_DEADMAN_NOTIFY_PATH)
CRED=/etc/reflex-deadman/infisical.env
DEST=/etc/reflex-deadman/notify.env
[ "$(id -u)" -eq 0 ] || { echo "render-notify: must run as root" >&2; exit 1; }
[[ "$FOLDER" =~ ^/[a-z0-9/_-]{1,128}$ ]] || { echo "render-notify: bad vault path" >&2; exit 64; }
WORK=$(mktemp -d /dev/shm/reflex-deadman-render.XXXXXX)
cleanup() { find "$WORK" -type f -exec shred -u {} + 2>/dev/null || true; rmdir "$WORK" 2>/dev/null || true; }
trap cleanup EXIT
# shellcheck source=/dev/null  # deploy/common/infisical-access.sh (11.1 access block)
. "$REPO/deploy/common/infisical-access.sh"
infisical_login "$CRED"
infisical_get TELEGRAM_BOT_TOKEN "$FOLDER" "$WORK/token"
infisical_get TELEGRAM_CHAT_ID "$FOLDER" "$WORK/chat"
unset INFISICAL_TOKEN
token=$(tr -d '\r\n' < "$WORK/token")
chat=$(tr -d '\r\n' < "$WORK/chat")
[[ "$token" =~ ^[0-9]{1,20}:[A-Za-z0-9_-]{30,}$ ]] \
  || { echo "render-notify: $FOLDER:TELEGRAM_BOT_TOKEN is not a bot token" >&2; exit 65; }
[[ "$chat" =~ ^-?[0-9]{1,20}$ ]] \
  || { echo "render-notify: $FOLDER:TELEGRAM_CHAT_ID is not a chat id" >&2; exit 65; }
install -d -o root -g root -m 0700 /etc/reflex-deadman
# printf is a bash builtin: the values never reach an argv.
printf 'TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' "$token" "$chat" > "$WORK/notify.env"
unset token chat
install -o root -g root -m 0600 "$WORK/notify.env" "$DEST.new"
mv -f "$DEST.new" "$DEST"
echo "render-notify: wrote $DEST from $FOLDER (TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID; values not shown)"
