#!/bin/bash
# reflex-compose-up.sh — REQ-OPS-011, REQ-CISO-029 (spec 1.7, erratum E-02)
# ExecStart of reflex-compose.service. Starts the stack only if the local images
# named by REFLEX_IMAGE and REFLEX_PG_IMAGE in /opt/reflex/image.env have exactly
# the image IDs that deploy.sh recorded in /opt/reflex/image-lock.json; otherwise exit 1.
set -euo pipefail
BASE=/opt/reflex
IMAGE_ENV=$BASE/image.env
LOCK=$BASE/image-lock.json
for f in "$IMAGE_ENV" "$LOCK" "$BASE/compose.yaml"; do
  [ -f "$f" ] || { echo "reflex-compose-up: $f missing (run deploy.sh)" >&2; exit 1; }
done
# image.env is read as data (KEY=value lines written by deploy.sh), never sourced.
image=$(sed -n 's/^REFLEX_IMAGE=//p' "$IMAGE_ENV" | tail -n 1)
[[ "$image" =~ ^reflex:[A-Za-z0-9._-]{1,120}$ ]] \
  || { echo "reflex-compose-up: REFLEX_IMAGE in $IMAGE_ENV is missing or not a local reflex tag" >&2; exit 1; }
pg_image=$(sed -n 's/^REFLEX_PG_IMAGE=//p' "$IMAGE_ENV" | tail -n 1)
[[ "$pg_image" =~ ^reflex-postgres:[A-Za-z0-9._-]{1,120}$ ]] \
  || { echo "reflex-compose-up: REFLEX_PG_IMAGE in $IMAGE_ENV is missing or not a local reflex-postgres tag" >&2; exit 1; }
# locked_id <image key> <id key> <tag>: the image ID image-lock.json records for <tag>.
locked_id() {
  python3 -I -c '
import json, re, sys
lock = json.load(open(sys.argv[1], encoding="utf-8"))
image, image_id = lock.get(sys.argv[2]), lock.get(sys.argv[3])
if image != sys.argv[4] or not isinstance(image_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
    sys.exit("image-lock.json does not record " + sys.argv[4] + " with a sha256 image ID")
print(image_id)' "$LOCK" "$1" "$2" "$3"
}
for pair in "image image_id $image" "pg_image pg_image_id $pg_image"; do
  read -r key id_key tag <<< "$pair"
  locked=$(locked_id "$key" "$id_key" "$tag") || { echo "reflex-compose-up: $LOCK check failed" >&2; exit 1; }
  actual=$(docker image inspect --format '{{.Id}}' "$tag") \
    || { echo "reflex-compose-up: image $tag not present locally" >&2; exit 1; }
  if [ "$actual" != "$locked" ]; then
    echo "reflex-compose-up: image ID of $tag is $actual, image-lock.json says $locked; refusing to start" >&2
    exit 1
  fi
done
exec docker compose -p reflex -f "$BASE/compose.yaml" --env-file "$IMAGE_ENV" up -d --wait --wait-timeout 120
