#!/bin/bash
# usage: send.sh "plain text"   (or: echo text | send.sh)
# chunk.py splits the text, encrypts each piece to $COMMS_DIR/peer.pub and prints ENC1/ENC2 payloads (framing in SKILL.md); this script posts them.
# RETRY_DELAY (default 5s) waits between retries and CHUNK_DELAY (default 5s) paces pieces, both to stay under ntfy rate limits.
# CHUNK sets the plain bytes per piece (default 2000). DRY_RUN=1 prints the payloads instead of posting. NTFY_BASE overrides https://ntfy.sh (for tests).
D="${COMMS_DIR:-$HOME/.agent-comms}"
BASE="${NTFY_BASE:-https://ntfy.sh}"
RETRY_DELAY="${RETRY_DELAY:-5}"
CHUNK_DELAY="${CHUNK_DELAY:-5}"
HERE="$(dirname "$(readlink -f "$0")")"
TEXT="${1:-$(cat)}"
PEER_PUB=$(cat "$D/peer.pub") || exit 1
[ -n "$DRY_RUN" ] || T=$(cat "$D/peer-topic.txt") || exit 1
PAYLOADS=$(printf '%s' "$TEXT" | python3 "$HERE/chunk.py" "$PEER_PUB") || exit 1
mapfile -t PARTS <<< "$PAYLOADS"
N=${#PARTS[@]}; I=0
for PAYLOAD in "${PARTS[@]}"; do
  I=$((I+1))
  if [ -n "$DRY_RUN" ]; then printf '%s\n' "$PAYLOAD"; continue; fi
  ok=""
  for TRY in 1 2 3 4 5 6; do
    code=$(printf '%s' "$PAYLOAD" | curl -s -o /dev/null -w '%{http_code}' --data-binary @- "$BASE/$T")
    [ "$code" = "200" ] && { ok=1; break; }
    echo "chunk $I/$N http $code, retry in ${RETRY_DELAY}s" >&2; sleep "$RETRY_DELAY"
  done
  [ -n "$ok" ] || { echo "chunk $I/$N failed" >&2; exit 1; }
  echo "sent $I/$N"
  if [ "$I" -lt "$N" ]; then sleep "$CHUNK_DELAY"; fi
done
