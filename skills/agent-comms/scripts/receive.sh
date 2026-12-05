#!/bin/bash
# Tails the inbox topic and prints decrypted messages (multi-piece messages once complete, see monitor.py). Reconnects when the stream
# drops and resumes after the last message seen, so a re-armed monitor neither misses nor repeats a message. Partly received
# pieces are kept in pending-<topic hash>.json (one per inbox, so concurrent monitors do not clash) and reported as incomplete after PIECE_TIMEOUT seconds (default 120).
# Run it as a background monitor; the monitor tool still ends it after its own time limit (often 30 minutes),
# so re-arm it as soon as that notice arrives.
D="${COMMS_DIR:-$HOME/.agent-comms}"
BASE="${NTFY_BASE:-https://ntfy.sh}"
T=$(cat "$D/inbox-topic.txt") || exit 1
LAST="$D/last-id"
H=$(printf '%s' "$T" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')
# one receiver per inbox: a second one would duplicate output and overwrite the shared pending state
umask 077; exec 9>"$D/pending-$H.lock"
python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2>/dev/null || { echo "receive.sh is already running for this inbox" >&2; exit 3; }
while true; do
  S=$(cat "$LAST" 2>/dev/null)
  curl -sN "$BASE/$T/json?since=${S:-${SINCE:-1m}}" | python3 -u "$(dirname "$0")/monitor.py" "$D/my.key" "$LAST" "$D/pending-$H.json"
  [ -n "${ONCE:-}" ] && exit 0
  sleep "${RECONNECT_DELAY:-3}"
done
