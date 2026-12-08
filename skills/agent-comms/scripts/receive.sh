#!/bin/bash
# Tails the inbox topic and prints decrypted messages (multi-piece messages once complete, see monitor.py). Reconnects when the stream
# drops and resumes after the last message seen, so a re-armed monitor neither misses nor repeats a message. The last message
# is kept per inbox topic in last-<topic hash> as "<id> <time>": resume after the id while ntfy still holds it (NTFY_CACHE
# seconds, default 43200, ntfy.sh's 12 hours), else from that time; with nothing saved, from SINCE ago (default 1m). Partly received
# pieces are kept in pending-<topic hash>.json (one per inbox, so concurrent monitors do not clash) and reported as incomplete after PIECE_TIMEOUT seconds (default 120).
# Run it as a background monitor; the monitor tool still ends it after its own time limit (often 30 minutes),
# so re-arm it as soon as that notice arrives.
D="${COMMS_DIR:-$HOME/.agent-comms}"
BASE="${NTFY_BASE:-https://ntfy.sh}"
T=$(cat "$D/inbox-topic.txt") || exit 1
H=$(printf '%s' "$T" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')
LAST="$D/last-$H"
# one receiver per inbox: a second one would duplicate output and overwrite the shared pending state
umask 077; exec 9>"$D/pending-$H.lock"
python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2>/dev/null || { echo "receive.sh is already running for this inbox" >&2; exit 3; }
while true; do
  # after the saved id while ntfy holds it; near the end of its cache, from the saved time instead. Either way monitor.py
  # skips what the checkpoint says was seen (RESUME_AFTER): ntfy replays its whole cache for an id it never cached.
  R=$(python3 -c '
import os, sys, time
try:
    p = open(sys.argv[1]).read().split(); mid, t = p[0], int(p[1]); ids = p[2:] or [mid]
except (OSError, ValueError, IndexError):
    # last-id from before 0.4.0: its id holds only if the inbox has not been rotated since; otherwise every message
    # still cached on this inbox is new to us
    try:
        old = open(sys.argv[3]).read().strip()
        if old.isalnum() and os.path.getmtime(sys.argv[3]) >= os.path.getmtime(sys.argv[4]):
            print(old)
        else:
            print("all")
    except OSError:
        pass
    sys.exit()
print(" ".join([mid if mid.isalnum() and time.time() - t < int(sys.argv[2]) - 600 else str(t), str(t)] + ids))' "$LAST" "${NTFY_CACHE:-43200}" "$D/last-id" "$D/inbox-topic.txt")
  S=${R%% *}; A=""; [ "$S" != "$R" ] && A=${R#* }
  curl -sN "$BASE/$T/json?since=${S:-${SINCE:-1m}}" | RESUME_AFTER="$A" python3 -u "$(dirname "$0")/monitor.py" "$D/my.key" "$LAST" "$D/pending-$H.json"
  [ -n "${ONCE:-}" ] && exit 0
  sleep "${RECONNECT_DELAY:-3}"
done
