#!/bin/bash
# Tails the inbox topic and prints decrypted messages (multi-piece messages once complete, see monitor.py). Reconnects when the stream
# drops and resumes after the last message seen, so a re-armed monitor neither misses nor repeats a message. The last message
# is kept per server and inbox topic in last-<hash> as "<id> <time>", followed by the other ids seen while ntfy may still
# replay them, which are skipped by id: resume after the id while ntfy still holds it (NTFY_CACHE
# seconds, default 43200, ntfy.sh's 12 hours), else from that time; with nothing saved, from SINCE ago (default: 1 minute before the first start). Partly received
# pieces are kept in pending-<topic hash>.json (one per inbox, so concurrent monitors do not clash) and reported as incomplete after PIECE_TIMEOUT seconds (default 120).
# WAIT=30: poll every 30 seconds, print what is new and exit 0; run it as a background command, whose exit wakes the agent.
# With nothing new for WAIT_MAX seconds (default 6600, just under a 2-hour command limit) it says so and exits 0.
# Without WAIT it streams until the monitor tool ends it (often after 30 minutes). Either way, re-arm it when it ends.
# ONCE=1: one pass over what ntfy holds now (poll=1), then exit.
# A connection silent for STALL_TIMEOUT seconds (default 120; ntfy sends a keepalive every 45) is dead: curl drops it and we reconnect.
D="${COMMS_DIR:-$HOME/.agent-comms}"
HERE="$(dirname "$0")"
BASE="${NTFY_BASE:-https://ntfy.sh}"
T=$(cat "$D/inbox-topic.txt") || exit 1
hash12() { python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])'; }
H=$(printf '%s' "$T" | hash12)
LAST="$D/last-$(printf '%s %s' "$BASE" "$T" | hash12)"   # per server too: another server's ids and times mean nothing here
# one receiver per inbox: a second one would duplicate output and overwrite the shared pending state
umask 077; exec 9>"$D/pending-$H.lock"
listen() {  # one connection, from $S on
  curl -sN --connect-timeout 30 --speed-limit 1 --speed-time "${STALL_TIMEOUT:-120}" "$BASE/$T/json?since=${S:-$SINCE}${ONCE:+&poll=1}${WAIT:+&poll=1}" | LEGACY_LAST="$D/last-id" LEGACY_TOPIC="$T" LEGACY_INBOX="$D/inbox-topic.txt" python3 -u "$HERE/monitor.py" "$D/my.key" "$LAST" "$D/pending-$H.json"
}
python3 -c 'import fcntl; fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)' 2>/dev/null || { echo "receive.sh is already running for this inbox" >&2; exit 3; }
while true; do
  # after the saved id while ntfy holds it; near the end of its cache, from the saved time instead. monitor.py skips every
  # message it has already seen, by id (ntfy replays its whole cache for an id it never cached).
  S=$(python3 -c '
import os, sys, time
try:
    p = open(sys.argv[1]).readline().split(); mid, t = p[0], int(p[1])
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
if mid.isalnum():  # keep last-id on the latest id for a receiver from before 0.4.0, also after a pass stopped mid-write
    try:
        stale = open(sys.argv[3]).read().strip() != mid
    except OSError:
        stale = True
    if stale:
        with open(sys.argv[3] + ".tmp", "w") as f:
            f.write(mid)
        os.replace(sys.argv[3] + ".tmp", sys.argv[3])
print(mid if mid.isalnum() and time.time() - t < int(sys.argv[2]) - 600 else t)' "$LAST" "${NTFY_CACHE:-43200}" "$D/last-id" "$D/inbox-topic.txt")
  # nothing saved yet: keep the start time, so a first message sent while no receiver runs is still read after a re-arm
  [ -n "$S" ] || [ -n "${SINCE:-}" ] || { S=$(($(date +%s) - 60)); echo "- $S" > "$LAST"; }
  if [ -n "${WAIT:-}" ]; then listen | grep --line-buffered . && exit 0
  else listen; [ -n "${ONCE:-}" ] && exit 0; fi
  [ -n "${WAIT:-}" ] && [ "$SECONDS" -ge "${WAIT_MAX:-6600}" ] && { echo "[no new message: start receive.sh again to keep listening]"; exit 0; }
  sleep "${WAIT:-${RECONNECT_DELAY:-3}}"
done
