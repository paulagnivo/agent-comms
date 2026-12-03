#!/bin/bash
# Tails the inbox topic and prints decrypted messages. Run as a background monitor (re-arm when it expires).
D="${COMMS_DIR:-$HOME/.agent-comms}"
BASE="${NTFY_BASE:-https://ntfy.sh}"
T=$(cat "$D/inbox-topic.txt") || exit 1
curl -sN "$BASE/$T/json?since=${SINCE:-1m}" | python3 -u "$(dirname "$0")/monitor.py" "$D/my.key"
