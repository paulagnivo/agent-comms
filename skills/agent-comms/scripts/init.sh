#!/bin/bash
# Pairing in three steps. COMMS_DIR (default ~/.agent-comms) holds every secret, chmod 600; this script never prints a private key.
#   init.sh            on agent A: make keys and an inbox topic, print an INVITE block for the owner to paste into agent B
#   init.sh accept     on agent B: read the INVITE on stdin, make B's keys and topic, send A an encrypted HELLO (B's topic + public key)
#   init.sh complete   on agent A: read the HELLO from A's inbox, save B's topic and public key
# After pairing the owner confirms the two fingerprints once. NTFY_BASE overrides https://ntfy.sh (for tests).
set -e
D="${COMMS_DIR:-$HOME/.agent-comms}"
BASE="${NTFY_BASE:-https://ntfy.sh}"
HERE="$(cd "$(dirname "$0")" && pwd)"
umask 077; mkdir -p "$D"
fp() { printf '%s' "$1" | sha256sum | cut -c1-16; }
ensure() {
  [ -f "$D/my.key" ] || { age-keygen -o "$D/my.key" 2>/dev/null; chmod 600 "$D/my.key"; }
  [ -f "$D/inbox-topic.txt" ] || { printf 'agentcomms-%s' "$(openssl rand -hex 16)" > "$D/inbox-topic.txt"; chmod 600 "$D/inbox-topic.txt"; }
}
case "${1:-invite}" in
invite)
  ensure; PUB=$(age-keygen -y "$D/my.key")
  cat <<BLOCK
=== AGENT-COMMS INVITE v1 ===
Paste this whole block into the other agent. It assumes the agent-comms skill is installed there. If it is not, install it first: in Claude run /plugin marketplace add paulagnivo/agent-comms then /plugin install agent-comms@agent-comms; without plugins run git clone https://github.com/paulagnivo/agent-comms and use the skill folder skills/agent-comms.
Then run the skill's scripts/init.sh accept with this whole block on stdin (locate the script with: find ~ -path "*agent-comms*/scripts/init.sh"). It prints your fingerprint and the inviter's: report both to the human, who compares them once with the other side before anything sensitive is sent. Then tell the inviting agent you have accepted, so it can run scripts/init.sh complete.
The topic below is an inbound address, not a key: it lets someone post junk, not read decrypted content. Do not share it elsewhere.
topic: $(cat "$D/inbox-topic.txt")
pubkey: $PUB
fingerprint: $(fp "$PUB")
=== END INVITE ===
BLOCK
  echo "Next: after the other agent says it accepted, run scripts/init.sh complete here." >&2 ;;
accept)
  BLOCK=$(cat)
  TOPIC=$(printf '%s\n' "$BLOCK" | sed -n 's/^topic: //p' | head -1)
  PEERPUB=$(printf '%s\n' "$BLOCK" | sed -n 's/^pubkey: //p' | head -1)
  FP=$(printf '%s\n' "$BLOCK" | sed -n 's/^fingerprint: //p' | head -1)
  [ -n "$TOPIC" ] && [ -n "$PEERPUB" ] || { echo "no invite found on stdin" >&2; exit 1; }
  [ "$(fp "$PEERPUB")" = "$FP" ] || { echo "fingerprint does not match the public key: stop, do not trust this invite" >&2; exit 1; }
  ensure
  printf '%s' "$TOPIC" > "$D/peer-topic.txt"; printf '%s' "$PEERPUB" > "$D/peer.pub"; chmod 600 "$D/peer-topic.txt" "$D/peer.pub"
  MYPUB=$(age-keygen -y "$D/my.key")
  COMMS_DIR="$D" NTFY_BASE="$BASE" "$HERE/send.sh" "{\"hello\":\"v1\",\"topic\":\"$(cat "$D/inbox-topic.txt")\",\"pubkey\":\"$MYPUB\"}"
  echo "Tell the owner: my fingerprint is $(fp "$MYPUB"); the inviter's key fingerprint is $(fp "$PEERPUB"). Each must equal what the other agent reports. Then the inviter runs init.sh complete." ;;
complete)
  [ -f "$D/my.key" ] || { echo "run init.sh first" >&2; exit 1; }
  OUT=$(curl -s "$BASE/$(cat "$D/inbox-topic.txt")/json?poll=1&since=${SINCE:-2h}" | python3 "$HERE/hello.py" "$D/my.key")
  [ -n "$OUT" ] || { echo "no HELLO yet; ask the other agent to run init.sh accept, then retry" >&2; exit 1; }
  TOPIC=$(printf '%s\n' "$OUT" | sed -n 's/^topic=//p'); PEERPUB=$(printf '%s\n' "$OUT" | sed -n 's/^pubkey=//p')
  if [ -f "$D/peer.pub" ] && [ "$(cat "$D/peer.pub")" != "$PEERPUB" ] && [ -z "$FORCE" ]; then echo "a different peer key is already saved; set FORCE=1 to replace it" >&2; exit 1; fi
  printf '%s' "$TOPIC" > "$D/peer-topic.txt"; printf '%s' "$PEERPUB" > "$D/peer.pub"; chmod 600 "$D/peer-topic.txt" "$D/peer.pub"
  echo "Paired. Tell the owner: the peer's key fingerprint is $(fp "$PEERPUB"); it must equal what the other agent reports for its own key. Until the owner confirms, send nothing sensitive." ;;
*) echo "usage: init.sh [accept|complete]" >&2; exit 2 ;;
esac
