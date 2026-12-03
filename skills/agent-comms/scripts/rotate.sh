#!/bin/bash
# Rotate an inbox topic and tell the peer, encrypted. Topics are never printed.
#   rotate.sh            make a NEW inbox topic, keep the old one as inbox-topic.previous, announce the new one to the peer
#   rotate.sh announce   announce the CURRENT inbox topic (use after an operator changed it where the agent cannot, e.g. a host sidecar)
#   rotate.sh apply      on the peer: read the newest rotate message, switch peer-topic.txt to it, acknowledge
#   rotate.sh finish     after the peer's acknowledgement arrived on the new topic: delete inbox-topic.previous
set -e
D="${COMMS_DIR:-$HOME/.agent-comms}"
BASE="${NTFY_BASE:-https://ntfy.sh}"
HERE="$(cd "$(dirname "$0")" && pwd)"
umask 077
announce() {
  [ -f "$D/peer.pub" ] && [ -f "$D/peer-topic.txt" ] || { echo "not paired yet: run init.sh first" >&2; exit 1; }
  COMMS_DIR="$D" NTFY_BASE="$BASE" "$HERE/send.sh" "{\"rotate\":\"v1\",\"topic\":\"$(cat "$D/inbox-topic.txt")\"}" >/dev/null
  echo "Announced the inbox topic to the peer, encrypted. Keep listening on the old topic (inbox-topic.previous) until the peer's acknowledgement arrives on the new one, then run rotate.sh finish. Re-arm your receive monitor on the new topic now."
}
case "${1:-new}" in
new)
  [ -f "$D/inbox-topic.txt" ] || { echo "no inbox topic yet: run init.sh first" >&2; exit 1; }
  cp "$D/inbox-topic.txt" "$D/inbox-topic.previous"
  printf 'agentcomms-%s' "$(openssl rand -hex 16)" > "$D/inbox-topic.txt"; chmod 600 "$D/inbox-topic.txt" "$D/inbox-topic.previous"
  announce ;;
announce) announce ;;
apply)
  OUT=$(curl -s "$BASE/$(cat "$D/inbox-topic.txt")/json?poll=1&since=${SINCE:-2h}" | python3 "$HERE/hello.py" "$D/my.key" rotate)
  [ -n "$OUT" ] || { echo "no rotate message found yet; ask the peer to run rotate.sh, then retry" >&2; exit 1; }
  NEW=$(printf '%s\n' "$OUT" | sed -n 's/^topic=//p')
  [ "$NEW" != "$(cat "$D/peer-topic.txt")" ] || { echo "the peer's topic is already current"; exit 0; }
  cp "$D/peer-topic.txt" "$D/peer-topic.previous"
  printf '%s' "$NEW" > "$D/peer-topic.txt"; chmod 600 "$D/peer-topic.txt" "$D/peer-topic.previous"
  COMMS_DIR="$D" NTFY_BASE="$BASE" "$HERE/send.sh" "rotate acknowledged: I now send to your new topic" >/dev/null
  echo "Switched to the peer's new topic and acknowledged. Delete peer-topic.previous once the peer confirms." ;;
finish)
  rm -f "$D/inbox-topic.previous"; echo "Old inbox topic forgotten. Anyone still posting to it is no longer heard." ;;
*) echo "usage: rotate.sh [announce|apply|finish]" >&2; exit 2 ;;
esac
