#!/bin/bash
# Local self-test: pairs two agents against an in-memory mock relay (no network, no real keys) and sends one encrypted message.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
T=$(mktemp -d); PORT=$((20000 + RANDOM % 20000))
python3 "$HERE/mock_ntfy.py" "$PORT" & MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$T"' EXIT
sleep 1
export NTFY_BASE="http://127.0.0.1:$PORT" CHUNK_DELAY=0 RETRY_DELAY=0
fail() { echo "FAIL: $1"; exit 1; }
COMMS_DIR="$T/a" "$HERE/init.sh" > "$T/invite.txt" 2>/dev/null
grep -q "AGENT-COMMS INVITE" "$T/invite.txt" || fail "no invite printed"
sed 's/^fingerprint: .*/fingerprint: 0000000000000000/' "$T/invite.txt" | COMMS_DIR="$T/b" "$HERE/init.sh" accept >/dev/null 2>&1 && fail "a tampered fingerprint was accepted"
COMMS_DIR="$T/b" "$HERE/init.sh" accept < "$T/invite.txt" >/dev/null
COMMS_DIR="$T/a" "$HERE/init.sh" complete >/dev/null
[ "$(stat -c %a "$T/a/my.key")" = "600" ] || fail "private key is not mode 600"
COMMS_DIR="$T/a" "$HERE/send.sh" "selftest message" >/dev/null
OUT=$(curl -s "$NTFY_BASE/$(cat "$T/b/inbox-topic.txt")/json" | python3 "$HERE/monitor.py" "$T/b/my.key")
echo "$OUT" | grep -q "\[ENC\] selftest message" || fail "message did not round-trip: $OUT"
# rotation: A moves its inbox, B switches and acknowledges, then B can reach A on the new topic
OLD=$(cat "$T/a/inbox-topic.txt")
COMMS_DIR="$T/a" "$HERE/rotate.sh" >/dev/null
[ "$(cat "$T/a/inbox-topic.txt")" != "$OLD" ] || fail "inbox topic did not change"
COMMS_DIR="$T/b" "$HERE/rotate.sh" apply >/dev/null
[ "$(cat "$T/b/peer-topic.txt")" = "$(cat "$T/a/inbox-topic.txt")" ] || fail "peer did not switch to the new topic"
COMMS_DIR="$T/b" "$HERE/send.sh" "after rotation" >/dev/null
OUT=$(curl -s "$NTFY_BASE/$(cat "$T/a/inbox-topic.txt")/json" | python3 "$HERE/monitor.py" "$T/a/my.key")
echo "$OUT" | grep -q "after rotation" || fail "message on the new topic did not arrive: $OUT"
COMMS_DIR="$T/a" "$HERE/rotate.sh" finish >/dev/null
[ ! -f "$T/a/inbox-topic.previous" ] || fail "old topic file still present after finish"
# a malformed topic in a rotate message must be ignored: post one into A's inbox, encrypted to A, then A applies
BAD=$(printf '{"rotate":"v1","topic":"../x"}' | age -r "$(age-keygen -y "$T/a/my.key")" | base64 -w0)
printf 'ENC1 %s' "$BAD" | curl -s --data-binary @- "$NTFY_BASE/$(cat "$T/a/inbox-topic.txt")" >/dev/null
BEFORE=$(cat "$T/a/peer-topic.txt"); COMMS_DIR="$T/a" "$HERE/rotate.sh" apply >/dev/null 2>&1 || true
[ "$(cat "$T/a/peer-topic.txt")" = "$BEFORE" ] || fail "a malformed topic was accepted"
# receive.sh resumes after the last message it saw, so a re-armed monitor neither misses nor repeats one
COMMS_DIR="$T/b" "$HERE/send.sh" "resume one" >/dev/null; COMMS_DIR="$T/b" "$HERE/send.sh" "resume two" >/dev/null
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "resume two" || fail "receive.sh missed a message: $OUT"
[ -s "$T/a/last-id" ] || fail "receive.sh did not remember the last message"
COMMS_DIR="$T/b" "$HERE/send.sh" "resume three" >/dev/null
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "resume three" || fail "receive.sh missed the new message after a re-arm: $OUT"
echo "$OUT" | grep -q "resume one\|resume two" && fail "receive.sh repeated a message after a re-arm: $OUT"
echo "selftest passed: pairing, fingerprint check, key mode, encrypted round trip, topic rotation, malformed topic ignored, receive resumes without repeats"
