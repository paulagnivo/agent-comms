#!/bin/bash
# Local self-test: pairs two agents against an in-memory mock relay (no network, no real keys), then checks each case.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
T=$(mktemp -d); PORT=$((20000 + RANDOM % 20000))
python3 "$HERE/mock_ntfy.py" "$PORT" & MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$T"' EXIT
sleep 1
export NTFY_BASE="http://127.0.0.1:$PORT" CHUNK_DELAY=0 RETRY_DELAY=0
fail() { echo "FAIL: $1"; exit 1; }
ok() { echo "ok: $1"; }
# post_lines FILE TOPIC: POST each payload line of FILE to a relay topic, unchanged
post_lines() { while IFS= read -r L; do printf '%s' "$L" | curl -s -o /dev/null --data-binary @- "$NTFY_BASE/$2"; done < "$1"; }
# receive_new DIR: one receive pass for the agent in DIR; prints what it decrypted since its last pass
receive_new() { ONCE=1 COMMS_DIR="$1" "$HERE/receive.sh"; }
# same_message FILE TEXT_FILE: the receiver printed exactly one "[ENC] " line holding the text, nothing else
same_message() { { printf '[ENC] '; cat "$2"; printf '\n'; } | cmp -s - "$1"; }

COMMS_DIR="$T/a" "$HERE/init.sh" > "$T/invite.txt" 2>/dev/null
grep -q "AGENT-COMMS INVITE" "$T/invite.txt" || fail "no invite printed"
sed 's/^fingerprint: .*/fingerprint: 0000000000000000/' "$T/invite.txt" | COMMS_DIR="$T/b" "$HERE/init.sh" accept >/dev/null 2>&1 && fail "a tampered fingerprint was accepted"
COMMS_DIR="$T/b" "$HERE/init.sh" accept < "$T/invite.txt" >/dev/null
COMMS_DIR="$T/a" "$HERE/init.sh" complete >/dev/null
[ "$(stat -c %a "$T/a/my.key")" = "600" ] || fail "private key is not mode 600"
ok "pairing, tampered fingerprint refused, private key mode 600"
COMMS_DIR="$T/a" "$HERE/send.sh" "selftest message" >/dev/null
OUT=$(curl -s "$NTFY_BASE/$(cat "$T/b/inbox-topic.txt")/json" | python3 "$HERE/monitor.py" "$T/b/my.key")
echo "$OUT" | grep -q "\[ENC\] selftest message" || fail "message did not round-trip: $OUT"
ok "encrypted round trip"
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
ok "topic rotation, peer switches and acknowledges, old topic forgotten"
# a malformed topic in a rotate message must be ignored: post one into A's inbox, encrypted to A, then A applies
BAD=$(printf '{"rotate":"v1","topic":"../x"}' | age -r "$(age-keygen -y "$T/a/my.key")" | base64 -w0)
printf 'ENC1 %s' "$BAD" | curl -s --data-binary @- "$NTFY_BASE/$(cat "$T/a/inbox-topic.txt")" >/dev/null
BEFORE=$(cat "$T/a/peer-topic.txt"); COMMS_DIR="$T/a" "$HERE/rotate.sh" apply >/dev/null 2>&1 || true
[ "$(cat "$T/a/peer-topic.txt")" = "$BEFORE" ] || fail "a malformed topic was accepted"
ok "malformed topic in a rotate message ignored"
# receive.sh resumes after the last message it saw, so a re-armed monitor neither misses nor repeats one
COMMS_DIR="$T/b" "$HERE/send.sh" "resume one" >/dev/null; COMMS_DIR="$T/b" "$HERE/send.sh" "resume two" >/dev/null
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "resume two" || fail "receive.sh missed a message: $OUT"
LASTF=$(ls "$T"/a/last-* 2>/dev/null | head -1)
head -1 "$LASTF" 2>/dev/null | grep -Eqx 'id[0-9]+ [0-9]+' || fail "receive.sh did not remember the last message's id and time"
COMMS_DIR="$T/b" "$HERE/send.sh" "resume three" >/dev/null
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "resume three" || fail "receive.sh missed the new message after a re-arm: $OUT"
echo "$OUT" | grep -q "resume one\|resume two" && fail "receive.sh repeated a message after a re-arm: $OUT"
ok "receive resumes after the last id without repeats"
# WAIT: stays quiet while nothing is new, drops a dead connection, prints the message and exits
mkdir "$T/w"; cp "$T/a/my.key" "$T/w/"; echo stall-w > "$T/w/inbox-topic.txt"
rc=0; OUT=$(WAIT=1 STALL_TIMEOUT=2 COMMS_DIR="$T/w" timeout 8 "$HERE/receive.sh") || rc=$?
[ "$rc" = 124 ] && [ -z "$OUT" ] || fail "WAIT ended without a message (exit $rc): $OUT"
echo stall-w2 > "$T/w/inbox-topic.txt"; curl -s -o /dev/null -d "after the stall" "$NTFY_BASE/stall-w2"
rc=0; OUT=$(WAIT=1 STALL_TIMEOUT=2 COMMS_DIR="$T/w" timeout 20 "$HERE/receive.sh") || rc=$?
[ "$rc" = 0 ] && echo "$OUT" | grep -q "after the stall" || fail "WAIT did not recover from a dead connection (exit $rc): $OUT"
ok "WAIT drops a dead connection, and exits only once a message is in"
[ "$(WAIT=1 WAIT_MAX=2 COMMS_DIR="$T/w" timeout 10 "$HERE/receive.sh")" = "[no new message: start receive.sh again to keep listening]" ] || fail "WAIT did not end by itself at WAIT_MAX"
ok "WAIT ends by itself when nothing comes in"
# a first message sent long after the first start, while no receiver ran, is still read
echo first-w > "$T/w/inbox-topic.txt"; rm -f "$T"/w/last-*; receive_new "$T/w" >/dev/null
grep -Eqx -- '- [0-9]+' "$T"/w/last-* || fail "receive.sh did not save its start time"
sed -i.bak "s/.*/- $(($(date +%s) - 3000))/" "$T"/w/last-*; rm -f "$T"/w/last-*.bak
curl -s -o /dev/null -d "first ever" "$NTFY_BASE/first-w"
receive_new "$T/w" | grep -q "first ever" || fail "the first message after a gap was missed"
receive_new "$T/w" | grep -q "first ever" && fail "the first message was repeated"
ok "the first message after a gap is read once"
# once ntfy no longer holds the saved id, receive.sh resumes from the saved time instead of getting nothing
echo "id999 $(($(date +%s) - 50000))" > "$LASTF"
COMMS_DIR="$T/b" "$HERE/send.sh" "after the cache" >/dev/null
OUT=$(NTFY_CACHE=43200 ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "after the cache" || fail "receive.sh missed a message after its saved id expired: $OUT"
# resuming from the time repeats nothing from that second (NTFY_CACHE=600: always from the time), and misses nothing after
COMMS_DIR="$T/b" "$HERE/send.sh" "same second" >/dev/null
OUT=$(NTFY_CACHE=600 ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "same second" || fail "receive.sh missed a message when resuming from the time: $OUT"
echo "$OUT" | grep -q "after the cache" && fail "receive.sh repeated a message when resuming from the time: $OUT"
COMMS_DIR="$T/b" "$HERE/send.sh" "later still" >/dev/null
OUT=$(NTFY_CACHE=600 ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "later still" || fail "receive.sh missed a message when resuming from the time: $OUT"
echo "$OUT" | grep -q "after the cache\|same second" && fail "receive.sh repeated a message when resuming from the time: $OUT"
# from the time, only the ids already seen in that second are skipped: a message whose id was not saved still arrives
COMMS_DIR="$T/b" "$HERE/send.sh" "unsaved neighbour" >/dev/null
M=$(curl -s "$NTFY_BASE/$(cat "$T/a/inbox-topic.txt")/json" | tail -1 | python3 -c 'import json,sys; m=json.load(sys.stdin); print(m["id"], m["time"])')
echo "idnotcached ${M#* } idnotcached" > "$LASTF"
OUT=$(NTFY_CACHE=600 ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "unsaved neighbour" || fail "receive.sh skipped a message of the saved second that it had not seen: $OUT"
echo "${M% *} ${M#* } ${M% *}" > "$LASTF"
OUT=$(NTFY_CACHE=600 ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "unsaved neighbour" && fail "receive.sh repeated a message it had saved: $OUT"
# the default path: a recent saved id that ntfy never cached makes it replay its whole cache; only what was seen is skipped
SEEN=$(curl -s "$NTFY_BASE/$(cat "$T/a/inbox-topic.txt")/json" | python3 -c 'import json,sys
ms = [json.loads(l) for l in sys.stdin]
print("".join(f"{m['"'"'id'"'"']} {m['"'"'time'"'"']}\n" for m in ms[:-1]), end="")')   # everything but the last was seen
printf 'idnotcached %s\n%s\n' "${M#* }" "$SEEN" > "$LASTF"
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "unsaved neighbour" || fail "receive.sh skipped an unseen message after an uncached id: $OUT"
echo "$OUT" | grep -q "later still\|resume one" && fail "receive.sh repeated older messages after an uncached id: $OUT"
# every id seen while ntfy may replay it is kept, however many share a second, so a replay repeats none of them
NOW=$(date +%s)
python3 -c 'import json,sys; [print(json.dumps({"event": "message", "id": f"idx{i}", "time": int(sys.argv[1]), "message": "x"})) for i in range(80)]' "$NOW" |
  python3 "$HERE/monitor.py" "$T/a/my.key" "$T/many" "$T/many.json" >/dev/null 2>&1
[ "$(wc -l < "$T/many")" = 80 ] || fail "the checkpoint dropped ids seen in its second: $(wc -l < "$T/many") lines"
# a message stamped older than the ids kept (a clock set back) is saved first and drops none of them
printf '{"event": "message", "id": "idold", "time": 1000, "message": "x"}\n' |
  python3 "$HERE/monitor.py" "$T/a/my.key" "$T/many" "$T/many.json" >/dev/null 2>&1
[ "$(head -1 "$T/many")" = "idold 1000" ] && [ "$(wc -l < "$T/many")" = 81 ] || fail "an old-stamped message dropped kept ids: $(wc -l < "$T/many") lines"
# an old-stamped message sent twice in one stream is shown once; an id that is not a string does not stop the receiver
OUT=$(printf '%s\n' '{"event": "message", "id": "iddup", "time": 1000, "message": "twice"}' \
  '{"event": "message", "id": ["bad"], "time": 1000, "message": "odd id"}' \
  '{"event": "message", "id": "iddup", "time": 1000, "message": "twice"}' '{"event": "message", "id": "idafter", "time": 1000, "message": "still here"}' |
  python3 "$HERE/monitor.py" "$T/a/my.key" "$T/many" "$T/many.json" 2>&1)
[ "$(echo "$OUT" | grep -c twice)" = 1 ] || fail "an old-stamped message was shown twice: $OUT"
echo "$OUT" | grep -q "still here" || fail "a message with an odd id stopped the receiver: $OUT"
# an unseen message is never dropped for its time alone, even if it is stamped before the checkpoint
printf '{"event": "message", "id": "idearly", "time": %s, "message": "stamped early"}\n' $((NOW - 100)) |
  python3 "$HERE/monitor.py" "$T/a/my.key" "$T/many" "$T/many.json" 2>&1 | grep -q "stamped early" || fail "an unseen message stamped before the checkpoint was dropped"
age_file() { python3 -c 'import os,sys,time; os.utime(sys.argv[1], (time.time() - 3600,) * 2)' "$1"; }   # an hour old, on Linux and macOS
# a last-id from before 0.4.0: its id is used if the inbox was not rotated since, else everything cached is replayed
rm "$LASTF"; echo "${M% *}" > "$T/a/last-id"; age_file "$T/a/inbox-topic.txt"
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "unsaved neighbour" && fail "receive.sh repeated a message from before an upgrade: $OUT"
rm "$T"/a/last-*; echo "idold" > "$T/a/last-id"; age_file "$T/a/last-id"; touch "$T/a/inbox-topic.txt"
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "unsaved neighbour" || fail "receive.sh missed messages after an upgrade across a rotation: $OUT"
rm "$T/a/last-id"
# the saved id belongs to its topic: after a rotation the new inbox starts on its own and the old id is not used
OLD=$(cat "$T/a/inbox-topic.txt"); COMMS_DIR="$T/a" "$HERE/rotate.sh" >/dev/null
COMMS_DIR="$T/b" "$HERE/rotate.sh" apply >/dev/null; COMMS_DIR="$T/a" "$HERE/rotate.sh" finish >/dev/null
COMMS_DIR="$T/b" "$HERE/send.sh" "new topic one" >/dev/null
OUT=$(ONCE=1 COMMS_DIR="$T/a" "$HERE/receive.sh")
echo "$OUT" | grep -q "new topic one" || fail "receive.sh missed the first message on a new topic: $OUT"
[ "$(ls "$T"/a/last-* | grep -vc last-id)" = 2 ] || fail "the new topic did not get its own saved id"
# going back to 0.3.x: its receive.sh asks ntfy for what came after last-id, so last-id must hold the latest id, even if
# a pass stopped between writing the checkpoint and last-id (the next pass puts it right)
gone_back() { curl -s "$NTFY_BASE/$(cat "$T/a/inbox-topic.txt")/json?since=$(cat "$T/a/last-id")" | grep -c '"event": *"message"'; }
[ "$(gone_back)" = 0 ] || fail "a 0.3.x receiver would repeat messages after going back"
echo "idold" > "$T/a/last-id"; receive_new "$T/a" >/dev/null
[ "$(gone_back)" = 0 ] || fail "a stale last-id was not put right, so a 0.3.x receiver would repeat messages"
# a receiver still on an inbox rotated away from leaves last-id alone: 0.3.x would use that id on the new inbox
cp "$T/a/last-id" "$T/lid.before"
printf '{"event": "message", "id": "idrotated", "time": %s, "message": "old inbox"}\n' "$NOW" |
  LEGACY_LAST="$T/a/last-id" LEGACY_TOPIC="rotated-away" LEGACY_INBOX="$T/a/inbox-topic.txt" python3 "$HERE/monitor.py" "$T/a/my.key" "$T/rot" "$T/rot.json" >/dev/null 2>&1
cmp -s "$T/a/last-id" "$T/lid.before" || fail "a receiver on a rotated-away inbox changed last-id"
ok "receive falls back to the saved time once the id expires, and keeps one saved id per topic"

# --- multi-piece messages: text fixtures are written by Python so they contain real UTF-8 ---
python3 - "$T" <<'PY'
import random, sys
d = sys.argv[1]
def write(name, text):
    with open(f"{d}/{name}.txt", "w", encoding="utf-8") as f:
        f.write(text)
r = random.Random(7)
sentences = [
    "The helper agent reads the handover, checks the plan against the scope and replies with the open questions.",
    "Each step is recorded in the shared log so the coordinator can pick up the work after a restart.",
    "Budget, deadline and owner for every task are confirmed before any file is changed.",
    "Rotate the inbox topic if it was pasted anywhere it could be read.",
    "The fingerprint check is done once, out of band, before anything sensitive is sent.",
    "Short status pings are fine; long results go in a pull request with its head SHA.",
]
write("en", " ".join(r.choice(sentences) for _ in range(120)))
ar = "مرحبا بالعالم 🙂 تقرير الاجتماع الأسبوعي 🚀 مراجعة الخطة ✅ "
write("ar", "".join(f"{ar}رقم {i} 🌍 " for i in range(200))[:900])          # ENC1, several pieces at CHUNK=150
write("ar_long", "".join(f"{ar}بند {i} 📎 " for i in range(400))[:3000])    # over 1000 characters
write("alpha", " ".join(f"alpha{i} plan step {i} owner check" for i in range(40))[:900])
write("bravo", " ".join(f"bravo{i} risk note {i} review" for i in range(40))[:900])
import random
r = random.Random(7)
write("big", " ".join("%08x" % r.getrandbits(32) for _ in range(800)))    # compresses to over 2000 bytes
write("missing", " ".join(f"piece test word {i}" for i in range(50))[:900])
PY
ok "fixtures written"

# long English message: over 1000 characters, so it goes through gzip (ENC2) and comes back exactly
DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/en.txt")" > "$T/en.lines"
head -1 "$T/en.lines" | grep -q '^ENC2 ' || fail "long English message did not use the compressed path"
COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/en.txt")" >/dev/null
receive_new "$T/a" > "$T/out.txt"
same_message "$T/out.txt" "$T/en.txt" || fail "long English message did not reassemble exactly"
CHUNK=200 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/en.txt")" >/dev/null
receive_new "$T/a" > "$T/out.txt"
same_message "$T/out.txt" "$T/en.txt" || fail "long English message in small pieces did not reassemble exactly"
DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/big.txt")" > "$T/big.lines"
[ "$(wc -l < "$T/big.lines")" -gt 1 ] && head -1 "$T/big.lines" | grep -q '^ENC2 ' || fail "default piece size did not give several ENC2 pieces"
COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/big.txt")" >/dev/null
receive_new "$T/a" > "$T/out.txt"
same_message "$T/out.txt" "$T/big.txt" || fail "multi-piece ENC2 message at default size did not reassemble"
ok "long English message (ENC2, compressed) reassembled exactly, at default size, in $(wc -l < "$T/big.lines") default pieces and in 200-byte pieces"

# Arabic and emoji, under 1000 characters, cut into many small pieces: no piece may break a character
CHUNK=150 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/ar.txt")" > "$T/ar.out"
COMMS_DIR="$T/b" CHUNK=150 DRY_RUN=1 "$HERE/send.sh" "$(cat "$T/ar.txt")" > "$T/ar.lines"
[ "$(wc -l < "$T/ar.lines")" -gt 1 ] || fail "Arabic text was not split"
head -1 "$T/ar.lines" | grep -q '^ENC1 ' || fail "Arabic text did not use ENC1"
receive_new "$T/a" > "$T/out.txt"
same_message "$T/out.txt" "$T/ar.txt" || fail "Arabic and emoji text broke or did not reassemble"
ok "Arabic and emoji text, $(wc -l < "$T/ar.lines") ENC1 pieces, no broken characters, exact round trip"

# long Arabic and emoji text: over 1000 characters, compressed path
DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/ar_long.txt")" | head -1 | grep -q '^ENC2 ' || fail "long Arabic text did not use ENC2"
COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/ar_long.txt")" >/dev/null
receive_new "$T/a" > "$T/out.txt"
same_message "$T/out.txt" "$T/ar_long.txt" || fail "long Arabic and emoji text did not round-trip"
ok "long Arabic and emoji text round trip"

# invalid UTF-8 and oversized text are refused before sending
printf 'bad \xff text' | DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" >/dev/null 2>&1 && fail "invalid UTF-8 was accepted"
python3 -c 'import sys; sys.stdout.buffer.write(b"x" * 1000001)' | DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" >/dev/null 2>&1 && fail "oversized text was accepted"
ok "invalid UTF-8 and oversized text refused"

# short message: still one unlabelled ENC1 payload
DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" "short hello" > "$T/short.lines"
[ "$(wc -l < "$T/short.lines")" = "1" ] && head -1 "$T/short.lines" | grep -q '^ENC1 ' || fail "short message is not one ENC1 payload"
COMMS_DIR="$T/b" "$HERE/send.sh" "short hello" >/dev/null
receive_new "$T/a" > "$T/out.txt"
[ "$(cat "$T/out.txt")" = "[ENC] short hello" ] || fail "short message changed: $(cat "$T/out.txt")"
ok "short message is one ENC1 payload, unlabelled and unchanged"

# two multi-piece messages interleaved on the wire: each must reassemble from its own pieces
DRY_RUN=1 CHUNK=300 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/alpha.txt")" > "$T/pa.lines"
DRY_RUN=1 CHUNK=300 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/bravo.txt")" > "$T/pb.lines"
python3 - "$T/pa.lines" "$T/pb.lines" > "$T/inter.lines" <<'PY'
import itertools, sys
a, b = (open(p).read().splitlines() for p in sys.argv[1:3])
for x, y in itertools.zip_longest(a, b):
    for line in (x, y):
        if line is not None:
            print(line)
PY
post_lines "$T/inter.lines" "$(cat "$T/a/inbox-topic.txt")"
receive_new "$T/a" > "$T/out.txt"
grep -qxF "[ENC] $(cat "$T/alpha.txt")" "$T/out.txt" || fail "interleaved message alpha did not reassemble"
grep -qxF "[ENC] $(cat "$T/bravo.txt")" "$T/out.txt" || fail "interleaved message bravo did not reassemble"
[ "$(wc -l < "$T/out.txt")" = "2" ] || fail "interleaved messages printed extra lines: $(cat "$T/out.txt")"
post_lines <(head -1 "$T/inter.lines") "$(cat "$T/a/inbox-topic.txt")"
PIECE_TIMEOUT=1 receive_new "$T/a" > "$T/out.txt"; sleep 2; PIECE_TIMEOUT=1 receive_new "$T/a" >> "$T/out.txt"
[ ! -s "$T/out.txt" ] || fail "a late duplicate piece was reported: $(cat "$T/out.txt")"
ok "two interleaved multi-piece messages, no mixing; a late duplicate piece is ignored"

# a short message that looks like a piece label still arrives unchanged
printf '%s' "[0badc0de 1/2] literal text" > "$T/lit.txt"
COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/lit.txt")" >/dev/null
receive_new "$T/a" > "$T/out.txt"
same_message "$T/out.txt" "$T/lit.txt" || fail "label-like short message was not delivered unchanged: $(cat "$T/out.txt")"
ok "short message that looks like a label arrives unchanged"

# a restart after a gap longer than PIECE_TIMEOUT: the replayed later pieces still complete the message
DRY_RUN=1 CHUNK=300 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/missing.txt")" > "$T/g.lines"
head -1 "$T/g.lines" > "$T/g1.lines"; tail -n +2 "$T/g.lines" > "$T/g2.lines"
post_lines "$T/g1.lines" "$(cat "$T/a/inbox-topic.txt")"
PIECE_TIMEOUT=3 receive_new "$T/a" > "$T/out.txt"
sleep 4
post_lines "$T/g2.lines" "$(cat "$T/a/inbox-topic.txt")"
PIECE_TIMEOUT=3 receive_new "$T/a" >> "$T/out.txt"
same_message "$T/out.txt" "$T/missing.txt" || fail "pieces replayed after a long gap did not complete the message: $(cat "$T/out.txt")"
ok "pieces replayed after a gap longer than the timeout still complete the message"

# only one receiver per inbox
H=$(printf '%s' "$(cat "$T/a/inbox-topic.txt")" | python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')
python3 -c 'import fcntl,sys,time; f=open(sys.argv[1],"w"); fcntl.flock(f,fcntl.LOCK_EX); time.sleep(3)' "$T/a/pending-$H.lock" & HOLDER=$!
sleep 1
rc=0; receive_new "$T/a" >/dev/null 2>&1 || rc=$?; [ "$rc" = 3 ] || fail "a second receiver for the same inbox was not refused"
wait "$HOLDER"
ok "a second receiver for the same inbox is refused"

# a missing piece: after PIECE_TIMEOUT the receiver reports the message as incomplete, with what it has
DRY_RUN=1 CHUNK=300 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/missing.txt")" > "$T/m.lines"
N=$(wc -l < "$T/m.lines")
sed '2d' "$T/m.lines" > "$T/m2.lines"
post_lines "$T/m2.lines" "$(cat "$T/a/inbox-topic.txt")"
PIECE_TIMEOUT=3 receive_new "$T/a" > "$T/out.txt"
grep -q "incomplete" "$T/out.txt" && fail "a partial message was reported before the timeout"
sleep 4
PIECE_TIMEOUT=3 receive_new "$T/a" > "$T/out.txt"
grep -Eq "^\[ENC, incomplete [0-9a-f]{8} $((N-1))/$N – ask sender to resend\] " "$T/out.txt" || fail "missing piece was not reported as incomplete: $(cat "$T/out.txt")"
grep -qF "[missing 2/$N]" "$T/out.txt" || fail "incomplete report does not mark the missing piece"
ok "missing piece reported as incomplete after the timeout"
# a missing piece of a compressed message: the receiver can only report it as incomplete
CHUNK=200 DRY_RUN=1 COMMS_DIR="$T/b" "$HERE/send.sh" "$(cat "$T/en.txt")" > "$T/ce.lines"
N=$(wc -l < "$T/ce.lines")
sed '3d' "$T/ce.lines" > "$T/ce2.lines"
post_lines "$T/ce2.lines" "$(cat "$T/a/inbox-topic.txt")"
PIECE_TIMEOUT=3 receive_new "$T/a" > "$T/out.txt"
sleep 4
PIECE_TIMEOUT=3 receive_new "$T/a" > "$T/out.txt"
grep -Eqx "\[ENC2, incomplete [0-9a-f]{8} $((N-1))/$N – ask sender to resend\]" "$T/out.txt" || fail "compressed message with a missing piece was not reported: $(cat "$T/out.txt")"
ok "missing piece of a compressed message reported as incomplete (no text, cannot decode)"

# owner approval with an authenticator code (TOTP), checked by the acting agent
code_now() { python3 -B -c 'import importlib.util,sys,time; s=importlib.util.spec_from_file_location("a",sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); print(a.totp(open(sys.argv[2]).read().strip(), int(time.time()//30)+int(sys.argv[3])))' "$HERE/approve.py" "$2/owner-totp.key" "$1"; }
req() {  # req DIR TEXT: open a request, print its id, fail if none
  local out id
  out=$(COMMS_DIR="$1" "$HERE/approve.py" request "$2") || fail "approval request failed: $out"
  id=$(printf '%s\n' "$out" | sed -n 's/^APPROVAL REQUEST \([0-9a-f]*\):.*/\1/p')
  [ -n "$id" ] || fail "approval request printed no id: $out"
  printf '%s\n' "$id"
}
COMMS_DIR="$T/b" "$HERE/approve.py" setup | grep -q '^otpauth://totp/' || fail "approval setup printed no otpauth link"
[ "$(stat -c %a "$T/b/owner-totp.key" 2>/dev/null || stat -f %Lp "$T/b/owner-totp.key")" = 600 ] || fail "owner-totp.key is not mode 600"
COMMS_DIR="$T/b" "$HERE/approve.py" setup >/dev/null 2>&1 && fail "approval setup replaced an existing secret"
RID=$(req "$T/b" "deploy v0.4.0 to main")
COMMS_DIR="$T/b" "$HERE/approve.py" check "$RID" 000000 >/dev/null 2>&1 && [ "$(code_now 0 "$T/b")" != 000000 ] && fail "a wrong code was accepted"
COMMS_DIR="$T/b" "$HERE/approve.py" check ffff "$(code_now 0 "$T/b")" >/dev/null 2>&1 && [ "$RID" != ffff ] && fail "a code for another request id was accepted"
C1=$(code_now 0 "$T/b")
COMMS_DIR="$T/b" "$HERE/approve.py" check "$RID" "$C1" | grep -q "^APPROVED $RID: deploy v0.4.0 to main" || fail "a valid code was refused"
R2=$(req "$T/b" "second action")
COMMS_DIR="$T/b" "$HERE/approve.py" check "$R2" "$C1" >/dev/null 2>&1 && fail "a used code was accepted again"
C_NEXT=$(code_now 1 "$T/b")   # taken before the state is lost, so a step boundary cannot make it newer than the marker
COMMS_DIR="$T/b" "$HERE/approve.py" check "$R2" "$C_NEXT" | grep -q "^APPROVED $R2:" || fail "the next step's code was refused"
rm "$T/b/approval.json"   # lost state: codes that may still be valid count as used
R2=$(req "$T/b" "after lost state")
COMMS_DIR="$T/b" "$HERE/approve.py" check "$R2" "$C1" >/dev/null 2>&1 && fail "a used code passed again after the state was lost"
COMMS_DIR="$T/b" "$HERE/approve.py" check "$R2" "$C_NEXT" >/dev/null 2>&1 && fail "a code that may already have been used passed after the state was lost"
R3=$(req "$T/b" "late action")
sleep 2
APPROVAL_WINDOW=1 COMMS_DIR="$T/b" "$HERE/approve.py" check "$R3" "$(code_now 1 "$T/b")" 2>&1 | grep -q "expired" || fail "an expired request was not refused as expired"
# fresh state, same key: a code from the step before the request opened must not approve it
mkdir -p "$T/c" && cp "$T/b/owner-totp.key" "$T/c/" && echo '{"last_step": -1}' > "$T/c/approval.json"
R4=$(req "$T/c" "fresh action")
OLD=$(python3 -B -c 'import importlib.util,json,sys; s=importlib.util.spec_from_file_location("a",sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); print(a.totp(open(sys.argv[2]).read().strip(), int(json.load(open(sys.argv[3]))["open"]["t"]//30)-1))' "$HERE/approve.py" "$T/c/owner-totp.key" "$T/c/approval.json")
COMMS_DIR="$T/c" "$HERE/approve.py" check "$R4" "$OLD" >/dev/null 2>&1 && fail "a code from before the request opened was accepted"
R5=$(APPROVAL_TRIES=2 req "$T/c" "guarded action")
for w in 1 2; do APPROVAL_TRIES=2 COMMS_DIR="$T/c" "$HERE/approve.py" check "$R5" 000000 >/dev/null 2>&1 || true; done
APPROVAL_TRIES=2 COMMS_DIR="$T/c" "$HERE/approve.py" check "$R5" "$(code_now 0 "$T/c")" 2>&1 | grep -q "is not the open request" || fail "a request stayed open after too many wrong codes"
echo '{"last_step": "x"}' > "$T/c/approval.json"
echo '{"last_step": false}' > "$T/c/approval.json.bool" && cp "$T/c/approval.json" "$T/c/approval.json.keep" && mv "$T/c/approval.json.bool" "$T/c/approval.json"
COMMS_DIR="$T/c" "$HERE/approve.py" request "bool marker" 2>&1 | grep -q "damaged" || fail "a true/false step marker was not refused"
mv "$T/c/approval.json.keep" "$T/c/approval.json"
COMMS_DIR="$T/c" "$HERE/approve.py" request "after damage" 2>&1 | grep -q "damaged" || fail "a damaged approval.json was not refused"
KEEP=$(cat "$T/c/owner-totp.key")
FORCE=1 COMMS_DIR="$T/c" "$HERE/approve.py" setup >/dev/null 2>&1 && fail "setup went ahead over a damaged approval.json"
[ "$(cat "$T/c/owner-totp.key")" = "$KEEP" ] || fail "setup replaced the key although approval.json was damaged"
R6=$(req "$T/b" "before new key")
FORCE=1 COMMS_DIR="$T/b" "$HERE/approve.py" setup >/dev/null
COMMS_DIR="$T/b" "$HERE/approve.py" check "$R6" "$(code_now 0 "$T/b")" 2>&1 | grep -q "is not the open request" || fail "a request survived a key replacement"
R7=$(req "$T/b" "first under new key")
COMMS_DIR="$T/b" "$HERE/approve.py" check "$R7" "$(code_now 0 "$T/b")" | grep -q "^APPROVED $R7" || fail "the new key's first code was refused"
ok "owner approval: valid code accepted once, wrong code, wrong id, reused code (also after lost state), code from before the request, guessing, expired request, damaged state and requests from before a new key refused, new key works at once, secret mode 600"

echo "selftest passed: pairing, fingerprint check, key mode, encrypted round trip, topic rotation, malformed topic ignored, receive resumes without repeats (by id, by time, per topic), long English (ENC2), Arabic and emoji, short message (ENC1), interleaved messages, missing piece, owner approval"
