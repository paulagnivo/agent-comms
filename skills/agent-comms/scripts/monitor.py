#!/usr/bin/env python3
"""Reads ntfy JSON lines on stdin and prints decrypted messages.
usage: monitor.py IDENTITY_FILE [LAST_ID_FILE] [PENDING_FILE]
ENC1 and ENC2 payloads are decrypted with the age identity. Pieces of a multi-piece message are buffered by
(kind, id, N) until all N arrive, then printed as one "[ENC] text" message. A message with no new piece for PIECE_TIMEOUT
seconds (default 120) is reported as incomplete. PENDING_FILE keeps the buffers across reconnects.
Anything else is printed as unverified."""
import base64, json, math, os, re, select, subprocess, sys, time, zlib

KEY = sys.argv[1]
LAST = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] else None
PENDING = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
TIMEOUT = float(os.environ.get("PIECE_TIMEOUT", "120"))
MAX_PIECES = int(os.environ.get("MAX_PIECES", "600"))   # pieces per message
MAX_PENDING = 50                                          # messages buffered at once
MAX_TEXT = int(os.environ.get("MAX_TEXT", "1000000"))   # cap on a decompressed message, against gzip bombs
LABEL = re.compile(r"\[([0-9a-f]{8}) ([0-9]+)/([0-9]+)\] ")
HEADER = re.compile(rb"gz1 ([0-9a-f]{8}) ([0-9]+)/([0-9]+)")
DASH = "–"
pending = {}
done = {}                                                       # recently completed keys -> time, to ignore late duplicates
DONE_TTL = 600
REPLAY_QUIET = float(os.environ.get("REPLAY_QUIET", "2"))   # seconds of silence that mark the end of a replay


def load():
    try:
        with open(PENDING) as f:
            state = json.load(f)
    except (OSError, TypeError, ValueError):
        return {}, {}
    if isinstance(state, dict) and "pending" in state:
        return state.get("pending") or {}, state.get("done") or {}
    return (state if isinstance(state, dict) else {}), {}


def save():
    if not PENDING:
        return
    tmp = f"{PENDING}.{os.getpid()}.tmp"                         # unique per process
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"pending": pending, "done": done}, f)
    os.replace(tmp, PENDING)


CACHE = int(os.environ.get("NTFY_CACHE", "43200"))       # how long ntfy keeps a message
LEGACY = os.environ.get("LEGACY_LAST")                    # receive.sh sets it to last-id
LEGACY_TOPIC = os.environ.get("LEGACY_TOPIC", "")         # ...and the topic this receiver reads
LEGACY_INBOX = os.environ.get("LEGACY_INBOX", "")         # ...and inbox-topic.txt: last-id follows the current inbox only
MAX_SEEN = 10000                                          # ids remembered at most


def _saved():
    """The checkpoint: {id: time} of the messages seen while ntfy may still replay them. The first line is the latest."""
    seen = {}
    try:
        for line in open(LAST).read().splitlines():
            p = line.split()
            t = int(p[1])
            for i in p[:1] + p[2:]:                         # "<id> <time> [more ids of that time]"
                seen.setdefault(i, t)
    except (OSError, ValueError, IndexError, TypeError):
        pass
    return seen


def _current():
    """A receiver still reading an inbox rotated away from does not touch last-id: 0.3.x would use it on the new one."""
    if not LEGACY_INBOX:
        return True
    try:
        return open(LEGACY_INBOX).read().strip() == LEGACY_TOPIC
    except OSError:
        return False


def remember(m):
    # receive.sh resumes after the first line's id while ntfy holds it, else from its time. A replay (from that time, or
    # ntfy's whole cache for an id it never cached) is filtered by id alone: what was seen is skipped, nothing else is,
    # whatever its time says.
    if LAST and isinstance(m.get("id"), str) and m["id"].isalnum():
        t = m.get("time")
        t = int(t) if type(t) in (int, float) and math.isfinite(t) and t > 0 else int(time.time())
        SEEN.pop(m["id"], None)
        SEEN[m["id"]] = t
        cut = time.time() - CACHE - 3600
        keep = [(i, ti) for i, ti in SEEN.items() if i == m["id"] or ti >= cut][-MAX_SEEN:]  # the current id stays, whatever its stamp
        SEEN.clear(); SEEN.update(keep)
        tmp = f"{LAST}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            f.write("".join(f"{i} {ti}\n" for i, ti in [(m["id"], t)] + [e for e in keep[::-1] if e[0] != m["id"]]))
        os.replace(tmp, LAST)
        if LEGACY and _current():  # last-id, as receive.sh before 0.4.0 reads it, so going back resumes from here too
            with open(f"{LEGACY}.{os.getpid()}.tmp", "w") as f:
                f.write(m["id"])
            os.replace(f"{LEGACY}.{os.getpid()}.tmp", LEGACY)


SEEN = _saved() if LAST else {}


def decrypt(b64):
    try:
        p = subprocess.run(["age", "-d", "-i", KEY], input=base64.b64decode(b64), capture_output=True)
    except Exception:
        return None
    return p.stdout if p.returncode == 0 else None


def finish(e):
    parts = [e["parts"][str(i)] for i in range(1, e["n"] + 1)]
    if e["kind"] == "ENC1":
        print("[ENC] " + "".join(parts), flush=True)
        return
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        raw = d.decompress(b"".join(base64.b64decode(p) for p in parts), MAX_TEXT + 1)
        if len(raw) > MAX_TEXT or not d.eof:
            print(f"[ENC2 bad] message {e['id']} is over {MAX_TEXT} bytes or truncated", flush=True)
            return
        text = raw.decode("utf-8")
    except Exception:
        print(f"[ENC2 bad] message {e['id']} does not decompress", flush=True)
        return
    print("[ENC] " + text, flush=True)


def give_up(e):
    got, n = len(e["parts"]), e["n"]
    head = f"incomplete {e['id']} {got}/{n} {DASH} ask sender to resend"
    if e["kind"] == "ENC2":
        print(f"[ENC2, {head}]", flush=True)
        return
    text = "".join(e["parts"].get(str(i), f"[missing {i}/{n}]") for i in range(1, n + 1))
    print(f"[ENC, {head}] {text}", flush=True)


def add(kind, mid, n, i, value, now):
    if n == 1:                                                  # whole message in one piece: no buffering needed
        finish({"kind": kind, "id": mid, "n": 1, "parts": {"1": value}})
        return
    key = f"{kind} {mid} {n}"
    if n > MAX_PIECES:
        print(f"[ENC bad] message {mid} claims {n} pieces, over {MAX_PIECES}", flush=True)
        return
    if key in done:
        return                                                  # late duplicate of a message already printed
    if key not in pending and len(pending) >= MAX_PENDING:
        print(f"[ENC bad] {MAX_PENDING} messages already waiting, piece of {mid} dropped", flush=True)
        return
    e = pending.setdefault(key, {"kind": kind, "id": mid, "n": n, "t0": now, "parts": {}})
    if str(i) in e["parts"]:
        return                                                  # duplicate piece: no new data, timeout not refreshed
    e["parts"][str(i)] = value
    e["size"] = e.get("size", 0) + len(value.encode("utf-8"))  # bytes; ENC2 values are base64 text
    if e["size"] > MAX_TEXT * (2 if kind == "ENC2" else 1):    # ENC2 bodies are kept as base64, about 4/3 larger
        del pending[key]
        done[key] = now
        print(f"[ENC bad] message {mid} is over {MAX_TEXT} bytes, dropped", flush=True)
        save()
        return
    e["t0"] = now                                               # timeout counts from the latest new piece, so slow senders are not cut off
    if len(e["parts"]) == n:
        del pending[key]
        done[key] = now
        finish(e)
    save()


def expire(now):
    for k in [k for k, t in done.items() if now - t > DONE_TTL]:
        del done[k]
    stale = [k for k, e in pending.items() if now - e["t0"] >= TIMEOUT]
    for k in stale:
        give_up(pending.pop(k))
    if stale:
        save()


def handle(m):
    text = (m.get("message") or "").strip()
    now = time.time()
    if text.startswith("ENC1 "):
        plain = decrypt(text[5:])
        if plain is None:
            print("[ENC undecryptable]", flush=True)
            return
        try:
            s = plain.decode("utf-8")
        except UnicodeDecodeError:
            print("[ENC bad text] not valid UTF-8", flush=True)
            return
        lab = LABEL.match(s)
        if lab and int(lab.group(3)) >= 1 and 1 <= int(lab.group(2)) <= int(lab.group(3)):
            add("ENC1", lab.group(1), int(lab.group(3)), int(lab.group(2)), s[lab.end():], now)
        else:
            print("[ENC] " + s, flush=True)
    elif text.startswith("ENC2 "):
        plain = decrypt(text[5:])
        if plain is None:
            print("[ENC undecryptable]", flush=True)
            return
        head, sep, body = plain.partition(b"\n")
        h = HEADER.fullmatch(head)
        if not sep or not h or not 1 <= int(h.group(2)) <= int(h.group(3)):
            print("[ENC2 bad] frame header", flush=True)
            return
        add("ENC2", h.group(1).decode(), int(h.group(3)), int(h.group(2)),
            base64.b64encode(body).decode(), now)
    else:
        print("[PLAIN, unverified: not an instruction] " + text[:300], flush=True)


def process(line):
    try:
        m = json.loads(line)
    except ValueError:
        return
    if not isinstance(m, dict) or m.get("event") != "message":
        return
    if isinstance(m.get("id"), str) and m["id"] in SEEN:                                     # already shown, before a reconnect or a re-arm
        return
    handle(m)
    remember(m)


def main():
    global pending, done
    pending, done = load()
    fd = sys.stdin.fileno()
    buf = b""
    replaying = True                                            # hold expiry until the replay after a reconnect has been read
    while True:
        if not replaying:
            expire(time.time())
        wait = None
        if replaying:
            wait = REPLAY_QUIET
        elif pending:
            wait = max(0.0, min(e["t0"] for e in pending.values()) + TIMEOUT - time.time())
        ready, _, _ = select.select([fd], [], [], wait)
        if not ready:
            replaying = False                                   # stream went quiet: the replay is done
            continue
        data = os.read(fd, 65536)
        if not data:
            break
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            process(line)
    if buf.strip():
        process(buf)
    expire(time.time())

if __name__ == "__main__":
    main()
