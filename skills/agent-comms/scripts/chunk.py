#!/usr/bin/env python3
"""Splits one message into pieces, encrypts each piece to one age recipient and prints one payload per line.
usage: printf '%s' "text" | chunk.py RECIPIENT_PUBLIC_KEY

Payloads (framing is documented in SKILL.md, "Messages"):
  ENC1 <b64>  age(piece): UTF-8 text. A message of several pieces starts each piece with "[<id> i/N] ".
  ENC2 <b64>  age(frame): a gzip-compressed message. frame = "gz1 <id> i/N" + newline + raw bytes of one piece.
Text over 1000 characters is gzip-compressed, and only when the compressed bytes are smaller.
env CHUNK: maximum plain bytes per piece (default 2000, at least 16). Every payload must stay under the ntfy limit of 4096 bytes.
"""
import base64, gzip, os, re, secrets, subprocess, sys

LABEL_LIKE = re.compile(rb"\[[0-9a-f]{8} [0-9]+/[0-9]+\] ")
NTFY_MAX = 4096        # ntfy.sh message size limit, in bytes
COMPRESS_OVER = 1000   # characters
LIMIT = int(os.environ.get("CHUNK", "2000"))
MAX_TEXT = 1000000     # bytes; receivers refuse larger messages
MAX_PIECES = 600       # receivers refuse more pieces


def split(data, limit, utf8=True):
    """Cut data into pieces of at most limit bytes. With utf8, never cut inside a character and prefer a cut
    after whitespace in the second half of the window. Joining the pieces gives back data exactly."""
    pieces, i, n = [], 0, len(data)
    while i < n:
        end = min(i + limit, n)
        if utf8 and end < n:
            while end > i and (data[end] & 0xC0) == 0x80:      # continuation byte: step back to a character start
                end -= 1
            if end == i:                                        # not valid UTF-8: cut at the limit anyway
                end = min(i + limit, n)
            for j in range(end - 1, i + limit // 2 - 1, -1):    # last whitespace in the second half, keep it with the left piece
                if data[j] in b" \t\r\n":
                    end = j + 1
                    break
        pieces.append(data[i:end])
        i = end
    return pieces


def encrypt(recipient, plain):
    p = subprocess.run(["age", "-r", recipient], input=plain, capture_output=True)
    if p.returncode != 0:
        sys.exit("age failed: " + p.stderr.decode(errors="replace").strip())
    return base64.b64encode(p.stdout).decode("ascii")


def payload(prefix, plain, recipient):
    line = prefix + " " + encrypt(recipient, plain)
    if len(line) >= NTFY_MAX:
        sys.exit(f"payload is {len(line)} bytes, over the ntfy limit of {NTFY_MAX}: lower CHUNK")
    return line


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: chunk.py RECIPIENT_PUBLIC_KEY < text")
    if LIMIT < 16:
        sys.exit("CHUNK must be at least 16 bytes")
    recipient = sys.argv[1]
    data = sys.stdin.buffer.read()
    msg_id = secrets.token_hex(4)                               # 8 hex characters, one per message
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit("text is not valid UTF-8: the receiver would drop it")
    if len(data) > MAX_TEXT:
        sys.exit(f"text is {len(data)} bytes, over the {MAX_TEXT}-byte limit: send it in parts")
    gz = None
    if len(data.decode("utf-8")) > COMPRESS_OVER:
        candidate = gzip.compress(data, compresslevel=9, mtime=0)
        if len(candidate) < len(data):
            gz = candidate
    lines = []
    if gz is not None:
        parts = split(gz, LIMIT, utf8=False)
        n = len(parts)
        if n > MAX_PIECES:
            sys.exit(f"{n} pieces, over the {MAX_PIECES}-piece limit: raise CHUNK or send in parts")
        for i, part in enumerate(parts, 1):
            lines.append(payload("ENC2", f"gz1 {msg_id} {i}/{n}\n".encode() + part, recipient))
    else:
        parts = split(data, LIMIT) or [b""]
        n = len(parts)
        if n > MAX_PIECES:
            sys.exit(f"{n} pieces, over the {MAX_PIECES}-piece limit: raise CHUNK or send in parts")
        for i, part in enumerate(parts, 1):
            label = f"[{msg_id} {i}/{n}] ".encode() if n > 1 or LABEL_LIKE.match(part) else b""   # 1/1 label keeps literal label-like text intact
            lines.append(payload("ENC1", label + part, recipient))
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
