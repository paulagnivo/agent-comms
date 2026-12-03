#!/usr/bin/env python3
"""Reads ntfy JSON lines on stdin and prints the newest decryptable control message of one kind.
usage: hello.py IDENTITY_FILE [hello|rotate]
hello  -> prints topic= and pubkey=   (pairing)
rotate -> prints topic=               (the sender moved its inbox to a new topic)
A topic is only accepted if it looks like a topic name, so it can never alter a URL path."""
import sys, json, base64, subprocess, re

KEY = sys.argv[1]
KIND = sys.argv[2] if len(sys.argv) > 2 else "hello"
TOPIC = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
found = None
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    t = (m.get("message") or "").strip()
    if m.get("event") != "message" or not t.startswith("ENC1 "):
        continue
    try:
        p = subprocess.run(["age", "-d", "-i", KEY], input=base64.b64decode(t[5:]), capture_output=True)
        h = json.loads(p.stdout.decode()) if p.returncode == 0 else None
    except Exception:
        h = None
    if not isinstance(h, dict) or h.get(KIND) != "v1" or not TOPIC.match(str(h.get("topic", ""))):
        continue
    if KIND == "hello" and not str(h.get("pubkey", "")).startswith("age1"):
        continue
    found = h
if found:
    print("topic=" + found["topic"])
    if KIND == "hello":
        print("pubkey=" + found["pubkey"])
