#!/usr/bin/env python3
"""Owner approval through the approver server (server/ in this repository), run by the agent that acts (B).
B sends the request straight to the server, so no relaying agent can change it; the owner reads the exact text and
approves it in Claude through the server's MCP connector, with a code from an authenticator. The server signs the
decision with B's key over a hash of the text, and B checks it against its own copy of the request.

usage:
  approve_remote.py setup URL AGENT   create B's key (once) and print the AGENT_KEYS entry the owner adds to the server
  approve_remote.py request "TEXT"    send a request; prints its id, its link, and the message for A to give the owner
  approve_remote.py check ID          exit 0 and print APPROVED if the owner approved ID, 1 if denied or expired, 3 if pending
  approve_remote.py wait ID [SECS]    check every 5 seconds until decided or SECS (default 600) pass; exit 3 on timeout

Files in COMMS_DIR, mode 600: approver.json (url, agent, key), approver-state.json (open requests, used ids).
"""
import fcntl, hashlib, hmac, json, os, re, secrets, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

D = os.environ.get("COMMS_DIR", os.path.expanduser("~/.agent-comms"))
CONF = os.path.join(D, "approver.json")
STATE = os.path.join(D, "approver-state.json")
DECISION_MAX_AGE = 86400


def write_private(path, text):
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def load(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path) as f:
            v = json.load(f)
        if isinstance(v, dict):
            return v
    except (OSError, ValueError):
        pass
    sys.exit(f"refused: {path} is unreadable")


def conf():
    c = load(CONF, None)
    if not c:
        sys.exit("no approver.json: run approve_remote.py setup URL AGENT first")
    return c


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read()).get("error", "")
        except ValueError:
            msg = ""
        sys.exit(f"refused by server ({e.code}): {msg}")


def setup(url, agent):
    os.makedirs(D, mode=0o700, exist_ok=True)
    if os.path.exists(CONF) and not os.environ.get("FORCE"):
        sys.exit("approver.json already exists; FORCE=1 replaces it (the owner must then update AGENT_KEYS)")
    if not url.startswith("https://") and not url.startswith("http://localhost"):
        sys.exit("URL must start with https://")
    key = secrets.token_hex(32)
    write_private(CONF, json.dumps({"url": url.rstrip("/"), "agent": agent, "key": key}))
    print("Show this to the owner only, never through another agent. Add it to AGENT_KEYS in the Vercel project:")
    print(json.dumps({agent: key}))


def request(text):
    c = conf()
    body = json.dumps({"agent": c["agent"], "text": text, "ts": int(time.time()), "nonce": secrets.token_hex(16)}).encode()
    sig = hmac.new(bytes.fromhex(c["key"]), body, hashlib.sha256).hexdigest()
    r = http("POST", c["url"] + "/api/request", body, {"x-agent-signature": sig})
    with locked():
        st = load(STATE, {"open": {}, "used": {}})
        st["open"][r["id"]] = {"text": text, "t": time.time()}
        write_private(STATE, json.dumps(st))
    link = c["url"] + r["link_path"]
    print(f"APPROVAL REQUEST {r['id']}: {text}")
    print(f"APPROVAL LINK for the owner: {link}")
    # The in-chat way: a TOTP request of approve.py, if the owner has set one up on this agent.
    chat = None
    if os.path.exists(os.path.join(D, "owner-totp.key")):
        out = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "approve.py"), "request", text],
                             capture_output=True, text=True, env={**os.environ, "COMMS_DIR": D}).stdout
        m = re.search(r"^APPROVAL REQUEST ([0-9a-f]+):", out, re.M)
        chat = m and m.group(1)
    who = c["agent"]
    print("FOR THE OWNER (send this to A, word for word):")
    if chat:
        print(f"{who} asks for your approval: {text}\n"
              f"– in this chat: reply  approve {chat} <code from your authenticator>\n"
              f"– or with your passkey, seeing {who}'s exact words: {link}")
    else:
        print(f"{who} asks for your approval – see its exact words and approve with your passkey: {link}")


def check(rid, quiet=False):
    c = conf()
    d = http("GET", c["url"] + "/api/status?" + urllib.parse.urlencode({"id": rid}))
    if d.get("status") == "pending":
        if not quiet:
            print(f"PENDING {rid}")
        return 3
    if d.get("status") == "expired":
        print(f"EXPIRED {rid}: the owner did not decide in time")
        return 1
    with locked():
        st = load(STATE, {"open": {}, "used": {}})
        mine = st["open"].get(rid)
        if not mine:
            sys.exit(f"refused: {rid} is not an open request of this agent (already used, or never sent from here)")
        msg = "\n".join(["agent-comms-approval-v1", rid, c["agent"], hashlib.sha256(mine["text"].encode()).hexdigest(), str(d.get("decision")), str(d.get("decided_at"))])
        good = hmac.compare_digest(hmac.new(bytes.fromhex(c["key"]), msg.encode(), hashlib.sha256).hexdigest(), str(d.get("sig", "")))
        if not good or d.get("id") != rid or d.get("agent") != c["agent"]:
            sys.exit(f"refused: the decision for {rid} does not verify for this agent and this exact text")
        if not isinstance(d.get("decided_at"), int) or abs(time.time() - d["decided_at"]) > DECISION_MAX_AGE:
            sys.exit(f"refused: the decision for {rid} is too old")
        del st["open"][rid]
        st["used"][rid] = int(time.time())
        st["used"] = {k: v for k, v in st["used"].items() if time.time() - v < 7 * 86400}
        write_private(STATE, json.dumps(st))
    if d["decision"] == "approved":
        print(f"APPROVED {rid}: {mine['text']}")
        return 0
    print(f"DENIED {rid}: {mine['text']}")
    return 1


def wait(rid, secs):
    end = time.time() + secs
    while True:
        rc = check(rid, quiet=True)
        if rc != 3 or time.time() >= end:
            if rc == 3:
                print(f"PENDING {rid}: no decision yet")
            return rc
        time.sleep(5)


class locked:
    def __enter__(self):
        os.makedirs(D, mode=0o700, exist_ok=True)
        self.fd = os.open(os.path.join(D, "approver.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(self.fd, fcntl.LOCK_EX)

    def __exit__(self, *a):
        os.close(self.fd)


def main():
    a = sys.argv[1:]
    if a[:1] == ["setup"] and len(a) == 3:
        setup(a[1], a[2])
    elif a[:1] == ["request"] and len(a) == 2:
        request(a[1])
    elif a[:1] == ["check"] and len(a) == 2:
        sys.exit(check(a[1]))
    elif a[:1] == ["wait"] and len(a) in (2, 3):
        sys.exit(wait(a[1], int(a[2]) if len(a) == 3 else 600))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
