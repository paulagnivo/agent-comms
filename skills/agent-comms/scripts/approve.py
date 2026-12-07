#!/usr/bin/env python3
"""Owner approval with an authenticator code (TOTP, RFC 6238), checked by the agent that acts (B).
The secret lives only in B's COMMS_DIR and the owner's authenticator app; the relaying agent (A) never sees it.

usage:
  approve.py setup            create the secret (once) and print the otpauth link for the owner to add to an authenticator
  approve.py request "TEXT"   open an approval request (replaces any open one) and print the line to send to the owner via A
  approve.py check ID CODE    exit 0 if CODE approves open request ID, else exit 1 with the reason; a code works once

A request can be approved for APPROVAL_WINDOW seconds (default 600). Codes from the previous, current and next
30-second step are accepted, to allow for clock drift, but never a code from a step that ended before the request
opened (a code shown in the step during which the request opened counts). After APPROVAL_TRIES wrong codes
(default 5) the request is closed. Files in COMMS_DIR, mode 600: owner-totp.key, approval.json.
"""
import base64, fcntl, math, hashlib, hmac, json, os, secrets, struct, sys, time, urllib.parse

D = os.environ.get("COMMS_DIR", os.path.expanduser("~/.agent-comms"))
KEY = os.path.join(D, "owner-totp.key")
STATE = os.path.join(D, "approval.json")
WINDOW = int(os.environ.get("APPROVAL_WINDOW", "600"))
TRIES = int(os.environ.get("APPROVAL_TRIES", "5"))
STEP = 30


def write_private(path, text):
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def totp(secret_b32, counter):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def is_int(v):
    return type(v) is int  # not bool, which JSON true/false would give


def valid_state(st):
    if not isinstance(st, dict) or not is_int(st.get("last_step", 0)):
        return False
    r = st.get("remote", {})  # requests approve_remote.py approved with a code: {relay request id: step}
    if not isinstance(r, dict) or not all(is_int(v) for v in r.values()):
        return False
    o = st.get("open")
    return o is None or (isinstance(o, dict) and isinstance(o.get("id"), str) and isinstance(o.get("text"), str)
                         and type(o.get("t")) in (int, float) and math.isfinite(o["t"]) and is_int(o.get("fails", 0)))


def load_state():
    """setup writes the state with the key. A missing state next to an existing key means it was lost: every code that
    may still be valid then counts as used, so a code already spent cannot pass again. A damaged state is refused."""
    st = None
    if os.path.exists(STATE):
        try:
            with open(STATE) as f:
                st = json.load(f)
        except (OSError, ValueError):
            st = False
        if not valid_state(st):
            sys.exit(f"refused: {STATE} is damaged; check it, or delete it (codes that may still be valid then count as used)")
    if st is None or "last_step" not in st:
        # marker lost (or a 0.3.0 state): saved at once, so it does not move on with the clock and refuse every code
        st = st or {}
        st["last_step"] = int(time.time() // STEP) + 1
        write_private(STATE, json.dumps(st))
    return st


def setup():
    os.makedirs(D, mode=0o700, exist_ok=True)
    if os.path.exists(KEY) and not os.environ.get("FORCE"):
        sys.exit("owner-totp.key already exists; FORCE=1 replaces it (the owner must then re-add it to the authenticator)")
    if os.path.exists(STATE):
        load_state()  # refuse a damaged state before touching the key, so the owner's authenticator keeps working
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    # A new key starts a new code history and cancels any request opened under the old key. The key goes first: if
    # resetting the state then fails, the old marker only refuses the new key's codes for a few steps, while the other
    # order could leave the old key with a reset marker and accept its spent codes again.
    write_private(KEY, secret + "\n")
    write_private(STATE, json.dumps({"last_step": -1}))
    label = urllib.parse.quote(os.environ.get("APPROVAL_LABEL", "agent-comms"))
    print("Add this to the owner's authenticator (show it to the owner only, never send it through another agent):")
    print(f"otpauth://totp/{label}?secret={secret}&issuer={label}&algorithm=SHA1&digits=6&period={STEP}")
    print(f"Manual entry key: {secret}")


def request(text):
    text = " ".join(text.split())
    if not text:
        sys.exit("request text is empty")
    rid = secrets.token_hex(2)
    st = load_state()
    st["open"] = {"id": rid, "text": text, "t": time.time()}
    write_private(STATE, json.dumps(st))
    print(f"APPROVAL REQUEST {rid}: {text} – reply with: approve {rid} <authenticator code>")


def check(rid, code):
    try:
        secret = open(KEY).read().strip()
    except OSError:
        sys.exit("no owner-totp.key: run approve.py setup first")
    st = load_state()
    req = st.get("open")
    if not req or req["id"] != rid:
        sys.exit(f"refused: {rid} is not the open request")
    now = time.time()
    if now - req["t"] > WINDOW:
        st.pop("open", None); write_private(STATE, json.dumps(st))
        sys.exit(f"refused: request {rid} expired; open a new one")
    code = code.replace(" ", "")
    step = int(now // STEP)
    first = int(req["t"] // STEP)  # no code from a step that ended before the request opened
    match = next((c for c in (step - 1, step, step + 1) if c >= first and hmac.compare_digest(totp(secret, c), code)), None)
    if match is None:
        req["fails"] = req.get("fails", 0) + 1
        if req["fails"] >= TRIES:
            st.pop("open", None); write_private(STATE, json.dumps(st))
            sys.exit(f"refused: wrong code; {TRIES} wrong codes, request {rid} closed; open a new one")
        write_private(STATE, json.dumps(st))
        sys.exit("refused: wrong code")
    if match <= st["last_step"]:
        sys.exit("refused: this code was already used")
    st["last_step"] = match
    st.pop("open", None)
    write_private(STATE, json.dumps(st))
    print(f"APPROVED {rid}: {req['text']}")


class Locked:
    """The same lock, for approve_remote.py, which checks codes in its own process."""
    def __enter__(self):
        self.fd = locked()
        return self

    def __exit__(self, *a):
        os.close(self.fd)


def locked():
    """Serialise setup, request and check: one key per setup, and a code cannot approve twice when two checks run at once."""
    os.makedirs(D, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(D, "approval.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def main():
    a = sys.argv[1:]
    if a[:1] in (["setup"], ["request"], ["check"]):
        locked()
    if a[:1] == ["setup"] and len(a) == 1:
        setup()
    elif a[:1] == ["request"] and len(a) == 2:
        request(a[1])
    elif a[:1] == ["check"] and len(a) == 3:
        check(a[1], a[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
