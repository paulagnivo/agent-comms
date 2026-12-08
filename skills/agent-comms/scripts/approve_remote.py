#!/usr/bin/env python3
"""Owner approval through a relay (server/ in this repository), run by the agent that acts (B).
B encrypts its request with a fresh key that travels only in the link's #fragment, so the relay cannot read it. The
owner opens the link, reads B's exact words and approves either with their passkey, which signs a challenge built from
those words, or with a code from their authenticator (approve.py's secret). B checks both itself: the relay holds no
keys and decides nothing, so anyone can use a shared relay, or deploy their own.

usage:
  approve_remote.py setup URL AGENT     set the relay and this agent's name (once); prints what the owner does next
  approve_remote.py add-passkey CODE    add the code the relay's setup page showed the owner (give it straight to B)
  approve_remote.py request "TEXT"      send a request; prints its id, its link, and the message for A to give the owner
  approve_remote.py check ID            exit 0 and print APPROVED if the owner approved ID, 1 if denied or expired,
                                        2 if the relay could not be reached, 3 if pending
  approve_remote.py wait ID [SECS]      check every 5 seconds until decided or SECS (default 3600, as long as the relay
                                        keeps it) pass; exit 3 on timeout. Run it as soon as the link is sent: a code
                                        is checked when B sees it, and a code that ran out by then is not counted.

The first answer that decides counts, in the order the owner gave them: a valid passkey signature or code approves,
a denial denies. Codes: approve.py's key, each code once (shared with approve.py), APPROVAL_TRIES wrong codes per
request (default 5).

Files in COMMS_DIR, mode 600: approver.json (url, agent, passkeys), approver-state.json (open requests, used ids).
"""
import base64, fcntl, hashlib, math, hmac, json, os, re, secrets, struct, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

D = os.environ.get("COMMS_DIR", os.path.expanduser("~/.agent-comms"))
CONF = os.path.join(D, "approver.json")
STATE = os.path.join(D, "approver-state.json")
REQUEST_TTL = 3600  # the relay keeps a request this long
MAX_PASSKEYS = 10
MAX_BOX = 16000  # the relay takes a sealed request up to this many characters


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def unb64u(s):
    s = str(s)
    if not re.fullmatch(r"[A-Za-z0-9_-]*", s):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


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
    ok = isinstance(c.get("url"), str) and isinstance(c.get("agent"), str) and isinstance(c.get("passkeys", []), list) and all(
        isinstance(p, dict) and isinstance(p.get("id"), str) and isinstance(p.get("key"), dict) for p in c.get("passkeys", []))
    if not ok:
        sys.exit(f"refused: {CONF} is damaged; check it, or run setup again with FORCE=1")
    return c


def num(v):
    return type(v) in (int, float) and math.isfinite(v)


def state():
    st = load(STATE, {"open": {}, "used": {}})
    o, u = st.get("open"), st.get("used")
    ok = isinstance(o, dict) and isinstance(u, dict) and all(num(v) or (isinstance(v, dict) and num(v.get("t")) and v.get("outcome") in ("approved", "denied", "expired")) for v in u.values()) and all(
        isinstance(r, dict) and isinstance(r.get("text"), str) and isinstance(r.get("nonce"), str) and num(r.get("t"))
        and isinstance(r.get("totp", False), bool) and isinstance(r.get("kfp", ""), str) and isinstance(r.get("creds", []), list) and all(isinstance(i, str) for i in r.get("creds", []))
        and type(r.get("seen", 0)) is int and type(r.get("fails", 0)) is int and isinstance(r.get("key", ""), str) for r in o.values())
    if not ok:
        sys.exit(f"refused: {STATE} is damaged; check it, or delete it (its open requests are then forgotten)")
    return st


def site(c):
    """The origin a browser reports for the relay, and its site name: lower-case host, port only if not the default."""
    u = urllib.parse.urlsplit(c["url"])
    scheme, host, port = u.scheme.lower(), u.hostname, u.port
    default = {"https": 443, "http": 80}.get(scheme)
    return f"{scheme}://{host}" + (f":{port}" if port and port != default else ""), host


class Unreachable(Exception):
    """The relay did not answer, or answered with a passing error (busy, rate limit, server error): try again later."""


def http(method, url, body=None):
    req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        try:
            msg = json.loads(e.read()).get("error", "")
        except ValueError:
            msg = ""
        if e.code == 429 or e.code >= 500:
            raise Unreachable(f"{e.code} {msg}".strip())
        sys.exit(f"refused by the relay ({e.code}): {msg}")
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise Unreachable(str(getattr(e, "reason", e)))


# ---- the sealed box: HMAC-SHA256 in counter mode, then HMAC-SHA256 over iv and ciphertext (the page does the same) ----

def _keys(k):
    return (hmac.new(k, b"agent-comms-box-v1 enc", hashlib.sha256).digest(),
            hmac.new(k, b"agent-comms-box-v1 mac", hashlib.sha256).digest())


def _stream(ke, iv, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hmac.new(ke, iv + struct.pack(">I", i), hashlib.sha256).digest()
        i += 1
    return out[:n]


def seal(k, plain):
    ke, km = _keys(k)
    iv = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in zip(plain, _stream(ke, iv, len(plain))))
    return b64u(iv + ct + hmac.new(km, iv + ct, hashlib.sha256).digest())


def unseal(k, box):
    raw = unb64u(box)
    if len(raw) < 48:
        raise ValueError("short box")
    iv, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    ke, km = _keys(k)
    if not hmac.compare_digest(hmac.new(km, iv + ct, hashlib.sha256).digest(), tag):
        raise ValueError("box does not verify")
    return json.loads(bytes(a ^ b for a, b in zip(ct, _stream(ke, iv, len(ct)))))


def challenge(agent, text, nonce):
    """What the passkey signs: the agent, a hash of the exact text, and this request's nonce."""
    m = "\n".join(["agent-comms-approval-v2", agent, hashlib.sha256(text.encode()).hexdigest(), nonce])
    return b64u(hashlib.sha256(m.encode()).digest())


# ---- passkey public keys and signatures, standard library only ----

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def _on_curve(pt):
    x, y = pt
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def _der(buf, i, tag):
    """Read one DER item with the given tag at i; returns (content, next index)."""
    if i + 2 > len(buf) or buf[i] != tag:
        raise ValueError("bad DER")
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if k < 1 or k > 2 or i + k > len(buf):
            raise ValueError("bad DER")
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    if i + n > len(buf):
        raise ValueError("bad DER")
    return buf[i:i + n], i + n


EC_ALG = bytes.fromhex("06072a8648ce3d020106082a8648ce3d030107")  # id-ecPublicKey, prime256v1
RSA_ALG = bytes.fromhex("06092a864886f70d0101010500")  # rsaEncryption, NULL


def parse_spki(alg, spki):
    """The passkey's public key, as the setup page gave it (SubjectPublicKeyInfo). Returns a JSON-able dict."""
    body, end = _der(spki, 0, 0x30)
    if end != len(spki):
        raise ValueError("bad key")
    algid, i = _der(body, 0, 0x30)
    bits, _ = _der(body, i, 0x03)
    if not bits or bits[0] != 0:
        raise ValueError("bad key")
    key = bits[1:]
    if alg == -7 and algid == EC_ALG:
        if len(key) != 65 or key[0] != 4:
            raise ValueError("bad key")
        pt = (int.from_bytes(key[1:33], "big"), int.from_bytes(key[33:], "big"))
        if not _on_curve(pt):
            raise ValueError("bad key")
        return {"alg": -7, "x": pt[0], "y": pt[1]}
    if alg == -257 and algid == RSA_ALG:
        seq, _ = _der(key, 0, 0x30)
        n, j = _der(seq, 0, 0x02)
        e, _ = _der(seq, j, 0x02)
        n, e = int.from_bytes(n, "big"), int.from_bytes(e, "big")
        if n.bit_length() < 2048 or e < 3:
            raise ValueError("bad key")
        return {"alg": -257, "n": n, "e": e}
    raise ValueError("unsupported passkey type")


DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def verify_sig(key, data, sig):
    h = hashlib.sha256(data).digest()
    if key["alg"] == -7:
        seq, end = _der(sig, 0, 0x30)
        if end != len(sig):
            return False
        r, j = _der(seq, 0, 0x02)
        s, j = _der(seq, j, 0x02)
        if j != len(seq):
            return False
        r, s = int.from_bytes(r, "big"), int.from_bytes(s, "big")
        if not (0 < r < N and 0 < s < N):
            return False
        w = pow(s, -1, N)
        pt = _add(_mul(int.from_bytes(h, "big") * w % N, G), _mul(r * w % N, (key["x"], key["y"])))
        return pt is not None and pt[0] % N == r
    k = (key["n"].bit_length() + 7) // 8
    if len(sig) != k:
        return False
    em = pow(int.from_bytes(sig, "big"), key["e"], key["n"]).to_bytes(k, "big")
    want = b"\x00\x01" + b"\xff" * (k - 3 - len(DIGESTINFO_SHA256) - 32) + b"\x00" + DIGESTINFO_SHA256 + h
    return hmac.compare_digest(em, want)


def verify_assertion(a, c, mine):
    """True if a is a passkey signature, made on the relay's site with the owner verified, over this request."""
    origin, rp_id = site(c)
    pk = next((p for p in c.get("passkeys", []) if p["id"] == a.get("id")), None)
    if not pk:
        return False
    cd, ad, sig = unb64u(a["clientDataJSON"]), unb64u(a["authenticatorData"]), unb64u(a["signature"])
    cdj = json.loads(cd)
    if cdj.get("type") != "webauthn.get" or cdj.get("challenge") != challenge(c["agent"], mine["text"], mine["nonce"]):
        return False
    if cdj.get("origin") != origin or cdj.get("crossOrigin") is True:
        return False
    if len(ad) < 37 or ad[:32] != hashlib.sha256(rp_id.encode()).digest() or (ad[32] & 0x05) != 0x05:
        return False  # wrong site, or the passkey did not verify the owner (face, fingerprint or PIN)
    key = {k: (int(v) if k in ("x", "y", "n", "e") else v) for k, v in pk["key"].items()}
    return verify_sig(key, ad + hashlib.sha256(cd).digest(), sig)


# ---- commands ----

def setup(url, agent):
    os.makedirs(D, mode=0o700, exist_ok=True)
    u = urllib.parse.urlsplit(url)
    try:
        u.port
    except ValueError:
        u = None
    if not u or not u.hostname or u.query or u.fragment or u.username or u.password or u.path not in ("", "/") or not (
            u.scheme == "https" or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1"))):
        sys.exit("URL must be the relay's address, like https://relay.example (https, no path or query)")
    url = f"{u.scheme}://{u.netloc}"
    if not re.fullmatch(r"[A-Za-z0-9 ._-]{1,40}", agent):
        sys.exit("AGENT: 1 to 40 letters, digits, spaces, dots, dashes or underscores")
    with locked():  # a check in flight decides with the passkeys trusted when it decides, not those it started with
        if os.path.exists(CONF) and not os.environ.get("FORCE"):  # under the lock: two first setups cannot both pass
            sys.exit("approver.json already exists; FORCE=1 replaces it (its passkeys are then forgotten)")
        write_private(CONF, json.dumps({"url": url.rstrip("/"), "agent": agent, "passkeys": []}))
    print(f"Owner: open {url.rstrip('/')}/setup on your phone and tap Create passkey (or reuse the code you saved")
    print("from an earlier agent). Then give the code it shows straight to this agent, never through another agent.")
    print("This agent then runs: approve_remote.py add-passkey <code>")


def add_passkey(code):
    with locked():
        c = conf()
        try:
            tag, cid, alg, spki = code.strip().split(".")
            if tag != "acpk1":
                raise ValueError
            key = parse_spki(int(alg), unb64u(spki))
            unb64u(cid)
            if not 16 <= len(unb64u(cid)) <= 1023:
                raise ValueError
        except (ValueError, TypeError):
            sys.exit("refused: that is not a passkey code from the relay's setup page")
        have = c.setdefault("passkeys", [])
        if any(p["id"] == cid for p in have):
            print(f"That passkey is already here ({len(have)} in all).")
            return
        if len(have) >= MAX_PASSKEYS:
            sys.exit(f"refused: {MAX_PASSKEYS} passkeys already")
        have.append({"id": cid, "key": {k: (str(v) if isinstance(v, int) and k != "alg" else v) for k, v in key.items()}, "added": int(time.time())})
        write_private(CONF, json.dumps(c))
    print(f"Passkey added ({len(have)} in all). Requests from this agent can now be approved with it.")


def approve_module():
    """approve.py, loaded in this process: B checks codes here with its key, and shares its record of used codes."""
    import importlib.util
    os.environ["COMMS_DIR"] = D
    spec = importlib.util.spec_from_file_location("approve", os.path.join(os.path.dirname(os.path.abspath(__file__)), "approve.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def key_fp():
    """Which authenticator key a request was opened under: a request takes codes only from that key."""
    try:
        return hashlib.sha256(open(os.path.join(D, "owner-totp.key"), "rb").read().strip()).hexdigest()[:16]
    except OSError:
        return ""


def code_window():
    """Codes are taken while the relay keeps the request, unless the owner set a shorter APPROVAL_WINDOW."""
    try:
        return min(int(os.environ.get("APPROVAL_WINDOW", REQUEST_TTL)), REQUEST_TTL)
    except ValueError:
        return REQUEST_TTL


def request(text):
    c = conf()
    totp = os.path.exists(os.path.join(D, "owner-totp.key"))
    kfp = key_fp() if totp else ""  # the key this request is opened under, taken before anything is sent
    if not c.get("passkeys") and not totp:
        sys.exit("refused: no way to approve yet; the owner sets up a passkey (approve_remote.py setup prints how) or an authenticator (approve.py setup)")
    if not text.strip() or len(text) > 2000:
        sys.exit("refused: text must be 1 to 2000 characters")
    k, nonce = secrets.token_bytes(32), secrets.token_hex(16)
    creds = [p["id"] for p in c.get("passkeys", [])]
    codes_off = ""
    if totp:
        try:
            ap0 = approve_module()
            with ap0.Locked():  # load_state may write approval.json; never beside an approve.py under its lock
                ap0.load_state()
        except SystemExit as e:
            # damaged approval.json: a reused id cannot be checked against it, so this request never takes a code, even
            # once the file is repaired (a record there for that id would otherwise approve these words); the page offers none
            if not creds:
                sys.exit(f"refused: approval.json is damaged ({e}) and no passkey is set up; nothing was sent")
            totp, kfp, codes_off = False, "", f"codes are off for this request, approval.json is damaged ({e}); a passkey still works"
    payload = {"v": 2, "agent": c["agent"], "text": text, "nonce": nonce, "creds": creds, "totp": totp, "t": int(time.time())}
    box = seal(k, json.dumps(payload, ensure_ascii=False).encode())
    if len(box) > MAX_BOX:
        sys.exit(f"refused: too long for the relay ({len(box)} of {MAX_BOX} characters sealed); shorten the text")
    try:
        r = http("POST", c["url"] + "/api/request", json.dumps({"box": box}).encode())
    except Unreachable as e:
        sys.exit(f"refused: could not reach the relay ({e}); nothing was sent, try again")
    if not r or not re.fullmatch(r"[0-9a-f]{32}", str(r.get("id"))):
        sys.exit("refused: the relay gave no request id")
    rid = r["id"]
    ap = approve_module() if totp else None
    with locked(), (ap.Locked() if ap else _nolock()):
        st = state()
        # A relay that hands out an id again could make an old decision count for this request: refuse any id seen before.
        try:
            recorded = rid in ap.load_state().get("remote", {}) if ap else False
        except SystemExit as e:  # damaged since the request was sealed with codes on: the id cannot be checked
            sys.exit(f"refused: approval.json became damaged ({e}); nothing was opened, fix it and ask again")
        if rid in st["open"] or rid in st["used"] or recorded:
            sys.exit(f"refused: the relay gave an id already used here ({rid}); nothing was opened. Do not trust this relay.")
        st["open"][rid] = {"text": text, "nonce": nonce, "t": time.time(), "totp": totp, "kfp": kfp,
                           "creds": creds, "seen": 0, "fails": 0, "key": b64u(k)}
        st["open"] = {i: o for i, o in st["open"].items() if time.time() - o["t"] < 2 * REQUEST_TTL}
        write_private(STATE, json.dumps(st))
    if codes_off:
        print(f"NOTE {rid}: {codes_off}", file=sys.stderr)
    link = f"{c['url']}/a/{rid}#{b64u(k)}"
    print(f"APPROVAL REQUEST {rid}: {text}")
    print(f"APPROVAL LINK for the owner: {link}")
    print("FOR THE OWNER (send this to A, word for word):")
    print(f"{c['agent']} asks for your approval – open the link to see its exact words and approve: {link}")


def try_code(ap, ast, mine, code):
    """approved (the step it used), wrong, late (a real code from earlier in this request: no try spent) or used."""
    secret = open(os.path.join(D, "owner-totp.key")).read().strip()
    now = time.time()
    step, first = int(now // ap.STEP), int(mine["t"] // ap.STEP)  # no code from a step that ended before the request
    match = next((x for x in (step - 1, step, step + 1) if x >= first and hmac.compare_digest(ap.totp(secret, x), code)), None)
    if match is None:
        late = any(hmac.compare_digest(ap.totp(secret, x), code) for x in range(first, step - 1))
        return ("late", None) if late else ("wrong", None)
    if match <= ast["last_step"]:
        return "used", None
    return "approved", match


def check(rid, quiet=False, shown=None):
    c = conf()
    if not re.fullmatch(r"[0-9a-f]{32}", rid):
        sys.exit("refused: bad request id")
    with locked():
        mine = state()["open"].get(rid)
    if not mine:
        done = state()["used"].get(rid)
        if isinstance(done, dict) and done.get("outcome"):
            # an earlier check decided it; never given again, so an action is not repeated: see whether it ran
            when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(done["t"]))
            sys.exit(f"refused: {rid} is not an open request of this agent: it was already decided, {done['outcome'].upper()} at {when}")
        sys.exit(f"refused: {rid} is not an open request of this agent (already used, or never sent from here)")
    d = http("GET", c["url"] + "/api/answer?" + urllib.parse.urlencode({"id": rid})) or {"answers": [], "open": False}
    answers = d.get("answers") if isinstance(d.get("answers"), list) else []
    totp = mine.get("totp") and os.path.exists(os.path.join(D, "owner-totp.key"))
    ap = approve_module() if totp else None
    note = ""
    # Everything from here to the end is decided under both locks: no other check, here or in approve.py, can count the
    # same wrong code, use the same code, or close this request in between.
    with locked(), (ap.Locked() if ap else _nolock()):
        st = state()
        mine = st["open"].get(rid)
        if not mine:
            sys.exit(f"refused: {rid} was decided by another check meanwhile")
        c = conf()  # the passkeys trusted now: a setup since this check began has removed the others
        ast = None
        if ap:
            try:
                ast = ap.load_state()
            except SystemExit as e:
                note = f"codes are off until approval.json is fixed ({e}); a passkey still works"
        expired = not d.get("open") or time.time() - mine["t"] > REQUEST_TTL
        replaced = bool(totp) and mine.get("kfp", "") != key_fp()  # the authenticator key was replaced since
        # a check that stopped after using the code: approved, unless the key has been replaced since
        outcome = "approved" if ast and rid in ast.get("remote", {}) and not replaced else None
        window_over = time.time() - mine["t"] > code_window()
        codes_open = bool(totp) and ast is not None and not replaced and not window_over and mine.get("fails", 0) < ap.TRIES
        for n, a in enumerate(answers):  # the first answer that decides, in the order the owner gave them
            if outcome or expired:
                break
            if not isinstance(a, dict):
                continue
            if a.get("decision") == "denied":
                outcome = "denied"
            elif a.get("decision") == "approved" and "assertion" in a:
                if _safe_verify(a.get("assertion"), c, mine):
                    outcome = "approved"
            elif a.get("decision") == "approved" and "sealed" in a and codes_open and n >= mine.get("seen", 0):
                try:
                    code = str(unseal(unb64u(mine["key"]), a["sealed"]).get("code", ""))
                except (ValueError, TypeError, KeyError, AttributeError):
                    continue  # not sealed with this request's key: junk, and it costs the owner no try
                if not re.fullmatch(r"[0-9]{6}", code):
                    continue
                res, step = try_code(ap, ast, mine, code)
                mine["seen"] = n + 1
                if res == "approved":
                    # One write records both that the code is used and which request it approved, so a check that
                    # stops before finishing approves this request on the next try, and the code approves nothing else.
                    ast["last_step"] = step
                    ast["remote"] = {**{k: v for k, v in ast.get("remote", {}).items() if step - v < 2 * 86400 // ap.STEP}, rid: step}
                    ap.write_private(ap.STATE, json.dumps(ast))
                    outcome = "approved"
                elif res == "wrong":
                    mine["fails"] = mine.get("fails", 0) + 1
                    codes_open = mine["fails"] < ap.TRIES
                elif res == "late":
                    note = "a code arrived after it had run out; the owner can send a fresh one"
        if not outcome and not expired and totp and not codes_open and not _passkey_for(c, mine):
            # codes are over for this request, and its link offers no passkey to approve with
            if mine.get("fails", 0) >= ap.TRIES:
                outcome, note = "denied", "too many wrong codes"
            elif replaced:
                outcome, note = "expired", "the authenticator key was replaced since this request"
            elif window_over:
                outcome, note = "expired", "its APPROVAL_WINDOW for codes has passed"
        if not outcome and expired:
            outcome = "expired"
        if not outcome:
            write_private(STATE, json.dumps(st))
            if not quiet:
                print(f"PENDING {rid}" + (f": {note}" if note else ""))
            elif note and shown is not None and note not in shown:
                shown.add(note)  # wait: each note once, as it happens, while it keeps waiting
                print(f"NOTE {rid}: {note}", file=sys.stderr, flush=True)
            return 3
        del st["open"][rid]
        st["used"][rid] = {"t": int(time.time()), "outcome": outcome}
        st["used"] = {k: v for k, v in st["used"].items() if time.time() - (v["t"] if isinstance(v, dict) else v) < 7 * 86400}
        write_private(STATE, json.dumps(st))
    if outcome == "approved":
        print(f"APPROVED {rid}: {mine['text']}")
        return 0
    if outcome == "denied":
        print(f"DENIED {rid}: {mine['text']}" + (f" ({note})" if note else ""))
    else:
        print(f"EXPIRED {rid}: " + (note if note else "the owner did not approve in time"))
    return 1


class _nolock:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def _passkey_for(c, mine):
    """A passkey the link offers that B still trusts: the owner can still approve this request with it."""
    trusted = {p["id"] for p in c.get("passkeys", [])}
    return any(i in trusted for i in mine.get("creds", []))


def _safe_verify(a, c, mine):
    try:
        return isinstance(a, dict) and a.get("id") in mine.get("creds", []) and verify_assertion(a, c, mine)
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def wait(rid, secs):
    end = time.time() + secs
    shown = set()
    while True:
        try:
            rc = check(rid, quiet=True, shown=shown)
        except Unreachable:
            rc = 3  # the relay did not answer this time; keep trying until the deadline
        if rc != 3:
            return rc
        left = end - time.time()
        if left <= 0:
            print(f"PENDING {rid}: no decision yet")
            return 3
        time.sleep(min(5, left))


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
    elif a[:1] == ["add-passkey"] and len(a) == 2:
        add_passkey(a[1])
    elif a[:1] == ["request"] and len(a) == 2:
        request(a[1])
    elif a[:1] == ["check"] and len(a) == 2:
        try:
            sys.exit(check(a[1]))
        except Unreachable as e:
            print(f"could not reach the relay ({e}); try again", file=sys.stderr)
            sys.exit(2)
    elif a[:1] == ["wait"] and len(a) in (2, 3):
        sys.exit(wait(a[1], int(a[2]) if len(a) == 3 else REQUEST_TTL))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
