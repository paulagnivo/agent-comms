// End-to-end test: the dev server with in-memory storage, B's real Python client, and a simulated passkey that signs
// exactly as Safari's WebAuthn does (ES256, user verified), so registration and approval run the real checks.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

process.env.SETUP_TOKEN = "abcdef-ghijkl-mnopqr";
delete process.env.KV_REST_API_URL;
delete process.env.RP_ID;
const dir = mkdtempSync(join(tmpdir(), "approver-"));
const B = new URL("../skills/agent-comms/scripts/approve_remote.py", import.meta.url).pathname;
const { serve } = await import("./dev.mjs");
const server = await serve();
const base = `http://localhost:${server.address().port}`;
const setupUrl = `${base}/setup/${process.env.SETUP_TOKEN}`;

const b = (...args) =>
  new Promise((ok) => {
    const p = spawn("python3", ["-B", B, ...args], { env: { ...process.env, COMMS_DIR: dir } });
    let stdout = "", stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.on("close", (status) => ok({ status, stdout, stderr }));
  });
const postJson = async (url, body) => { const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }); return { status: r.status, ...(await r.json()) }; };

// ---- a simulated passkey ----
const sha = (b) => createHash("sha256").update(b).digest();
const u64 = (b) => Buffer.from(b).toString("base64url");
function cborEnc(v) {
  const head = (major, n) => (n < 24 ? Buffer.from([(major << 5) | n]) : n < 256 ? Buffer.from([(major << 5) | 24, n]) : Buffer.from([(major << 5) | 25, n >> 8, n & 255]));
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === "string") return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cborEnc(k), cborEnc(x)])]);
  throw new Error("cbor");
}
function makePasskey() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  return { id: randomBytes(16), privateKey, cose: cborEnc(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, "base64url")], [-3, Buffer.from(jwk.y, "base64url")]])) };
}
function register(pk, challenge, rpId, origin = base) {
  const cd = Buffer.from(JSON.stringify({ type: "webauthn.create", challenge, origin }));
  const len = Buffer.from([pk.id.length >> 8, pk.id.length & 255]);
  const ad = Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([0x45, 0, 0, 0, 0]), Buffer.alloc(16), len, pk.id, pk.cose]);
  return { clientDataJSON: u64(cd), attestationObject: u64(cborEnc(new Map([["fmt", "none"], ["attStmt", new Map()], ["authData", ad]]))) };
}
function assertWith(pk, challenge, { rpId = "localhost", origin = base, flags = 0x05 } = {}) {
  const cd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin }));
  const ad = Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([flags, 0, 0, 0, 0])]);
  return { id: u64(pk.id), clientDataJSON: u64(cd), authenticatorData: u64(ad), signature: u64(sign("sha256", Buffer.concat([ad, sha(cd)]), pk.privateKey)) };
}
const phone = makePasskey(), mac = makePasskey(), stranger = makePasskey();

let ok = 0;
const t = async (name, fn) => { await fn(); ok++; console.log(`ok: ${name}`); };
const newRequest = async (text) => {
  const out = (await b("request", text)).stdout;
  return { id: out.match(/APPROVAL REQUEST ([0-9a-f]{16})/)?.[1], link: out.match(/APPROVAL LINK for the owner: (\S+)/)?.[1], out };
};
const pageChallenge = async (link) => (await (await fetch(link)).text()).match(/const ch="([^"]+)"/)[1];

try {
  await t("B setup prints its AGENT_KEYS entry; requests wait for a passkey", async () => {
    const r = await b("setup", base, "helper-b");
    assert.equal(r.status, 0, r.stderr);
    process.env.AGENT_KEYS = r.stdout.trim().split("\n").pop();
    const early = await b("request", "too early");
    assert.notEqual(early.status, 0);
    assert.match(early.stderr, /no passkey yet/);
  });
  await t("setup: token required, first passkey added, a second one needs the first", async () => {
    assert.equal((await fetch(`${base}/setup/wrong-token-wrong-token`)).status, 404);
    assert.match(await (await fetch(setupUrl)).text(), /Create passkey/);
    let o = await postJson(setupUrl, { step: "options" });
    assert.equal(o.publicKey.rp.id, "localhost");
    assert.equal(o.publicKey.authenticatorSelection.userVerification, "required");
    let r = await postJson(setupUrl, { step: "register", credential: register(phone, o.publicKey.challenge, "localhost") });
    assert.equal(r.count, 1, r.error);
    o = await postJson(setupUrl, { step: "options" });
    assert.equal(o.needsExisting, true);
    r = await postJson(setupUrl, { step: "register", credential: register(stranger, o.publicKey.challenge, "localhost") });
    assert.match(r.error, /needs one you already have/);
    o = await postJson(setupUrl, { step: "options" });
    r = await postJson(setupUrl, { step: "register", credential: register(mac, o.publicKey.challenge, "localhost"), existing: assertWith(phone, o.publicKey.challenge) });
    assert.equal(r.count, 2, r.error);
  });
  let req;
  await t("B's request gets a link whose page shows the exact text, escaped", async () => {
    req = await newRequest('restart <b>web</b> & "api"');
    assert.ok(req.id && req.link, req.out);
    const html = await (await fetch(req.link)).text();
    assert.match(html, /restart &lt;b&gt;web&lt;\/b&gt; &amp; &quot;api&quot;/);
    assert.match(html, /Approve with passkey/);
    assert.equal((await fetch(req.link.replace(/[0-9a-f]{32}$/, "0".repeat(32)))).status, 404);
    assert.equal((await b("check", req.id)).status, 3);
  });
  await t("refused: unknown passkey, wrong site, wrong origin, no user verification, other text's challenge", async () => {
    const ch = await pageChallenge(req.link);
    const other = await newRequest("something else");
    const chOther = await pageChallenge(other.link);
    for (const [why, a] of [
      ["unknown passkey", assertWith(stranger, ch)],
      ["wrong site", assertWith(phone, ch, { rpId: "evil.example" })],
      ["no user verification", assertWith(phone, ch, { flags: 0x01 })],
      ["challenge for another request", assertWith(phone, chOther)],
    ]) {
      const r = await postJson(req.link, { action: "approve", assertion: a });
      assert.equal(r.status, 400, why);
    }
    assert.equal((await b("check", req.id)).status, 3);
    assert.equal((await postJson(other.link, { action: "approve", assertion: assertWith(phone, chOther, { origin: "https://evil.example" }) })).status, 400, "wrong origin");
    await postJson(other.link, { action: "deny" });
    await b("check", other.id);
  });
  await t("the owner's passkey approves; B verifies against its own text; the link is then spent", async () => {
    const a = assertWith(mac, await pageChallenge(req.link));
    const r = await postJson(req.link, { action: "approve", assertion: a });
    assert.equal(r.decision, "approved", r.error);
    const c = await b("check", req.id);
    assert.equal(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, /^APPROVED [0-9a-f]{16}: restart <b>web<\/b> & "api"/);
    assert.equal((await postJson(req.link, { action: "approve", assertion: a })).status, 400);
    assert.equal((await fetch(req.link)).status, 404);
  });
  await t("an approval does not verify for different text on B's side", async () => {
    const x = await newRequest("rotate keys");
    const st = JSON.parse(readFileSync(join(dir, "approver-state.json"), "utf8"));
    st.open[x.id].text = "delete production";
    writeFileSync(join(dir, "approver-state.json"), JSON.stringify(st));
    assert.equal((await postJson(x.link, { action: "approve", assertion: assertWith(phone, await pageChallenge(x.link)) })).decision, "approved");
    const c = await b("check", x.id);
    assert.notEqual(c.status, 0);
    assert.match(c.stderr, /does not verify/);
  });
  await t("deny needs no passkey and B sees DENIED", async () => {
    const x = await newRequest("drop the cache");
    assert.equal((await postJson(x.link, { action: "deny" })).decision, "denied");
    assert.match((await b("check", x.id)).stdout, /^DENIED/);
  });
  await t("with an authenticator set up on B, the owner gets both ways in one message", async () => {
    const A = new URL("../skills/agent-comms/scripts/approve.py", import.meta.url).pathname;
    const run = (...a) => new Promise((ok) => { const p = spawn("python3", ["-B", A, ...a], { env: { ...process.env, COMMS_DIR: dir } }); let o = ""; p.stdout.on("data", (d) => (o += d)); p.on("close", (st) => ok({ st, o })); });
    assert.equal((await run("setup")).st, 0);
    const x = await newRequest("ship the release");
    const msg = x.out.split("FOR THE OWNER (send this to A, word for word):\n")[1];
    assert.match(msg, /^helper-b asks for your approval: ship the release\n– in this chat: reply  approve [0-9a-f]{4} <code from your authenticator>\n– or with your passkey, seeing helper-b's exact words: http\S+\/a\/[0-9a-f]{16}\/[0-9a-f]{32}\n$/);
    const chatId = msg.match(/approve ([0-9a-f]{4})/)[1];
    const code = (await new Promise((ok) => { const p = spawn("python3", ["-B", "-c", "import importlib.util,sys,time; s=importlib.util.spec_from_file_location('a',sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); print(a.totp(open(sys.argv[2]).read().strip(), int(time.time()//30)+1))", A, join(dir, "owner-totp.key")]); let o = ""; p.stdout.on("data", (d) => (o += d)); p.on("close", () => ok(o.trim())); }));
    assert.match((await run("check", chatId, code)).o, /^APPROVED [0-9a-f]{4}: ship the release/);
  });
  await t("five failed attempts deny the request", async () => {
    const x = await newRequest("guarded");
    const ch = await pageChallenge(x.link);
    for (let i = 0; i < 5; i++) await postJson(x.link, { action: "approve", assertion: assertWith(stranger, ch) });
    assert.equal((await b("check", x.id)).status, 1);
  });
  console.log(`server test passed: ${ok} checks`);
} finally {
  server.close();
}
