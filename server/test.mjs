// End-to-end test: the relay with in-memory storage, B's real Python client, and a simulated passkey that signs as a
// browser's WebAuthn does (ES256, user verified). The relay holds no keys; B does every check.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, createHmac, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

for (const k of ["KV_REST_API_URL", "KV_REST_API_TOKEN", "UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN", "VERCEL"]) delete process.env[k]; // in-memory store only
const dir = mkdtempSync(join(tmpdir(), "approver-"));
const B = fileURLToPath(new URL("../skills/agent-comms/scripts/approve_remote.py", import.meta.url));
const A = fileURLToPath(new URL("../skills/agent-comms/scripts/approve.py", import.meta.url));
const { serve } = await import("./dev.mjs");
const store = await import("./lib/store.js");
const server = await serve();
const base = `http://localhost:${server.address().port}`;

const b = (...args) =>
  new Promise((ok) => {
    const p = spawn("python3", ["-B", B, ...args], { env: { ...process.env, COMMS_DIR: dir } });
    let stdout = "", stderr = "";
    p.stdout.on("data", (d) => (stdout += d));
    p.stderr.on("data", (d) => (stderr += d));
    p.on("close", (status) => ok({ status, stdout, stderr }));
  });
const postJson = async (url, body) => { const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }); return { status: r.status, ...(await r.json()) }; };

// ---- what the page does: open the box, build the challenge ----
const sha = (x) => createHash("sha256").update(x).digest();
const u64 = (x) => Buffer.from(x).toString("base64url");
const hm = (k, d) => createHmac("sha256", k).update(d).digest();
function openBox(k, box) {
  const raw = Buffer.from(box, "base64url"), iv = raw.subarray(0, 16), ct = raw.subarray(16, -32), tag = raw.subarray(-32);
  const ke = hm(k, "agent-comms-box-v1 enc"), km = hm(k, "agent-comms-box-v1 mac");
  assert.deepEqual(hm(km, Buffer.concat([iv, ct])), tag);
  const out = Buffer.alloc(ct.length);
  for (let i = 0; i * 32 < ct.length; i++) {
    const ctr = Buffer.alloc(4); ctr.writeUInt32BE(i);
    const s = hm(ke, Buffer.concat([iv, ctr]));
    for (let j = 0; j < 32 && i * 32 + j < ct.length; j++) out[i * 32 + j] = ct[i * 32 + j] ^ s[j];
  }
  return JSON.parse(out.toString("utf8"));
}
function sealBox(k, obj) {
  const iv = randomBytes(16), pt = Buffer.from(JSON.stringify(obj)), ke = hm(k, "agent-comms-box-v1 enc"), km = hm(k, "agent-comms-box-v1 mac");
  const ct = Buffer.alloc(pt.length);
  for (let i = 0; i * 32 < pt.length; i++) { const ctr = Buffer.alloc(4); ctr.writeUInt32BE(i); const s = hm(ke, Buffer.concat([iv, ctr])); for (let j = 0; j < 32 && i * 32 + j < pt.length; j++) ct[i * 32 + j] = pt[i * 32 + j] ^ s[j]; }
  return u64(Buffer.concat([iv, ct, hm(km, Buffer.concat([iv, ct]))]));
}
const challengeOf = (p) => u64(sha(["agent-comms-approval-v2", p.agent, sha(p.text).toString("hex"), p.nonce].join("\n")));
async function openLink(link) {
  const u = new URL(link), id = u.pathname.split("/").pop();
  const r = await (await fetch(`${base}/api/request?id=${id}`)).json();
  const key = Buffer.from(u.hash.slice(1), "base64url");
  return { id, key, box: r.box, p: openBox(key, r.box) };
}

// ---- a simulated passkey ----
function makePasskey() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const id = randomBytes(16);
  return { id, privateKey, code: `acpk1.${u64(id)}.-7.${u64(publicKey.export({ type: "spki", format: "der" }))}` };
}
function assertWith(pk, challenge, { rpId = "localhost", origin = base, flags = 0x05 } = {}) {
  const cd = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin }));
  const ad = Buffer.concat([sha(Buffer.from(rpId)), Buffer.from([flags, 0, 0, 0, 0])]);
  return { id: u64(pk.id), clientDataJSON: u64(cd), authenticatorData: u64(ad), signature: u64(sign("sha256", Buffer.concat([ad, sha(cd)]), pk.privateKey)) };
}
const phone = makePasskey(), stranger = makePasskey();
const approve = (id, a) => postJson(`${base}/api/answer?id=${id}`, { decision: "approved", assertion: a });

let ok = 0;
// each check starts with a fresh hourly write allowance, so the many requests here stay under the relay's limit
const t = async (name, fn) => { await store.del(`rate:w:local:${Math.floor(Date.now() / 3600000)}`); await fn(); ok++; console.log(`ok: ${name}`); };
const newRequest = async (text) => {
  const rr = await b("request", text); const out = rr.stdout + rr.stderr;
  return { id: out.match(/APPROVAL REQUEST ([0-9a-f]{32})/)?.[1], link: out.match(/APPROVAL LINK for the owner: (\S+)/)?.[1], out };
};

try {
  await t("setup page is static and makes a passkey for this site", async () => {
    const html = await (await fetch(`${base}/setup`)).text();
    assert.match(html, /Create passkey/);
    assert.match(html, /rp:\{id:location\.hostname/);
  });
  await t("B setup; requests wait for a passkey; bad codes are refused", async () => {
    assert.equal((await b("setup", base, "helper-b")).status, 0);
    assert.match((await b("request", "too early")).stderr, /no way to approve yet/);
    assert.notEqual((await b("add-passkey", "acpk1.AAAA.-7.AAAA")).status, 0);
    assert.notEqual((await b("add-passkey", phone.code.replace(/.{8}$/, "AAAAAAAA"))).status, 0, "point not on the curve");
    const r = await b("add-passkey", phone.code);
    assert.equal(r.status, 0, r.stderr);
  });
  let req;
  await t("the relay gets only a sealed box; the link's key opens B's exact words", async () => {
    req = await newRequest('restart <b>web</b> & "api"');
    assert.ok(req.id && req.link.includes("#"), req.out);
    const { box, p } = await openLink(req.link);
    assert.ok(!Buffer.from(box, "base64url").toString("latin1").includes("restart"));
    assert.equal(p.text, 'restart <b>web</b> & "api"');
    assert.equal(p.agent, "helper-b");
    assert.deepEqual(p.creds, [u64(phone.id)]);
    const html = await (await fetch(req.link.split("#")[0])).text();
    assert.match(html, /Approve with passkey/);
    assert.ok(!html.includes("restart"));
    assert.equal((await b("check", req.id)).status, 3);
  });
  await t("B ignores: unknown passkey, wrong site, wrong origin, no user verification, junk", async () => {
    const { p } = await openLink(req.link);
    const ch = challengeOf(p);
    for (const a of [assertWith(stranger, ch), assertWith(phone, ch, { rpId: "evil.example" }), assertWith(phone, ch, { origin: "https://evil.example" }), assertWith(phone, ch, { flags: 0x01 })])
      assert.equal((await approve(req.id, a)).status, 200);
    assert.equal((await approve(req.id, { id: "x", clientDataJSON: "x", authenticatorData: "x", signature: "x" })).status, 200);
    const c = await b("check", req.id);
    assert.equal(c.status, 3, c.stdout + c.stderr);
  });
  await t("a fake page from A, with other words, gets a signature that B refuses", async () => {
    const x = await newRequest("rotate keys");
    const { p } = await openLink(x.link);
    const k = randomBytes(32);
    const fake = await postJson(`${base}/api/request`, { box: sealBox(k, { ...p, text: "delete production" }) });
    const fp = openBox(k, (await (await fetch(`${base}/api/request?id=${fake.id}`)).json()).box);
    assert.equal((await approve(x.id, assertWith(phone, challengeOf(fp)))).status, 200);
    assert.equal((await b("check", x.id)).status, 3);
  });
  await t("the owner's passkey approves; B verifies against its own words; then the id is spent", async () => {
    const { p } = await openLink(req.link);
    assert.equal((await approve(req.id, assertWith(phone, challengeOf(p)))).status, 200);
    const c = await b("check", req.id);
    assert.equal(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, /^APPROVED [0-9a-f]{32}: restart <b>web<\/b> & "api"/);
    assert.match((await b("check", req.id)).stderr, /not an open request/);
  });
  await t("deny needs no passkey and B sees DENIED", async () => {
    const x = await newRequest("drop the cache");
    assert.equal((await postJson(`${base}/api/answer?id=${x.id}`, { decision: "denied" })).status, 200);
    assert.match((await b("check", x.id)).stdout, /^DENIED/);
  });
  await t("an expired request: the page link stops working, answers are refused, B sees EXPIRED", async () => {
    const x = await newRequest("expire me");
    await store.del(`req:${x.id}`); // what the hour's TTL does
    assert.equal((await fetch(`${base}/api/request?id=${x.id}`)).status, 404);
    assert.equal((await postJson(`${base}/api/answer?id=${x.id}`, { decision: "denied" })).status, 404);
    const c = await b("check", x.id);
    assert.equal(c.status, 1, c.stdout + c.stderr);
    assert.match(c.stdout, /^EXPIRED/);
  });
  await t("concurrent answers are all kept", async () => {
    const x = await newRequest("busy");
    const rs = await Promise.all([...Array(6)].map(() => postJson(`${base}/api/answer?id=${x.id}`, { decision: "approved", assertion: assertWith(stranger, "x") })));
    assert.ok(rs.every((r) => r.status === 200));
    assert.equal((await (await fetch(`${base}/api/answer?id=${x.id}`)).json()).answers.length, 6);
  });
  await t("Arabic and emoji near the length limit fit in a box", async () => {
    const r = await b("request", "نشر الإصدار ✅ ".repeat(140).slice(0, 2000));
    assert.equal(r.status, 0, r.stderr);
  });
  await t("a damaged state file is refused, not crashed on", async () => {
    const f = join(dir, "approver-state.json"), keep = readFileSync(f, "utf8");
    writeFileSync(f, JSON.stringify({ open: { x: { text: 1 } }, used: {} }));
    const r = await b("request", "anything");
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /is damaged/);
    writeFileSync(f, JSON.stringify({ open: {}, used: { ["a".repeat(32)]: { t: 0, outcome: true } } })); // a decision without a known outcome
    const c = await b("check", "a".repeat(32));
    assert.notEqual(c.status, 0);
    assert.match(c.stderr, /is damaged/);
    writeFileSync(f, keep);
  });
  await t("ten answers at most per request", async () => {
    const x = await newRequest("guarded");
    for (let i = 0; i < 10; i++) assert.equal((await postJson(`${base}/api/answer?id=${x.id}`, { decision: "approved", assertion: assertWith(stranger, "x") })).status, 200);
    assert.equal((await postJson(`${base}/api/answer?id=${x.id}`, { decision: "denied" })).status, 409);
  });
  await t("authenticator codes travel through the relay too; B checks them; wrong or reused codes fail", async () => {
    const run = (...a) => new Promise((ok) => { const p = spawn("python3", ["-B", A, ...a], { env: { ...process.env, COMMS_DIR: dir } }); let o = ""; p.stdout.on("data", (d) => (o += d)); p.on("close", (st) => ok({ st, o })); });
    assert.equal((await run("setup")).st, 0);
    const codeNow = () => new Promise((ok) => { const p = spawn("python3", ["-B", "-c", "import importlib.util,sys,time; s=importlib.util.spec_from_file_location('a',sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); print(a.totp(open(sys.argv[2]).read().strip(), int(time.time()//30)))", A, join(dir, "owner-totp.key")]); let o = ""; p.stdout.on("data", (d) => (o += d)); p.on("close", () => ok(o.trim())); });
    const x = await newRequest("ship the release");
    const msg = x.out.split("FOR THE OWNER (send this to A, word for word):\n")[1];
    assert.match(msg, /^helper-b asks for your approval – open the link to see its exact words and approve: http\S+\/a\/[0-9a-f]{32}#[A-Za-z0-9_-]{43}\n$/);
    assert.ok(!/in this chat/.test(x.out));
    const { p, key } = await openLink(x.link);
    assert.equal(p.totp, true);
    const answer = (code, k = key, id = x.id) => postJson(`${base}/api/answer?id=${id}`, { decision: "approved", sealed: sealBox(k, { code }) });
    assert.equal((await postJson(`${base}/api/answer?id=${x.id}`, { decision: "approved", code: "123456" })).status, 400, "a bare code is refused");
    const good = await codeNow();
    for (let i = 0; i < 6; i++) await answer(good === "000000" ? "111111" : "000000", randomBytes(32));
    assert.equal((await b("check", x.id)).status, 3, "codes sealed with another key cost no tries");
    assert.equal((await answer(good === "000000" ? "111111" : "000000")).status, 200);
    assert.ok(!JSON.stringify((await (await fetch(`${base}/api/answer?id=${x.id}`)).json())).includes(good), "the relay never holds the code in the clear");
    assert.equal((await b("check", x.id)).status, 3, "a wrong code approves nothing");
    assert.equal((await answer(good)).status, 200);
    const c = await b("check", x.id);
    assert.equal(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, /^APPROVED [0-9a-f]{32}: ship the release/);
    const y = await newRequest("second release");
    const yk = (await openLink(y.link)).key;
    assert.equal((await answer(good, yk, y.id)).status, 200);
    assert.equal((await b("check", y.id)).status, 3, "a used code approves nothing");
  });
  await t("five wrong codes end a request that has no passkey to fall back on", async () => {
    const d2 = mkdtempSync(join(tmpdir(), "approver2-"));
    const run = (script, ...a) => new Promise((ok) => { const p = spawn("python3", ["-B", script, ...a], { env: { ...process.env, COMMS_DIR: d2 } }); let o = "", e = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (e += d)); p.on("close", (st) => ok({ st, o, e })); });
    await run(B, "setup", base, "helper-c");
    await run(A, "setup");
    const out = (await run(B, "request", "codes only")).o;
    const id = out.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1], k = Buffer.from(out.match(/#(\S+)/)[1], "base64url");
    // wrong for sure: none of the codes approve.py could accept now or in the next minute
    const near = (await run("-c", "import importlib.util,sys,time; s=importlib.util.spec_from_file_location('a',sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); k=open(sys.argv[2]).read().strip(); n=int(time.time()//30); print(' '.join(a.totp(k, n+d) for d in range(-2, 4)))", A, join(d2, "owner-totp.key"))).o.split(/\s+/);
    assert.equal(near.filter((c) => /^\d{6}$/.test(c)).length, 6);
    const wrong = [];
    for (let v = 100000; wrong.length < 5; v++) if (!near.includes(String(v))) wrong.push(String(v));
    for (const code of wrong) await postJson(`${base}/api/answer?id=${id}`, { decision: "approved", sealed: sealBox(k, { code }) });
    const c = await run(B, "check", id);
    assert.equal(c.st, 1, c.o + c.e);
    assert.match(c.o, /^DENIED .*too many wrong codes/);
  });
  // a fresh agent with codes and a passkey, for the cases below
  const d3 = mkdtempSync(join(tmpdir(), "approver3-"));
  const r3 = (script, ...a) => new Promise((ok) => { const p = spawn("python3", ["-B", script, ...a], { env: { ...process.env, COMMS_DIR: d3 } }); let o = "", e = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (e += d)); p.on("close", (st) => ok({ st, o, e })); });
  const codeAt = async (d) => (await r3("-c", "import importlib.util,sys,time; s=importlib.util.spec_from_file_location('a',sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); print(a.totp(open(sys.argv[2]).read().strip(), int(time.time()//30)+int(sys.argv[3])))", A, join(d3, "owner-totp.key"), String(d))).o.trim();
  const req3 = async (text) => { const r = await r3(B, "request", text), o = r.o; assert.match(o, /APPROVAL REQUEST/, r.e); return { id: o.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1], k: Buffer.from(o.match(/#(\S+)/)[1], "base64url") }; };
  const code3 = (x, code) => postJson(`${base}/api/answer?id=${x.id}`, { decision: "approved", sealed: sealBox(x.k, { code }) });
  await t("setup takes only a relay's address", async () => {
    for (const u of ["https://relay.example/?source=invite", "https://relay.example/path", "http://relay.example", "ftp://x", "https://"])
      assert.notEqual((await r3(B, "setup", u, "helper-d")).st, 0, u);
    assert.equal((await r3(B, "setup", base + "/", "helper-d")).st, 0);
    assert.equal(JSON.parse(readFileSync(join(d3, "approver.json"), "utf8")).url, base);
    assert.equal((await r3(A, "setup")).st, 0);
    assert.equal((await r3(B, "add-passkey", phone.code)).st, 0);
  });
  await t("two open requests each take a code: a newer one takes nothing from an older one", async () => {
    const x = await req3("first"), y = await req3("second");
    assert.equal((await code3(x, await codeAt(0))).status, 200);
    const c = await r3(B, "check", x.id);
    assert.equal(c.st, 0, c.o + c.e);
    assert.equal((await code3(y, await codeAt(1))).status, 200);
    const d = await r3(B, "check", y.id);
    assert.equal(d.st, 0, d.o + d.e);
  });
  await t("the first answer that decides counts: a denial before an approval denies", async () => {
    const x = await req3("ordered");
    assert.equal((await postJson(`${base}/api/answer?id=${x.id}`, { decision: "denied" })).status, 200);
    const p = openBox(x.k, (await (await fetch(`${base}/api/request?id=${x.id}`)).json()).box);
    assert.equal((await approve(x.id, assertWith(phone, challengeOf(p)))).status, 200);
    assert.match((await r3(B, "check", x.id)).o, /^DENIED/);
  });
  await t("a code that ran out before B saw it costs no try; a check that stopped after using a code approves on the next try", async () => {
    const x = await req3("slow");
    const f = join(d3, "approver-state.json"), st = JSON.parse(readFileSync(f, "utf8"));
    st.open[x.id].t -= 200; writeFileSync(f, JSON.stringify(st)); // opened 200 s ago
    assert.equal((await code3(x, await codeAt(-4))).status, 200); // a real code from two minutes ago
    const c = await r3(B, "check", x.id);
    assert.equal(c.st, 3, c.o + c.e);
    assert.match(c.o, /had run out/);
    assert.equal(JSON.parse(readFileSync(f, "utf8")).open[x.id].fails, 0);
    const z = await req3("slow, waited on");
    const sz = JSON.parse(readFileSync(f, "utf8")); sz.open[z.id].t -= 200; writeFileSync(f, JSON.stringify(sz));
    assert.equal((await code3(z, await codeAt(-4))).status, 200);
    const w = await r3(B, "wait", z.id, "6");
    assert.equal(w.st, 3, w.o + w.e);
    assert.equal((w.e.match(/NOTE [0-9a-f]{32}: .*had run out/g) || []).length, 1, w.e); // wait says it once
    const y = await req3("interrupted");
    const af = join(d3, "approval.json"), ast = JSON.parse(readFileSync(af, "utf8"));
    ast.remote = { ...(ast.remote || {}), [y.id]: ast.last_step }; writeFileSync(af, JSON.stringify(ast)); // what the stopped check left
    assert.match((await r3(B, "check", y.id)).o, /^APPROVED [0-9a-f]{32}: interrupted/);
    // a relay that hands out that id again gets nothing opened: the old approval cannot count for new words
    const fake = createServer((q, s) => { s.setHeader("content-type", "application/json"); s.end(JSON.stringify({ id: y.id })); });
    await new Promise((ok) => fake.listen(0, "127.0.0.1", ok));
    const cf = join(d3, "approver.json"), conf = readFileSync(cf, "utf8");
    writeFileSync(cf, JSON.stringify({ ...JSON.parse(conf), url: `http://127.0.0.1:${fake.address().port}` }));
    const again = await r3(B, "request", "something else");
    writeFileSync(cf, conf); fake.close();
    assert.notEqual(again.st, 0);
    assert.match(again.e, /already used here/);
  });
  await t("a relay that cannot be reached is not a denial: check exits 2, wait keeps trying until its deadline", async () => {
    const x = await req3("offline");
    const cf = join(d3, "approver.json"), conf = readFileSync(cf, "utf8");
    writeFileSync(cf, JSON.stringify({ ...JSON.parse(conf), url: "http://127.0.0.1:9" }));
    assert.equal((await r3(B, "check", x.id)).st, 2);
    const w = await r3(B, "wait", x.id, "1");
    assert.equal(w.st, 3, w.o + w.e);
    writeFileSync(cf, conf);
  });
  await t("a request too long for the relay is refused before anything is sent", async () => {
    const big = `acpk1.${u64(randomBytes(1023))}.-7.${phone.code.split(".")[3]}`;
    for (let i = 0; i < 3; i++) assert.equal((await r3(B, "add-passkey", big.replace(/^acpk1\.../, `acpk1.${"ABC"[i]}${"ABC"[i]}`))).st, 0);
    const r = await r3(B, "request", "😀".repeat(2000));
    assert.notEqual(r.st, 0);
    assert.match(r.e, /too long for the relay/);
  });
  await t("a damaged approval.json turns codes off but leaves the passkey working; a decided id says how it was decided", async () => {
    const x = await req3("passkey despite damage");
    const af = join(d3, "approval.json"), keep = readFileSync(af, "utf8");
    writeFileSync(af, "{broken");
    assert.equal((await code3(x, await codeAt(0))).status, 200);
    const c = await r3(B, "check", x.id);
    assert.equal(c.st, 3, c.o + c.e);
    assert.match(c.o, /codes are off until approval\.json is fixed/);
    const p = openBox(x.k, (await (await fetch(`${base}/api/request?id=${x.id}`)).json()).box);
    assert.equal((await approve(x.id, assertWith(phone, challengeOf(p)))).status, 200);
    assert.equal((await r3(B, "check", x.id)).st, 0);
    assert.equal(readFileSync(af, "utf8"), "{broken", "the damaged file is left for the owner to look at");
    writeFileSync(af, keep);
    assert.match((await r3(B, "check", x.id)).e, /already decided, APPROVED at /);
    // a request opened while approval.json is damaged never takes a code, even if a record for its id appears on repair
    writeFileSync(af, "{broken");
    const yr = await r3(B, "request", "opened while damaged");
    assert.match(yr.e, /codes are off for this request/);
    const y = { id: yr.o.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1], k: Buffer.from(yr.o.match(/#(\S+)/)[1], "base64url") };
    assert.equal(openBox(y.k, (await (await fetch(`${base}/api/request?id=${y.id}`)).json()).box).totp, false, "the page offers no code");
    const ast2 = JSON.parse(keep); ast2.remote = { ...(ast2.remote || {}), [y.id]: 1 }; writeFileSync(af, JSON.stringify(ast2));
    const cy = await r3(B, "check", y.id);
    assert.equal(cy.st, 3, cy.o + cy.e); // still pending: the record does not approve it
    assert.match(cy.o, /^PENDING/, cy.o + cy.e);
    writeFileSync(af, keep);
  });
  await t("codes end with APPROVAL_WINDOW (EXPIRED, not a wrong-code denial) and with a replaced authenticator key", async () => {
    const d4 = mkdtempSync(join(tmpdir(), "approver4-"));
    const r4 = (env, script, ...a) => new Promise((ok) => { const p = spawn("python3", ["-B", script, ...a], { env: { ...process.env, COMMS_DIR: d4, ...env } }); let o = "", e = ""; p.stdout.on("data", (d) => (o += d)); p.stderr.on("data", (d) => (e += d)); p.on("close", (st) => ok({ st, o, e })); });
    await r4({}, B, "setup", base, "helper-e");
    await r4({}, A, "setup");
    const o1 = (await r4({}, B, "request", "short window")).o, id1 = o1.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1];
    const f = join(d4, "approver-state.json"), st = JSON.parse(readFileSync(f, "utf8"));
    st.open[id1].t -= 120; writeFileSync(f, JSON.stringify(st));
    const c = await r4({ APPROVAL_WINDOW: "60" }, B, "check", id1);
    assert.equal(c.st, 1, c.o + c.e);
    assert.match(c.o, /^EXPIRED .*APPROVAL_WINDOW/);
    const o2 = (await r4({}, B, "request", "old key")).o, id2 = o2.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1];
    const o3 = (await r4({}, B, "request", "stopped, then key replaced")).o, id3 = o3.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1];
    await r4({ FORCE: "1" }, A, "setup");
    const af = join(d4, "approval.json"), ast = JSON.parse(readFileSync(af, "utf8"));
    ast.remote = { ...(ast.remote || {}), [id3]: 1 }; writeFileSync(af, JSON.stringify(ast)); // a record left before the key changed
    const d = await r4({}, B, "check", id2);
    assert.equal(d.st, 1, d.o + d.e);
    assert.match(d.o, /^EXPIRED .*key was replaced/);
    const d3r = await r4({}, B, "check", id3);
    assert.equal(d3r.st, 1, d3r.o + d3r.e); // the old record does not approve under the new key
    assert.match(d3r.o, /^EXPIRED .*key was replaced/);
  });
  console.log(`server test passed: ${ok} checks`);
} finally {
  server.close();
}
