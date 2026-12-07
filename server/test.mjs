// End-to-end test: the dev server with in-memory storage, B's Python client, and MCP calls as the owner's Claude makes them.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let SECRET;
delete process.env.OWNER_TOTP_SECRET;
process.env.MCP_TOKEN = "abcdef-ghijkl-mnopqr";
delete process.env.KV_REST_API_URL;
const dir = mkdtempSync(join(tmpdir(), "approver-"));
const B = new URL("../skills/agent-comms/scripts/approve_remote.py", import.meta.url).pathname;

const { serve } = await import("./dev.mjs");
const { totp } = await import("./lib/crypto.js");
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
let rpcId = 0;
async function mcp(method, params, token = process.env.MCP_TOKEN) {
  const r = await fetch(`${base}/mcp/${token}`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }) });
  return r.status === 200 ? (await r.json()) : r.status;
}
const call = async (name, args) => (await mcp("tools/call", { name, arguments: args })).result;
const code = (off = 0) => totp(SECRET, Math.floor(Date.now() / 30000) + off);
let ok = 0;
const t = async (name, fn) => { await fn(); ok++; console.log(`ok: ${name}`); };

try {
  await t("B setup prints its AGENT_KEYS entry", async () => {
    const r = await b("setup", base, "helper-b");
    assert.equal(r.status, 0, r.stderr);
    process.env.AGENT_KEYS = r.stdout.trim().split("\n").pop();
    assert.ok(JSON.parse(process.env.AGENT_KEYS)["helper-b"].match(/^[0-9a-f]{64}$/));
  });
  await t("MCP refuses a wrong token and answers initialize and tools/list", async () => {
    assert.equal(await mcp("initialize", {}, "x".repeat(40)), 404);
    const init = await mcp("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
    assert.equal(init.result.protocolVersion, "2025-06-18");
    const tools = (await mcp("tools/list", {})).result.tools.map((x) => x.name);
    assert.deepEqual(tools, ["list_requests", "approve", "deny"]);
  });
  await t("the setup page shows the owner's secret once, behind the token", async () => {
    assert.equal((await fetch(`${base}/setup/wrong-token-wrong-token`)).status, 404);
    assert.match(await (await fetch(`${base}/setup/${process.env.MCP_TOKEN}`)).text(), /<form method="post">/);
    const page = await (await fetch(`${base}/setup/${process.env.MCP_TOKEN}`, { method: "POST" })).text();
    SECRET = page.match(/otpauth:\/\/totp\/[^"]*secret=([A-Z2-7]{32})/)[1];
    assert.match(await (await fetch(`${base}/setup/${process.env.MCP_TOKEN}`, { method: "POST" })).text(), /Already set up/);
    assert.doesNotMatch(await (await fetch(`${base}/setup/${process.env.MCP_TOKEN}`)).text(), new RegExp(SECRET));
  });
  let id;
  await t("B's request reaches the owner with its exact text", async () => {
    const r = await b("request", "deploy v0.4.0 to main");
    assert.equal(r.status, 0, r.stderr);
    id = r.stdout.match(/APPROVAL REQUEST ([0-9a-f]{16})/)[1];
    const list = (await call("list_requests", {})).content[0].text;
    assert.match(list, new RegExp(`id ${id} · from helper-b`));
    assert.match(list, /<request_text>\ndeploy v0.4.0 to main\n<\/request_text>/);
    assert.equal((await b("check", id)).status, 3);
  });
  await t("a request with a bad signature is refused", async () => {
    const r = await fetch(`${base}/api/request`, { method: "POST", headers: { "x-agent-signature": "00".repeat(32) }, body: JSON.stringify({ agent: "helper-b", text: "x", ts: Math.floor(Date.now() / 1000), nonce: "ab".repeat(8) }) });
    assert.equal(r.status, 400);
  });
  await t("a wrong code is refused and the request stays pending", async () => {
    const wrong = code() === "000000" ? "111111" : "000000";
    const r = await call("approve", { id, code: wrong });
    assert.ok(r.isError && /wrong code/.test(r.content[0].text));
    assert.equal((await b("check", id)).status, 3);
  });
  let used;
  await t("the owner's code approves, and B verifies it against its own text", async () => {
    used = code();
    const r = await call("approve", { id, code: used });
    assert.ok(!r.isError, r.content[0].text);
    const c = await b("check", id);
    assert.equal(c.status, 0, c.stdout + c.stderr);
    assert.match(c.stdout, new RegExp(`^APPROVED ${id}: deploy v0.4.0 to main`));
    assert.notEqual((await b("check", id)).status, 0, "an approval was used twice");
  });
  await t("a used code cannot approve another request", async () => {
    const id2 = (await b("request", "second action")).stdout.match(/([0-9a-f]{16})/)[1];
    const r = await call("approve", { id: id2, code: used });
    assert.ok(r.isError && /already used/.test(r.content[0].text));
    assert.ok(!(await call("deny", { id: id2 })).isError);
    const c = await b("check", id2);
    assert.equal(c.status, 1);
    assert.match(c.stdout, /^DENIED/);
  });
  await t("an approval does not verify for different text", async () => {
    const id3 = (await b("request", "rotate keys")).stdout.match(/([0-9a-f]{16})/)[1];
    const st = JSON.parse(readFileSync(join(dir, "approver-state.json"), "utf8"));
    st.open[id3].text = "delete production";
    writeFileSync(join(dir, "approver-state.json"), JSON.stringify(st));
    let r = await call("approve", { id: id3, code: code(1) });
    if (r.isError) r = await call("approve", { id: id3, code: code(-1) });
    assert.ok(!r.isError, r.content[0].text);
    const c = await b("check", id3);
    assert.notEqual(c.status, 0);
    assert.match(c.stderr, /does not verify/);
  });
  await t("the approval link shows the exact text from the server and takes the code", async () => {
    const out = (await b("request", 'restart <b>web</b> & "api"')).stdout;
    const link = out.match(/APPROVAL LINK for the owner: (\S+)/)[1];
    const id5 = out.match(/APPROVAL REQUEST ([0-9a-f]{16})/)[1];
    const html = await (await fetch(link)).text();
    assert.match(html, /restart &lt;b&gt;web&lt;\/b&gt; &amp; &quot;api&quot;/);
    assert.match(html, /autocomplete="one-time-code"/);
    assert.equal((await fetch(link.replace(/[0-9a-f]{32}$/, "0".repeat(32)))).status, 404);
    const post = (fields) => fetch(link, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(fields) });
    const bad = await post({ action: "approve", code: "000000" === code() ? "111111" : "000000" });
    assert.equal(bad.status, 400);
    let good = await post({ action: "approve", code: code(1) });
    if (good.status !== 200) good = await post({ action: "approve", code: code(-1) });
    assert.match(await good.text(), /Approved\./);
    assert.match((await b("check", id5)).stdout, /^APPROVED/);
    assert.equal((await fetch(link)).status, 404);
    const id6out = (await b("request", "drop the cache")).stdout;
    const r = await fetch(id6out.match(/APPROVAL LINK for the owner: (\S+)/)[1], { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: "action=deny" });
    assert.match(await r.text(), /Denied\./);
    assert.match((await b("check", id6out.match(/APPROVAL REQUEST ([0-9a-f]{16})/)[1])).stdout, /^DENIED/);
  });
  await t("five wrong codes deny the request", async () => {
    const id4 = (await b("request", "guarded")).stdout.match(/([0-9a-f]{16})/)[1];
    for (let i = 0; i < 5; i++) await call("approve", { id: id4, code: "12345" });
    assert.equal((await b("check", id4)).status, 1);
  });
  console.log(`server test passed: ${ok} checks`);
} finally {
  server.close();
}
