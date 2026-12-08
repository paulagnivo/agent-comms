// Browser test: the real pages in Chromium with a virtual passkey (WebAuthn over the DevTools protocol), against the
// relay in memory and B's real client. Covers what test.mjs simulates: creating the passkey on /setup, the page opening
// the sealed box, building the challenge, approving with the passkey and with a code. Needs Playwright; skips without.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

let chromium;
try {
  ({ chromium } = createRequire(import.meta.url)("playwright"));
} catch {
  console.log("browser test skipped: playwright is not installed");
  process.exit(0);
}
for (const k of ["KV_REST_API_URL", "KV_REST_API_TOKEN", "UPSTASH_REDIS_REST_URL", "UPSTASH_REDIS_REST_TOKEN", "VERCEL"]) delete process.env[k];
const dir = mkdtempSync(join(tmpdir(), "approver-browser-"));
const scripts = fileURLToPath(new URL("../skills/agent-comms/scripts/", import.meta.url));
const py = (script, ...args) =>
  new Promise((ok) => {
    const p = spawn("python3", ["-B", join(scripts, script), ...args], { env: { ...process.env, COMMS_DIR: dir } });
    let o = "", e = "";
    p.stdout.on("data", (d) => (o += d));
    p.stderr.on("data", (d) => (e += d));
    p.on("close", (s) => ok({ s, o, e }));
  });
const { serve } = await import("./dev.mjs");
const server = await serve();
const base = `http://localhost:${server.address().port}`;
const browser = await chromium.launch();
try {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 760 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const msg = async () => { await page.waitForFunction(() => document.getElementById("msg").textContent.length > 0); return page.textContent("#msg"); };

  assert.equal((await py("approve_remote.py", "setup", base, "helper-b")).s, 0);
  await page.goto(`${base}/setup`);
  await page.click("#add");
  assert.equal(await msg(), "Passkey created.");
  const add = await py("approve_remote.py", "add-passkey", await page.textContent("#code"));
  assert.equal(add.s, 0, add.e);
  console.log("ok: /setup creates a passkey and B accepts its code");

  let r = await py("approve_remote.py", "request", "deploy v0.4.0 to main");
  let link = r.o.match(/APPROVAL LINK for the owner: (\S+)/)[1];
  await page.goto(link);
  await page.waitForSelector("#act:not([hidden])");
  assert.equal(await page.textContent("#text"), "deploy v0.4.0 to main");
  assert.ok(await page.isHidden("#cf"), "no code box without an authenticator on B");
  await page.click("#yes");
  assert.match(await msg(), /^Approval sent\./);
  let c = await py("approve_remote.py", "check", r.o.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1]);
  assert.equal(c.s, 0, c.o + c.e);
  console.log("ok: the page opens B's words and the passkey approves them; B verifies");

  assert.equal((await py("approve.py", "setup")).s, 0);
  r = await py("approve_remote.py", "request", "ship the release");
  link = r.o.match(/APPROVAL LINK for the owner: (\S+)/)[1];
  const code = await new Promise((ok) => {
    const p = spawn("python3", ["-B", "-c", "import importlib.util,sys,time; s=importlib.util.spec_from_file_location('a',sys.argv[1]); a=importlib.util.module_from_spec(s); s.loader.exec_module(a); print(a.totp(open(sys.argv[2]).read().strip(), int(time.time()//30)))", join(scripts, "approve.py"), join(dir, "owner-totp.key")]);
    let o = "";
    p.stdout.on("data", (d) => (o += d));
    p.on("close", () => ok(o.trim()));
  });
  await page.goto(link);
  await page.waitForSelector("#cf:not([hidden])");
  await page.fill("#code", code);
  await page.click("#send");
  assert.match(await msg(), /^Code sent\./);
  assert.ok(await page.isVisible("#cf"), "the code form stays, for a fresh code if this one was wrong");
  c = await py("approve_remote.py", "check", r.o.match(/APPROVAL REQUEST ([0-9a-f]{32})/)[1]);
  assert.equal(c.s, 0, c.o + c.e);
  console.log("ok: the page seals the code and B accepts it");

  r = await py("approve_remote.py", "request", "a live request");
  link = r.o.match(/APPROVAL LINK for the owner: (\S+)/)[1];
  const broken = await ctx.newPage();
  await broken.goto(link.split("#")[0] + "#" + "A".repeat(43));
  await broken.waitForFunction(() => document.getElementById("msg").textContent.length > 0);
  assert.match(await broken.textContent("#msg"), /damaged/);
  assert.deepEqual(errors, []);
  console.log("ok: a link with the wrong key shows an error, and no page script failed");
  console.log("browser test passed: 4 checks");
} finally {
  await browser.close();
  server.close();
}
