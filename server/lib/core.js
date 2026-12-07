// Approval logic. Agents (B) post requests signed with their own key; the owner approves through the MCP tools with a
// code from an authenticator; B fetches the decision, signed with its key over a hash of the exact request text.
import { hmacHex, sha256Hex, randomId, safeEqualHex, totp, decisionMessage } from "./crypto.js";
import * as store from "./store.js";
import { randomBytes } from "node:crypto";

const env = (k, d) => process.env[k] ?? d;
const REQUEST_TTL = Number(env("APPROVAL_TTL", "3600")); // seconds a request waits for the owner
const DECISION_TTL = 86400;
const MAX_TEXT = 2000;
const MAX_TRIES = 5; // wrong codes per request before it is denied
const SKEW = 300; // seconds a signed agent call stays valid

export class Refused extends Error {}

function agentKeys() {
  try {
    const k = JSON.parse(env("AGENT_KEYS", "{}"));
    return k && typeof k === "object" ? k : {};
  } catch {
    return {};
  }
}

/** POST /api/request: body {agent, text, ts, nonce}, header x-agent-signature = hex HMAC-SHA256(agent key, raw body). */
export async function createRequest(raw, sig) {
  let b;
  try { b = JSON.parse(raw); } catch { throw new Refused("body is not JSON"); }
  const key = typeof b?.agent === "string" ? agentKeys()[b.agent] : undefined;
  if (!key || !safeEqualHex(hmacHex(key, raw), String(sig || "").toLowerCase())) throw new Refused("unknown agent or bad signature");
  if (typeof b.ts !== "number" || Math.abs(Date.now() / 1000 - b.ts) > SKEW) throw new Refused("stale or missing ts");
  if (typeof b.nonce !== "string" || !/^[0-9a-f]{16,64}$/.test(b.nonce)) throw new Refused("bad nonce");
  if (!(await store.put(`nonce:${b.agent}:${b.nonce}`, 1, 2 * SKEW, { nx: true }))) throw new Refused("replayed request");
  if (typeof b.text !== "string" || !b.text.trim() || b.text.length > MAX_TEXT) throw new Refused(`text must be 1 to ${MAX_TEXT} characters`);
  const id = randomId();
  const cap = randomBytes(16).toString("hex"); // the link's secret: only whoever holds the link can open the page
  await store.put(`req:${id}`, { id, agent: b.agent, text: b.text, cap, created: Math.floor(Date.now() / 1000) }, REQUEST_TTL);
  return { id, link_path: `/a/${id}/${cap}`, expires_in: REQUEST_TTL };
}

/** GET /api/status?id=: {status: pending|expired} or the signed decision. Holds no secret: the text is not returned. */
export async function status(id) {
  if (!/^[0-9a-f]{16}$/.test(String(id))) throw new Refused("bad id");
  const d = await store.get(`dec:${id}`);
  if (d) return { status: d.decision, ...d };
  return { status: (await store.get(`req:${id}`)) ? "pending" : "expired" };
}

export async function listPending() {
  const out = [];
  for (const k of await store.keys("req:")) {
    const r = await store.get(k);
    if (r && !(await store.get(`dec:${r.id}`))) out.push({ id: r.id, agent: r.agent, text: r.text, created: r.created });
  }
  return out.sort((a, b) => a.created - b.created);
}

async function decide(r, decision) {
  const key = agentKeys()[r.agent];
  if (!key) throw new Refused("agent no longer configured");
  const d = { id: r.id, agent: r.agent, text_sha256: sha256Hex(r.text), decision, decided_at: Math.floor(Date.now() / 1000) };
  d.sig = hmacHex(key, decisionMessage(d));
  if (!(await store.put(`dec:${r.id}`, d, DECISION_TTL, { nx: true }))) throw new Refused("request already decided");
  await store.del(`req:${r.id}`);
  return d;
}

async function pending(id) {
  const r = /^[0-9a-f]{16}$/.test(String(id)) ? await store.get(`req:${id}`) : null;
  if (!r || (await store.get(`dec:${id}`))) throw new Refused(`no pending request ${id}`);
  return r;
}

/** The owner's authenticator secret: OWNER_TOTP_SECRET if set, else the one the setup page created. */
export async function ownerSecret() {
  return env("OWNER_TOTP_SECRET", "") || (await store.get("owner_totp")) || "";
}

/** Create the owner's secret once. Returns it, or null if one exists already (it is never shown again). */
export async function createOwnerSecret() {
  if (env("OWNER_TOTP_SECRET", "")) return null;
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = randomBytes(20);
  let bits = "", secret = "";
  for (const x of bytes) bits += x.toString(2).padStart(8, "0");
  for (let i = 0; i < bits.length; i += 5) secret += alpha[parseInt(bits.slice(i, i + 5), 2)];
  return (await store.put("owner_totp", secret, 10 * 365 * 86400, { nx: true })) ? secret : null;
}

/** The request behind an approval link, if the link is right and it is still pending. */
export async function forLink(id, cap) {
  const r = await pending(id);
  if (!/^[0-9a-f]{32}$/.test(String(cap)) || !safeEqualHex(r.cap, String(cap))) throw new Refused(`no pending request ${id}`);
  return r;
}

export async function approve(id, code) {
  const r = await pending(id);
  const secret = await ownerSecret();
  if (!secret) throw new Refused("the owner has not set up an authenticator yet: open /setup/<MCP_TOKEN>");
  const c = String(code ?? "").replace(/\s/g, "");
  const step = Math.floor(Date.now() / 30000);
  const match = /^\d{6}$/.test(c) ? [step - 1, step, step + 1].find((s) => totp(secret, s) === c) : undefined;
  if (match === undefined) {
    if ((await store.incr(`fails:${id}`, REQUEST_TTL)) >= MAX_TRIES) {
      await decide(r, "denied");
      throw new Refused(`wrong code; ${MAX_TRIES} wrong codes, request ${id} denied`);
    }
    throw new Refused("wrong code");
  }
  if (!(await store.put(`step:${match}`, 1, 120, { nx: true }))) throw new Refused("this code was already used; wait for the next one");
  return decide(r, "approved");
}

export async function deny(id) {
  return decide(await pending(id), "denied");
}
