// Approval logic. Agents (B) post requests signed with their own key. The owner opens the request's link, reads the
// exact text and approves with a passkey; the passkey signs a challenge built from that text. B fetches the decision,
// signed with its key over a hash of the text, and checks it against its own copy.
import { randomBytes } from "node:crypto";
import { hmacHex, sha256Hex, randomId, safeEqualHex, decisionMessage } from "./crypto.js";
import { b64u, verifyAssertion, verifyRegistration } from "./webauthn.js";
import * as store from "./store.js";

const env = (k, d) => process.env[k] ?? d;
const REQUEST_TTL = Number(env("APPROVAL_TTL", "3600")); // seconds a request waits for the owner
const DECISION_TTL = 86400;
const LONG = 10 * 365 * 86400;
const MAX_TEXT = 2000;
const MAX_TRIES = 5; // failed passkey attempts per request before it is denied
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
  if (!(await passkeys()).length) throw new Refused("the owner has no passkey yet: open /setup/<SETUP_TOKEN>");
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

async function decide(r, decision) {
  const key = agentKeys()[r.agent];
  if (!key) throw new Refused("agent no longer configured");
  const d = { id: r.id, agent: r.agent, text_sha256: sha256Hex(r.text), decision, decided_at: Math.floor(Date.now() / 1000) };
  d.sig = hmacHex(key, decisionMessage(d));
  if (!(await store.put(`dec:${r.id}`, d, DECISION_TTL, { nx: true }))) throw new Refused("request already decided");
  await store.del(`req:${r.id}`);
  return d;
}

/** The request behind an approval link, if the link is right and it is still pending. */
export async function forLink(id, cap) {
  const r = /^[0-9a-f]{16}$/.test(String(id)) ? await store.get(`req:${id}`) : null;
  if (!r || (await store.get(`dec:${id}`)) || !/^[0-9a-f]{32}$/.test(String(cap)) || !safeEqualHex(r.cap, String(cap))) throw new Refused("no such pending request");
  return r;
}

export async function deny(r) {
  return decide(r, "denied");
}

// ---- passkeys ----

export async function passkeys() {
  return (await store.get("passkeys")) || [];
}

/** Start adding a passkey. The first needs only the setup token; later ones also need an existing passkey's approval,
 *  so a leaked setup token cannot add a passkey of its own. */
export async function registrationOptions(rpId) {
  const challenge = b64u(randomBytes(32));
  await store.put("regchal", challenge, 300);
  const have = await passkeys();
  return {
    publicKey: {
      challenge,
      rp: { id: rpId, name: "agent-comms approver" },
      user: { id: b64u(randomBytes(16)), name: "owner", displayName: "Owner (agent-comms approver)" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      excludeCredentials: have.map((p) => ({ type: "public-key", id: p.id })),
      attestation: "none",
      timeout: 120000,
    },
    needsExisting: have.length > 0,
  };
}

export async function finishRegistration(resp, ctx, existingAssertion) {
  const challenge = await store.get("regchal");
  if (!challenge) throw new Refused("setup timed out; reload the page");
  await store.del("regchal");
  const have = await passkeys();
  if (have.length) {
    // An existing passkey must approve adding this one, over the same challenge.
    const pk = have.find((p) => p.id === existingAssertion?.id);
    try { verifyAssertion(existingAssertion || {}, pk || {}, { ...ctx, challenge }); } catch { throw new Refused("adding another passkey needs one you already have"); }
  }
  let p;
  try { p = verifyRegistration(resp, { ...ctx, challenge }); } catch (e) { throw new Refused(`passkey not added: ${e.message}`); }
  if (have.length >= 10) throw new Refused("10 passkeys already; remove one first");
  await store.put("passkeys", [...have, { ...p, added: Math.floor(Date.now() / 1000) }], LONG);
  return have.length + 1;
}

/** The challenge a passkey signs to approve r: it holds the request id, the agent and a hash of the exact text. */
export async function approvalChallenge(r) {
  const nonce = randomBytes(16).toString("hex");
  await store.put(`chal:${r.id}`, nonce, 600);
  return challengeFor(r, nonce);
}

const challengeFor = (r, nonce) =>
  b64u(Buffer.from(sha256Hex(["agent-comms-approval-v1", r.id, r.agent, sha256Hex(r.text), nonce].join("\n")), "hex"));

export async function approveWithPasskey(r, resp, ctx) {
  const nonce = await store.get(`chal:${r.id}`);
  if (!nonce) throw new Refused("this page timed out; reload it");
  const pk = (await passkeys()).find((p) => p.id === resp?.id);
  try {
    if (!pk) throw new Error("unknown passkey");
    verifyAssertion(resp, pk, { ...ctx, challenge: challengeFor(r, nonce) });
  } catch (e) {
    if ((await store.incr(`fails:${r.id}`, REQUEST_TTL)) >= MAX_TRIES) {
      await decide(r, "denied");
      throw new Refused(`${MAX_TRIES} failed attempts; request denied`);
    }
    throw new Refused(`not approved: ${e.message}`);
  }
  await store.del(`chal:${r.id}`); // a signature works once
  return decide(r, "approved");
}
