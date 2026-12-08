// The relay: it keeps sealed requests and the answers to them for a while, and nothing else. It holds no keys, cannot
// read a request (its key travels only in the link's #fragment) and decides nothing: agent B checks each answer itself
// against the owner's passkey. So one relay can serve everyone.
import { randomBytes } from "node:crypto";
import * as store from "./store.js";

export const REQUEST_TTL = 3600; // seconds a request waits for the owner
const ANSWER_TTL = REQUEST_TTL + 600; // answers are no use once the request is gone; B ignores them after its hour
const MAX_BOX = 16000;
const MAX_ANSWER = 4000;
const MAX_ANSWERS = 10; // per request: the owner's own tries, and room for junk from whoever has the link
const WRITES_PER_HOUR = 60; // new requests and answers, per client address
const READS_PER_HOUR = 3000; // polls and page loads, per client address: room for several agents polling every 5 s

export class Refused extends Error {
  constructor(msg, status = 400) { super(msg); this.status = status; }
}

const isId = (id) => /^[0-9a-f]{32}$/.test(String(id));

async function limit(request, kind = "w", max = WRITES_PER_HOUR) {
  const ip = (request.headers.get("x-real-ip") || request.headers.get("x-forwarded-for") || "local").split(",")[0].trim();
  if ((await store.incr(`rate:${kind}:${ip}:${Math.floor(Date.now() / 3600000)}`, 3600)) > max) throw new Refused("too many requests; try again later", 429);
}
export const limitReads = (request) => limit(request, "r", READS_PER_HOUR);

async function body(request, max) {
  const raw = await request.text();
  if (raw.length > max) throw new Refused("body too large", 413);
  try { return JSON.parse(raw); } catch { throw new Refused("body is not JSON"); }
}

/** POST /api/request {box}: keep a sealed request; returns {id}. */
export async function createRequest(request) {
  await limit(request);
  const b = await body(request, MAX_BOX + 100);
  if (typeof b?.box !== "string" || !/^[A-Za-z0-9_-]{64,}$/.test(b.box) || b.box.length > MAX_BOX) throw new Refused("bad box");
  const id = randomBytes(16).toString("hex");
  await store.put(`req:${id}`, { box: b.box, created: Math.floor(Date.now() / 1000) }, REQUEST_TTL);
  return { id, expires_in: REQUEST_TTL };
}

/** GET /api/request?id=: the sealed request, for the owner's page. */
export async function getRequest(id, request) {
  if (request) await limitReads(request);
  const r = isId(id) ? await store.get(`req:${id}`) : null;
  if (!r) throw new Refused("no such request: it expired, or the link is wrong", 404);
  return r;
}

/** POST /api/answer?id= {decision: "approved", assertion}, {decision: "approved", sealed} (a code, sealed with the link's key) or {decision: "denied"}: keep it for B. */
export async function addAnswer(request, id) {
  await limit(request);
  await getRequest(id);
  const b = await body(request, MAX_ANSWER);
  let a;
  if (b?.decision === "denied") a = { decision: "denied" };
  else if (b?.decision === "approved" && typeof b.sealed === "string") {
    // An authenticator code, sealed with the link's key: only B and whoever holds the link can read it.
    if (!/^[A-Za-z0-9_-]{64,400}$/.test(b.sealed)) throw new Refused("bad sealed code");
    a = { decision: "approved", sealed: b.sealed };
  } else if (b?.decision === "approved" && b.assertion && typeof b.assertion === "object") {
    const { id: cid, clientDataJSON, authenticatorData, signature } = b.assertion;
    if (![cid, clientDataJSON, authenticatorData, signature].every((v) => typeof v === "string" && /^[A-Za-z0-9_-]+$/.test(v))) throw new Refused("bad assertion");
    a = { decision: "approved", assertion: { id: cid, clientDataJSON, authenticatorData, signature } };
  } else throw new Refused("unknown decision");
  const n = await store.push(`ans:${id}`, { ...a, at: Math.floor(Date.now() / 1000) }, ANSWER_TTL, MAX_ANSWERS);
  if (n > MAX_ANSWERS) throw new Refused("this request has had too many answers", 409);
  return { stored: n };
}

/** GET /api/answer?id=: the answers so far, and whether the request is still open. B checks them itself. */
export async function getAnswers(id, request) {
  await limitReads(request);
  if (!isId(id)) throw new Refused("bad id");
  return { open: !!(await store.get(`req:${id}`)), answers: await store.list(`ans:${id}`) };
}

export const json = (fn) => async (request) => {
  try {
    return Response.json(await fn(request), { headers: { "cache-control": "no-store" } });
  } catch (e) {
    if (e instanceof Refused) return Response.json({ error: e.message }, { status: e.status, headers: { "cache-control": "no-store" } });
    throw e;
  }
};
