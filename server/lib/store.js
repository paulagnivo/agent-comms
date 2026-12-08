// Storage: Upstash Redis over its REST API (KV_REST_API_URL / KV_REST_API_TOKEN, set by the Vercel Marketplace
// integration). Without them, an in-memory map, for local tests only.
const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

const mem = new Map(); // key -> {v, exp}
function memGet(k) {
  const e = mem.get(k);
  if (!e) return null;
  if (e.exp && e.exp < Date.now()) { mem.delete(k); return null; }
  return e.v;
}

async function redis(cmd) {
  const r = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: JSON.stringify(cmd) });
  if (!r.ok) throw new Error(`store error ${r.status}`);
  return (await r.json()).result;
}

/** Several commands as one Redis transaction (Upstash's /multi-exec): all of them run, with nothing in between. */
async function atomic(cmds) {
  const r = await fetch(`${url}/multi-exec`, { method: "POST", headers: { Authorization: `Bearer ${token}` }, body: JSON.stringify(cmds) });
  if (!r.ok) throw new Error(`store error ${r.status}`);
  return (await r.json()).map((x) => { if (x.error) throw new Error(`store error: ${x.error}`); return x.result; });
}

export const usingMemory = !url || !token;
if (usingMemory && process.env.VERCEL) throw new Error("KV_REST_API_URL and KV_REST_API_TOKEN must be set");

/** Set key to a JSON value for ttl seconds. With nx, only if the key is absent; returns true if it was set. */
export async function put(key, value, ttl, { nx = false } = {}) {
  const v = JSON.stringify(value);
  if (usingMemory) {
    if (nx && memGet(key) !== null) return false;
    mem.set(key, { v, exp: Date.now() + ttl * 1000 });
    return true;
  }
  const cmd = ["SET", key, v, "EX", String(ttl)];
  if (nx) cmd.push("NX");
  return (await redis(cmd)) === "OK";
}

export async function get(key) {
  const v = usingMemory ? memGet(key) : await redis(["GET", key]);
  return v == null ? null : JSON.parse(v);
}

export async function incr(key, ttl) {
  if (usingMemory) {
    const n = (Number(memGet(key)) || 0) + 1;
    mem.set(key, { v: String(n), exp: Date.now() + ttl * 1000 });
    return n;
  }
  const [n] = await atomic([["INCR", key], ["EXPIRE", key, String(ttl)]]);
  return n;
}

/** Append a JSON value to the list at key, atomically, keeping at most max entries. Returns the list's length after
 *  the append, which is above max if the value was not kept. */
export async function push(key, value, ttl, max) {
  const v = JSON.stringify(value);
  if (usingMemory) {
    const list = memGet(key) || [];
    list.push(v);
    mem.set(key, { v: list.slice(0, max), exp: Date.now() + ttl * 1000 });
    return list.length;
  }
  // one transaction: a reader never sees more than max entries, and the list never lives without its expiry
  const [n] = await atomic([["RPUSH", key, v], ["LTRIM", key, "0", String(max - 1)], ["EXPIRE", key, String(ttl)]]);
  return n;
}

export async function list(key) {
  const l = usingMemory ? memGet(key) || [] : await redis(["LRANGE", key, "0", "-1"]);
  return l.map((v) => JSON.parse(v));
}

export async function del(key) {
  if (usingMemory) mem.delete(key);
  else await redis(["DEL", key]);
}
