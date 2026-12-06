// Small crypto helpers: HMAC signatures shared with each agent, and TOTP (RFC 6238) for the owner.
import { createHmac, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const hmacHex = (key, msg) => createHmac("sha256", Buffer.from(key, "hex")).update(msg).digest("hex");
export const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
export const randomId = () => randomBytes(8).toString("hex");

export function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || !/^[0-9a-f]*$/.test(a + b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

function base32Decode(s) {
  const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) {
    const v = alpha.indexOf(c);
    if (v < 0) throw new Error("bad base32");
    bits += v.toString(2).padStart(5, "0");
  }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}

export function totp(secretB32, counter) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac("sha1", base32Decode(secretB32)).update(msg).digest();
  const o = mac[mac.length - 1] & 0x0f;
  return String((mac.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, "0");
}

// The decision B checks. B recomputes text_sha256 from its own copy of the request, so a changed text never verifies.
export function decisionMessage(d) {
  return ["agent-comms-approval-v1", d.id, d.agent, d.text_sha256, d.decision, String(d.decided_at)].join("\n");
}
