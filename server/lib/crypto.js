// Small crypto helpers: HMAC signatures shared with each agent.
import { createHmac, createHash, randomBytes, timingSafeEqual } from "node:crypto";

export const hmacHex = (key, msg) => createHmac("sha256", Buffer.from(key, "hex")).update(msg).digest("hex");
export const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");
export const randomId = () => randomBytes(8).toString("hex");

export function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || !/^[0-9a-f]*$/.test(a + b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

// The decision B checks. B recomputes text_sha256 from its own copy of the request, so a changed text never verifies.
export function decisionMessage(d) {
  return ["agent-comms-approval-v1", d.id, d.agent, d.text_sha256, d.decision, String(d.decided_at)].join("\n");
}
