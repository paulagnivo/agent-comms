// SETUP_TOKEN guards the passkey setup page. At least 20 characters: a phone's generated password is enough.
import { createHash, timingSafeEqual } from "node:crypto";

const h = (s) => createHash("sha256").update(String(s)).digest();

export function authorised(request) {
  const want = process.env.SETUP_TOKEN || "";
  const got = new URL(request.url).searchParams.get("token") || "";
  return want.length >= 20 && timingSafeEqual(h(want), h(got));
}

/** The site passkeys belong to, and the origin pages run on. RP_ID pins it when a deployment has several domains. */
export function site(request) {
  const u = new URL(request.url);
  return { origin: u.origin, rpId: process.env.RP_ID || u.hostname };
}
