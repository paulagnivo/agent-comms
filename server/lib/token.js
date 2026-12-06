// The owner's MCP_TOKEN guards the connector URL and the setup page. At least 20 characters: a phone's generated
// password (such as Apple's xxxxxx-xxxxxx-xxxxxx) is enough.
import { createHash, timingSafeEqual } from "node:crypto";

const h = (s) => createHash("sha256").update(String(s)).digest();

export function authorised(request) {
  const want = process.env.MCP_TOKEN || "";
  const got = new URL(request.url).searchParams.get("token") || "";
  return want.length >= 20 && timingSafeEqual(h(want), h(got));
}
