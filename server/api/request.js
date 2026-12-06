import { createRequest, Refused } from "../lib/core.js";

export async function POST(request) {
  try {
    const raw = await request.text();
    if (raw.length > 8192) throw new Refused("body too large");
    return Response.json(await createRequest(raw, request.headers.get("x-agent-signature")));
  } catch (e) {
    if (e instanceof Refused) return Response.json({ error: e.message }, { status: 400 });
    throw e;
  }
}
