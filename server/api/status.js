import { status, Refused } from "../lib/core.js";

export async function GET(request) {
  try {
    return Response.json(await status(new URL(request.url).searchParams.get("id")), { headers: { "Cache-Control": "no-store" } });
  } catch (e) {
    if (e instanceof Refused) return Response.json({ error: e.message }, { status: 400 });
    throw e;
  }
}
