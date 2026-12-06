// The owner's connector URL is https://<deployment>/mcp/<MCP_TOKEN> (vercel.json rewrites it here).
import { handleMcp } from "../lib/mcp.js";
import { authorised } from "../lib/token.js";

async function handler(request) {
  if (!authorised(request)) return new Response("Not Found", { status: 404 });
  return handleMcp(request);
}

export const GET = handler;
export const POST = handler;
export const DELETE = handler;
