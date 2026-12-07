// One-time setup page, opened by the owner at /setup/<MCP_TOKEN>: creates the authenticator secret and shows it once.
// GET only shows a button, so a link preview cannot use up the one showing; POST creates and shows the secret.
import { authorised } from "../lib/token.js";
import { createOwnerSecret, ownerSecret } from "../lib/core.js";

const page = (body) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>agent-comms approver</title><style>body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem}code{word-break:break-all}button,a.btn{font:inherit;padding:.6rem 1rem}</style></head><body><h1>agent-comms approver</h1>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" } },
  );

export async function GET(request) {
  if (!authorised(request)) return new Response("Not Found", { status: 404 });
  if (await ownerSecret()) return page("<p>Already set up. The authenticator secret is never shown again. To replace it, delete the <code>owner_totp</code> key in the project's Redis database, then open this page again.</p>");
  return page(`<p>This creates the code your authenticator will show for approvals. It is shown once.</p><form method="post"><button>Create my authenticator entry</button></form>`);
}

export async function POST(request) {
  if (!authorised(request)) return new Response("Not Found", { status: 404 });
  const secret = await createOwnerSecret();
  if (!secret) return page("<p>Already set up. Nothing was changed.</p>");
  const label = encodeURIComponent(`approver ${new URL(request.url).host}`); // the entry names the real site
  const link = `otpauth://totp/${label}?secret=${secret}&issuer=${label}&algorithm=SHA1&digits=6&period=30`;
  return page(
    `<p>Tap to add it to your authenticator:</p><p><a class="btn" href="${link}">Add to authenticator</a></p><p>Or enter this setup key by hand (time-based, 6 digits):</p><p><code>${secret}</code></p><p>Then close this page. It will not be shown again.</p>`,
  );
}
