// The approval page the coordinator links to: /a/<id>/<link secret>. It shows the request's exact text from this
// server (never from the agent that sent the link) and takes the owner's authenticator code.
import { forLink, approve, deny, Refused } from "../lib/core.js";

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

function page(host, body, status = 200) {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>Approve?</title><style>
:root{color-scheme:light dark;--bg:light-dark(#eef1f7,#070f26);--panel:light-dark(#fff,#0d1a3d);--ink:light-dark(#0b1f4b,#e6ebf7);--mute:light-dark(#5b6a8c,#8f9cc0);--line:light-dark(#cdd5e6,#243561)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.5 system-ui,sans-serif}
main{max-width:30rem;margin:0 auto;padding:24px 16px}h1{font-size:24px;margin:0 0 4px}.host{color:var(--mute);font-size:14px;margin:0 0 18px;overflow-wrap:anywhere}
.req{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin:0 0 18px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:18px}
label{display:block;font-weight:600;margin:0 0 6px}input{width:100%;font:600 28px/1 ui-monospace,monospace;letter-spacing:.2em;padding:12px;border:2px solid var(--line);border-radius:10px;background:var(--panel);color:var(--ink);text-align:center}
.row{display:flex;gap:10px;margin-top:14px}button{flex:1;min-height:48px;font:600 17px system-ui,sans-serif;border-radius:10px;border:0;cursor:pointer}
.yes{background:#0b1f4b;color:#fff}.no{background:transparent;color:var(--ink);border:2px solid var(--line)}:focus-visible{outline:3px solid #e0115f;outline-offset:2px}
.note{color:var(--mute);font-size:14px;margin-top:18px}.big{font-size:22px;font-weight:700}
</style></head><body><main>${body}<p class="note">Enter codes only on <b>${esc(host)}</b>, the name your authenticator entry shows.</p></main></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex", "x-frame-options": "DENY", "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'" } },
  );
}

const params = (request) => new URL(request.url).searchParams;

export async function GET(request) {
  const q = params(request), host = new URL(request.url).host;
  try {
    const r = await forLink(q.get("id"), q.get("cap"));
    const mins = Math.max(0, Math.round((Date.now() / 1000 - r.created) / 60));
    return page(host, `<h1>${esc(r.agent)} asks for your approval</h1><p class="host">${mins} min ago · its exact words:</p><div class="req">${esc(r.text)}</div>
<form method="post"><label for="code">Code from your authenticator</label><input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]{6,7}" maxlength="7" required autofocus>
<div class="row"><button class="yes" name="action" value="approve">Approve</button><button class="no" name="action" value="deny" formnovalidate>Deny</button></div></form>`);
  } catch (e) {
    if (e instanceof Refused) return page(host, `<p class="big">This request is no longer waiting.</p><p>It was decided already, it expired, or the link is wrong.</p>`, 404);
    throw e;
  }
}

export async function POST(request) {
  const q = params(request), host = new URL(request.url).host;
  const form = new URLSearchParams(await request.text());
  try {
    const r = await forLink(q.get("id"), q.get("cap"));
    if (form.get("action") === "deny") {
      await deny(r.id);
      return page(host, `<p class="big">Denied.</p><p>${esc(r.agent)} will not do it.</p>`);
    }
    await approve(r.id, form.get("code"));
    return page(host, `<p class="big">Approved.</p><p>${esc(r.agent)} can go ahead with exactly this:</p><div class="req">${esc(r.text)}</div>`);
  } catch (e) {
    if (!(e instanceof Refused)) throw e;
    const again = /wrong code|already used/.test(e.message) && !/denied/.test(e.message);
    return page(host, `<p class="big">Not approved.</p><p>${esc(e.message)}.</p>${again ? `<p><a href="">Try again</a> with the next code.</p>` : ""}`, 400);
  }
}
