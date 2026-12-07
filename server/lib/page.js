// The shell of the owner's pages: one calm column, a nonce for the one inline script, nothing loaded from elsewhere.
import { randomBytes } from "node:crypto";

export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// base64url helpers and JSON posting, shared by the pages' scripts.
export const clientLib = `const b2u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const u2b=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const post=async(url,body)=>{const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});return {ok:r.ok,...await r.json()}};
const asAssertion=c=>({id:c.id,clientDataJSON:b2u(c.response.clientDataJSON),authenticatorData:b2u(c.response.authenticatorData),signature:b2u(c.response.signature)});
const say=(t,bad)=>{const m=document.getElementById('msg');m.textContent=t;m.className=bad?'msg bad':'msg'};`;

export function page({ title, host, body, script = "", status = 200 }) {
  const nonce = randomBytes(16).toString("base64");
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>${esc(title)}</title><style>
:root{color-scheme:light dark;--bg:light-dark(#eef1f7,#070f26);--panel:light-dark(#fff,#0d1a3d);--ink:light-dark(#0b1f4b,#e6ebf7);--mute:light-dark(#5b6a8c,#8f9cc0);--line:light-dark(#cdd5e6,#243561);--bad:light-dark(#b3261e,#ff8a80)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:17px/1.5 -apple-system,system-ui,sans-serif}
main{max-width:30rem;margin:0 auto;padding:24px 16px 40px}h1{font-size:24px;line-height:1.2;margin:0 0 4px}.sub{color:var(--mute);font-size:14px;margin:0 0 16px}
.req{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin:0 0 18px;white-space:pre-wrap;overflow-wrap:anywhere;font-size:18px}
.row{display:flex;gap:10px}button{flex:1;min-height:50px;font:600 17px -apple-system,system-ui,sans-serif;border-radius:12px;border:0;cursor:pointer}
.yes{background:#0b1f4b;color:#fff;flex:2}.no{background:transparent;color:var(--ink);border:2px solid var(--line)}button:disabled{opacity:.5}
:focus-visible{outline:3px solid #e0115f;outline-offset:2px}.msg{min-height:1.5em;margin:14px 0 0;font-weight:600}.bad{color:var(--bad)}
.note{color:var(--mute);font-size:14px;margin-top:22px}.big{font-size:22px;font-weight:700}
</style></head><body><main>${body}<p class="note">Your passkey only works on <b>${esc(host)}</b>, so a look-alike site cannot use it.</p></main>${script ? `<script nonce="${nonce}">{${clientLib}\n${script}}</script>` : ""}</body></html>`,
    {
      status,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-robots-tag": "noindex",
        "x-frame-options": "DENY",
        "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
      },
    },
  );
}
