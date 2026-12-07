// The shell of the owner's pages: one calm column, a nonce for the one inline script, nothing loaded from elsewhere.
import { randomBytes } from "node:crypto";

export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// base64url helpers, JSON posting, SHA-256 and opening B's sealed box, shared by the pages' scripts. The box is
// HMAC-SHA256 in counter mode with an HMAC-SHA256 tag, as approve_remote.py seals it.
export const clientLib = `const b2u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const u2b=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const post=async(url,body)=>{try{const r=await fetch(url,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  let j={};try{j=await r.json()}catch{}return {...j,ok:r.ok,error:j.error||(r.ok?'':'The relay answered '+r.status+'. Try again.')}}catch{return {ok:false,error:'No connection to the relay. Try again.'}}};
const say=(t,bad)=>{const m=document.getElementById('msg');m.textContent=t;m.className=bad?'msg bad':'msg'};
const te=new TextEncoder(),S=crypto.subtle;
const sha=async b=>new Uint8Array(await S.digest('SHA-256',typeof b==='string'?te.encode(b):b));
const hex=b=>[...b].map(x=>x.toString(16).padStart(2,'0')).join('');
const mac=async(k,d)=>new Uint8Array(await S.sign('HMAC',await S.importKey('raw',k,{name:'HMAC',hash:'SHA-256'},false,['sign']),d));
const cat=(...a)=>{const o=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){o.set(x,i);i+=x.length}return o};
const openBox=async(k,box)=>{const b=u2b(box),iv=b.slice(0,16),ct=b.slice(16,-32),tag=b.slice(-32);
  const ke=await mac(k,te.encode('agent-comms-box-v1 enc')),km=await mac(k,te.encode('agent-comms-box-v1 mac'));
  const want=await mac(km,cat(iv,ct));if(want.length!==tag.length||want.some((x,i)=>x!==tag[i]))throw new Error('This link is damaged.');
  const out=new Uint8Array(ct.length);for(let i=0;i*32<ct.length;i++){const ctr=new Uint8Array(4);new DataView(ctr.buffer).setUint32(0,i);
    const s=await mac(ke,cat(iv,ctr));for(let j=0;j<32&&i*32+j<ct.length;j++)out[i*32+j]=ct[i*32+j]^s[j]}
  return JSON.parse(new TextDecoder().decode(out))};
const sealBox=async(k,obj)=>{const pt=te.encode(JSON.stringify(obj)),iv=crypto.getRandomValues(new Uint8Array(16));
  const ke=await mac(k,te.encode('agent-comms-box-v1 enc')),km=await mac(k,te.encode('agent-comms-box-v1 mac'));
  const ct=new Uint8Array(pt.length);for(let i=0;i*32<pt.length;i++){const ctr=new Uint8Array(4);new DataView(ctr.buffer).setUint32(0,i);
    const s=await mac(ke,cat(iv,ctr));for(let j=0;j<32&&i*32+j<pt.length;j++)ct[i*32+j]=pt[i*32+j]^s[j]}
  return b2u(cat(iv,ct,await mac(km,cat(iv,ct))))};`;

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
input{flex:1.5;min-width:0;min-height:50px;font:600 20px ui-monospace,monospace;letter-spacing:.1em;text-align:center;border-radius:12px;border:2px solid var(--line);background:var(--panel);color:var(--ink)}form{margin:0 0 14px}label{display:block;margin:0 0 6px}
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
