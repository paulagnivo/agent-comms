// The approval page: /a/<id>#<key>. The key never reaches the server (browsers do not send the #fragment), so only
// whoever holds the link can read the request. The page shows B's exact words and asks the owner's passkey to sign
// a challenge built from them; B checks that signature itself.
import { page } from "../lib/page.js";

const script = `const id=new URL(location.href).searchParams.get('id')||location.pathname.split('/').pop(),key=location.hash.slice(1);
const yes=document.getElementById('yes'),no=document.getElementById('no'),act=document.getElementById('act');
const done=t=>{act.remove();say(t)};let p;
(async()=>{try{
  if(!/^[0-9a-f]{32}$/.test(id)||!/^[A-Za-z0-9_-]{43}$/.test(key))throw new Error('This link is incomplete. Ask for it again.');
  const r=await fetch('/api/request?id='+id);if(r.status===404)throw new Error('This request is no longer waiting: it expired, or the link is wrong.');
  const j=await r.json();if(!r.ok)throw new Error(j.error);
  p=await openBox(u2b(key),j.box);
  document.getElementById('who').textContent=p.agent+' asks for your approval';
  document.getElementById('when').textContent=Math.max(0,Math.round((Date.now()/1000-p.t)/60))+' min ago · its exact words:';
  document.getElementById('text').textContent=p.text;document.getElementById('text').hidden=false;act.hidden=false;
}catch(e){document.getElementById('who').textContent='Approve?';say(e.message,true)}})();
yes.onclick=async()=>{yes.disabled=no.disabled=true;say('');try{
  const ch=await sha(['agent-comms-approval-v2',p.agent,hex(await sha(p.text)),p.nonce].join('\\n'));
  const c=await navigator.credentials.get({publicKey:{challenge:ch,rpId:location.hostname,userVerification:'required',timeout:120000,
    allowCredentials:(p.creds||[]).map(x=>({type:'public-key',id:u2b(x)}))}});
  const r=await post('/api/answer?id='+id,{decision:'approved',assertion:{id:c.id,clientDataJSON:b2u(c.response.clientDataJSON),authenticatorData:b2u(c.response.authenticatorData),signature:b2u(c.response.signature)}});
  if(!r.ok)throw new Error(r.error);done('Approved. '+p.agent+' can go ahead with exactly this.');
}catch(e){say(e.name==='NotAllowedError'?'Cancelled. Nothing was approved.':e.message,true);yes.disabled=no.disabled=false}};
no.onclick=async()=>{yes.disabled=no.disabled=true;const r=await post('/api/answer?id='+id,{decision:'denied'});
  r.ok?done('Denied. '+p.agent+' will not do it.'):(say(r.error,true),yes.disabled=no.disabled=false)};`;

export function GET(request) {
  return page({
    title: "Approve?",
    host: new URL(request.url).hostname,
    body: `<h1 id="who">Loading…</h1><p class="sub" id="when"></p><div class="req" id="text" hidden></div>
<div class="row" id="act" hidden><button class="yes" id="yes">Approve with passkey</button><button class="no" id="no">Deny</button></div><p id="msg" class="msg" role="status"></p>`,
    script,
  });
}
