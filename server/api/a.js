// The approval page: /a/<id>#<key>. The key never reaches the server (browsers do not send the #fragment), so only
// whoever holds the link can read the request. The page shows B's exact words and asks the owner's passkey to sign
// a challenge built from them, or takes a code from the owner's authenticator; B checks either itself.
import { page } from "../lib/page.js";

const script = `const id=new URL(location.href).searchParams.get('id')||location.pathname.split('/').pop(),key=location.hash.slice(1);
const yes=document.getElementById('yes'),no=document.getElementById('no'),act=document.getElementById('act'),cf=document.getElementById('cf'),code=document.getElementById('code'),send=document.getElementById('send');
const done=t=>{act.remove();cf.remove();say(t)};const busy=v=>{yes.disabled=no.disabled=send.disabled=v};let p;
(async()=>{try{
  if(!/^[0-9a-f]{32}$/.test(id)||!/^[A-Za-z0-9_-]{43}$/.test(key))throw new Error('This link is incomplete. Ask for it again.');
  const r=await fetch('/api/request?id='+id);if(r.status===404)throw new Error('This request is no longer waiting: it expired, or the link is wrong.');
  const j=await r.json();if(!r.ok)throw new Error(j.error);
  p=await openBox(u2b(key),j.box);
  document.getElementById('who').textContent=p.agent+' asks for your approval';
  document.getElementById('when').textContent=Math.max(0,Math.round((Date.now()/1000-p.t)/60))+' min ago · its exact words:';
  document.getElementById('text').textContent=p.text;document.getElementById('text').hidden=false;act.hidden=false;
  if(!(p.creds||[]).length)yes.hidden=true;if(p.totp)cf.hidden=false;
}catch(e){document.getElementById('who').textContent='Approve?';say(e.message,true)}})();
yes.onclick=async()=>{busy(true);say('');try{
  const ch=await sha(['agent-comms-approval-v2',p.agent,hex(await sha(p.text)),p.nonce].join('\\n'));
  const c=await navigator.credentials.get({publicKey:{challenge:ch,rpId:location.hostname,userVerification:'required',timeout:120000,
    allowCredentials:(p.creds||[]).map(x=>({type:'public-key',id:u2b(x)}))}});
  const r=await post('/api/answer?id='+id,{decision:'approved',assertion:{id:c.id,clientDataJSON:b2u(c.response.clientDataJSON),authenticatorData:b2u(c.response.authenticatorData),signature:b2u(c.response.signature)}});
  if(!r.ok)throw new Error(r.error);done('Approval sent. '+p.agent+' checks your passkey\\'s signature against its own words and goes ahead only if it matches.');
}catch(e){say(e.name==='NotAllowedError'?'Cancelled. Nothing was approved.':e.message,true);busy(false)}};
no.onclick=async()=>{busy(true);const r=await post('/api/answer?id='+id,{decision:'denied'});
  r.ok?done('Denial sent. '+p.agent+' stops, unless it had already accepted an approval for this.'):(say(r.error,true),busy(false))};
cf.onsubmit=async e=>{e.preventDefault();const v=code.value.replace(/\\D/g,'');if(v.length!==6){say('The code is 6 digits.',true);return}
  busy(true);say('');const r=await post('/api/answer?id='+id,{decision:'approved',sealed:await sealBox(u2b(key),{code:v})});
  if(r.ok){code.value='';say('Code sent. '+p.agent+' checks it within seconds and goes ahead with exactly this if it is right. If nothing happens, '+p.agent+' may not be checking yet: send a fresh code later.')}else say(r.error,true);busy(false)};`;

export function GET(request) {
  return page({
    title: "Approve?",
    host: new URL(request.url).hostname,
    body: `<h1 id="who">Loading…</h1><p class="sub" id="when"></p><div class="req" id="text" hidden></div>
<form id="cf" hidden><label for="code" class="sub">Code from your authenticator</label><div class="row"><input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" placeholder="123456"><button class="yes" id="send" type="submit">Approve with code</button></div></form>
<div class="row" id="act" hidden><button class="yes" id="yes">Approve with passkey</button><button class="no" id="no">Deny</button></div><p id="msg" class="msg" role="status"></p>`,
    script,
  });
}
