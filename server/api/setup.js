// Passkey setup: /setup. It makes a passkey for this site and shows its public key as a code, which the owner gives
// straight to their agent. Nothing is stored here: each agent keeps the public keys it trusts.
import { page } from "../lib/page.js";

const script = `const btn=document.getElementById('add'),out=document.getElementById('out'),code=document.getElementById('code'),copy=document.getElementById('copy');
btn.onclick=async()=>{btn.disabled=true;say('');try{
  const c=await navigator.credentials.create({publicKey:{challenge:crypto.getRandomValues(new Uint8Array(32)),
    rp:{id:location.hostname,name:'agent-comms approver'},user:{id:crypto.getRandomValues(new Uint8Array(16)),name:'agent-comms approver',displayName:'agent-comms approver'},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],authenticatorSelection:{residentKey:'required',userVerification:'required'},attestation:'none',timeout:120000}});
  if(!c.response.getPublicKey)throw new Error('This browser cannot show the passkey\\'s public key. Try Safari or Chrome.');
  code.textContent='acpk1.'+b2u(c.rawId)+'.'+c.response.getPublicKeyAlgorithm()+'.'+b2u(c.response.getPublicKey());
  out.hidden=false;btn.hidden=true;say('Passkey created.');
}catch(e){say(e.name==='NotAllowedError'?'Cancelled.':e.message,true);btn.disabled=false}};
copy.onclick=async()=>{try{await navigator.clipboard.writeText(code.textContent);say('Copied.')}catch{say('Could not copy: select the code above and copy it yourself.',true)}};`;

export function GET(request) {
  return page({
    title: "Approver passkey",
    host: new URL(request.url).hostname,
    body: `<h1>Approver passkey</h1><p class="sub">Create the passkey you will approve your agents' requests with. It syncs to your other devices through your passkey provider, such as iCloud Keychain or Google Password Manager.</p>
<div class="row"><button class="yes" id="add">Create passkey</button></div>
<div id="out" hidden><p>Give this code straight to your agent (it runs <code>approve_remote.py add-passkey</code>), never through another agent. Keep a copy in your notes: the same code works for all your agents that use this relay. A passkey belongs to this site name: for a relay at another address, create a passkey there.</p>
<div class="req" id="code" style="font:13px ui-monospace,monospace"></div><div class="row"><button class="no" id="copy">Copy code</button></div></div>
<p id="msg" class="msg" role="status"></p>`,
    script,
  });
}
