// The approval page the coordinator links to: /a/<id>/<link secret>. It shows the request's exact text from this
// server, never from the agent that sent the link, and approves with the owner's passkey: Face ID or Touch ID signs a
// challenge built from that exact text.
import { forLink, deny, approvalChallenge, approveWithPasskey, Refused } from "../lib/core.js";
import { site } from "../lib/token.js";
import { page, esc } from "../lib/page.js";

const script = (challenge, rpId) => `const ch=${JSON.stringify(challenge)},rp=${JSON.stringify(rpId)};
const yes=document.getElementById('yes'),no=document.getElementById('no');
const done=(t)=>{document.getElementById('act').remove();say(t)};
yes.onclick=async()=>{yes.disabled=no.disabled=true;say('');try{
  const c=await navigator.credentials.get({publicKey:{challenge:u2b(ch),rpId:rp,userVerification:'required',timeout:120000}});
  const r=await post(location.pathname,{action:'approve',assertion:asAssertion(c)});
  if(!r.ok)throw new Error(r.error);done('Approved. The agent can go ahead with exactly this.');
}catch(e){say(e.name==='NotAllowedError'?'Cancelled. Nothing was approved.':e.message,true);yes.disabled=no.disabled=false}};
no.onclick=async()=>{yes.disabled=no.disabled=true;const r=await post(location.pathname,{action:'deny'});
  r.ok?done('Denied. The agent will not do it.'):(say(r.error,true),yes.disabled=no.disabled=false)};`;

const q = (request) => new URL(request.url).searchParams;

export async function GET(request) {
  const { rpId } = site(request);
  try {
    const r = await forLink(q(request).get("id"), q(request).get("cap"));
    const mins = Math.max(0, Math.round((Date.now() / 1000 - r.created) / 60));
    return page({
      title: "Approve?",
      host: rpId,
      body: `<h1>${esc(r.agent)} asks for your approval</h1><p class="sub">${mins} min ago · its exact words:</p><div class="req">${esc(r.text)}</div>
<div class="row" id="act"><button class="yes" id="yes">Approve with passkey</button><button class="no" id="no">Deny</button></div><p id="msg" class="msg" role="status"></p>`,
      script: script(await approvalChallenge(r), rpId),
    });
  } catch (e) {
    if (e instanceof Refused) return page({ title: "Approve?", host: rpId, body: `<p class="big">This request is no longer waiting.</p><p>It was decided already, it expired, or the link is wrong.</p>`, status: 404 });
    throw e;
  }
}

export async function POST(request) {
  try {
    const r = await forLink(q(request).get("id"), q(request).get("cap"));
    const b = await request.json();
    if (b.action === "deny") return Response.json({ decision: (await deny(r)).decision });
    if (b.action === "approve") return Response.json({ decision: (await approveWithPasskey(r, b.assertion, site(request))).decision });
    throw new Refused("unknown action");
  } catch (e) {
    if (e instanceof Refused || e instanceof SyntaxError) return Response.json({ error: e.message }, { status: 400 });
    throw e;
  }
}
