// Passkey setup, opened by the owner at /setup/<SETUP_TOKEN>. The first passkey needs only the token; adding more
// also needs a passkey you already have.
import { authorised, site } from "../lib/token.js";
import { passkeys, registrationOptions, finishRegistration, Refused } from "../lib/core.js";
import { page } from "../lib/page.js";

const script = `const btn=document.getElementById('add');
btn.onclick=async()=>{btn.disabled=true;say('');try{
  const o=await post(location.pathname,{step:'options'});if(!o.ok)throw new Error(o.error);
  const pk=o.publicKey;let existing;
  if(o.needsExisting){say('First confirm with a passkey you already have.');
    existing=asAssertion(await navigator.credentials.get({publicKey:{challenge:u2b(pk.challenge),rpId:pk.rp.id,userVerification:'required',timeout:120000}}));}
  const c=await navigator.credentials.create({publicKey:{...pk,challenge:u2b(pk.challenge),user:{...pk.user,id:u2b(pk.user.id)},excludeCredentials:pk.excludeCredentials.map(x=>({...x,id:u2b(x.id)}))}});
  const r=await post(location.pathname,{step:'register',credential:{clientDataJSON:b2u(c.response.clientDataJSON),attestationObject:b2u(c.response.attestationObject)},existing});
  if(!r.ok)throw new Error(r.error);say('Passkey saved. You have '+r.count+'. You can close this page.');
}catch(e){say(e.name==='NotAllowedError'?'Cancelled.':e.message,true);btn.disabled=false}};`;

export async function GET(request) {
  if (!authorised(request)) return new Response("Not Found", { status: 404 });
  const n = (await passkeys()).length;
  const host = site(request).rpId;
  return page({
    title: "Approver passkey",
    host,
    body: `<h1>Approver passkey</h1><p class="sub">${n ? `You have ${n} passkey${n > 1 ? "s" : ""}. Add another only for a device your passkey provider does not sync to.` : "Create the passkey you will approve agents' requests with. It syncs to your other devices through your passkey provider, such as iCloud Keychain or Google Password Manager."}</p>
<div class="row"><button class="yes" id="add">${n ? "Add another passkey" : "Create passkey"}</button></div><p id="msg" class="msg" role="status"></p>`,
    script,
  });
}

export async function POST(request) {
  if (!authorised(request)) return new Response("Not Found", { status: 404 });
  const ctx = site(request);
  try {
    const b = await request.json();
    if (b.step === "options") return Response.json(await registrationOptions(ctx.rpId));
    if (b.step === "register") return Response.json({ count: await finishRegistration(b.credential || {}, ctx, b.existing) });
    throw new Refused("unknown step");
  } catch (e) {
    if (e instanceof Refused || e instanceof SyntaxError) return Response.json({ error: e.message }, { status: 400 });
    throw e;
  }
}
