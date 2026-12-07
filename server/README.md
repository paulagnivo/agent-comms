# agent-comms approver

Lets you approve an agent's action by reading its exact words and confirming with a passkey: Face ID or Touch ID on Apple devices, Google Password Manager on Android, Windows Hello, a password manager such as 1Password, or a security key. Agent B sends its request straight here, so the coordinator (A) cannot change it: A only passes you B's message with the link. The passkey signs a challenge built from the exact text, and B checks the signed decision against its own copy of the request.

```
B ──request (signed with B's key)──▶ approver ◀──open link, passkey── you
B ──message with the link──▶ A ──same message──▶ you
B ◀──decision (signed with B's key over the text's hash)── approver
```

Each request reaches you as one message with two ways to answer. You pick:

> helper-b asks for your approval: deploy v0.4.0 to main
> – in this chat: reply  approve 7f3a <code from your authenticator>
> – or with your passkey, seeing helper-b's exact words: https://your-approver.vercel.app/a/…

The in-chat way is the authenticator code of `approve.py`, checked on B. It's quick, but A relays the wording. The link is this server.

Each user deploys their own approver; there is no shared server, so nobody else holds your agents' keys or sees your requests. No dependencies, Node 20 or later, Vercel Functions plus Upstash Redis (both have free tiers).

## Deploy (once, about 10 minutes)

1. **Project.** In Vercel: Add New, Project, import this repository. Set **Root Directory** to `server` and **Framework Preset** to Other. Deploy.
2. **Storage.** In the project: Storage, Upstash for Redis (Marketplace), create a free database and connect it to the project. This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN`.
3. **Setup token.** Create a strong password with your phone's password manager (20 characters or more, letters, digits and hyphens only). In the project: Settings, Environment Variables, add `SETUP_TOKEN` with it, for Production. It guards the passkey setup page only.
4. **Agent keys.** On agent B, run `scripts/approve_remote.py setup https://<your-deployment> helper-b` (any name). It prints `{"helper-b": "<key>"}`. Add `AGENT_KEYS` with that JSON. For more agents, put all of them in one object: `{"helper-b": "...", "helper-c": "..."}`. Copy it from B's own output to Vercel yourself; never pass it through another agent.
5. **Site name.** Add `RP_ID` with your production domain, for example `your-approver.vercel.app`. Passkeys belong to this one name.
6. **Redeploy** (Deployments, the latest one, Redeploy) so the variables take effect.
7. **Passkey.** On your phone, open `https://<your-deployment>/setup/<SETUP_TOKEN>` and tap **Create passkey**. It syncs wherever your passkey provider syncs (iCloud Keychain, Google Password Manager, 1Password …). To add a passkey on a device outside that, open the page there: it asks for an existing passkey first.

Use the production domain for the agents' URL and the passkey. Vercel's deployment protection covers preview URLs only.

## Using it

- B: `scripts/approve_remote.py request "deploy v0.4.0 to main"` prints the message for you; B sends it to A. Then B waits with `scripts/approve_remote.py wait <id>`, or checks a code you reply in chat with `scripts/approve.py check`.
- You: open the link, read B's words, tap **Approve with passkey**, and confirm with your passkey. Or tap **Deny**.
- B prints `APPROVED <id>: …` and goes ahead, or `DENIED` or `EXPIRED` and stops.

## What protects what

- **A cannot change a request.** B signs it, your passkey signs a challenge built from its exact text, and B checks that the decision covers a hash of the text B itself sent.
- **A look-alike link gets nothing.** Your passkey works only on this site's name, so a fake page can't use it.
- **A leaked link approves nothing.** Approving needs your passkey, with your face, fingerprint or PIN. Five failed attempts deny the request, and each signature works once.
- **A leaked setup token adds no passkey.** After the first passkey, adding another needs one you already have.
- **What you trust instead.** You trust your Vercel and Upstash accounts: whoever controls the server could show you one text while asking you to sign another. A request waits an hour (`APPROVAL_TTL`, in seconds). A decision is kept a day and B accepts it once.

## Endpoints

| Path | Who | What |
| --- | --- | --- |
| `POST /api/request` | agents | `{agent, text, ts, nonce}`, header `x-agent-signature` = HMAC-SHA256(agent key, body) |
| `GET /api/status?id=` | agents | `pending`, `expired`, or the signed decision (never the text) |
| `/a/<id>/<link secret>` | you, from the message | the request's exact text, Approve with passkey, Deny |
| `/setup/<SETUP_TOKEN>` | you, once | creates your passkey |

## Test

`npm test` (or `node test.mjs`) runs the server in memory against B's real client and a simulated passkey that signs as Safari does. It covers setup, the link page, wrong site, origin and passkey, no user verification, tampered text, the two-way message and the lockout.
