# agent-comms approver relay

Lets you approve an agent's action by reading its exact words and confirming with a passkey (Face ID or Touch ID on Apple devices, Google Password Manager on Android, Windows Hello, 1Password, a security key) or with a code from your authenticator (Apple Passwords, Google Authenticator, any TOTP app).

The relay only passes messages along. It holds no approval keys and decides nothing, and an honest relay cannot read requests, so one relay can serve everyone. Use a shared one, or deploy your own (about 5 minutes, below).

```
B ──request, sealed with a key that travels only in the link──▶ relay
B ──message with the link──▶ A ──same message──▶ you
you ──open link: your browser opens B's words; passkey signs them, or you enter a code──▶ relay
B ◀──your answer── relay        B checks it itself
```

Each request reaches you as one message, and nothing to approve goes back through A's chat:

> helper-b asks for your approval – open the link to see its exact words and approve: https://relay.example/a/…#…

## Set up an agent (once per agent)

1. On B, from `skills/agent-comms` in this repository (where B's other `scripts/…` commands below run too): `scripts/approve_remote.py setup https://<relay> helper-b` (any name).
2. On your phone, open `https://<relay>/setup` and tap **Create passkey**. It syncs through your passkey provider (iCloud Keychain, Google Password Manager, 1Password …). The page then shows a code: copy it, and keep a copy in your notes, because the same code works for all your agents that use this relay. A passkey belongs to the relay's site name: if you move to a relay at another address, create a passkey there.
3. Give the code straight to B, never through another agent: B runs `scripts/approve_remote.py add-passkey <code>`. The code isn't secret, but if another agent passed it along, it could swap in a key of its own.
4. For codes as well (or instead): on B, `scripts/approve.py setup` prints the authenticator key; add it to your authenticator yourself. In Apple Passwords, set the entry's website to the relay's address, and Safari offers the code on the page.

## Deploy your own relay (optional, about 5 minutes)

1. **Project.** In Vercel: Add New, Project, import this repository. Set **Root Directory** to `server` and **Framework Preset** to Other. Deploy.
2. **Storage.** In the project: Storage, Upstash for Redis (Marketplace), create a free database and connect it to the project. This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN`. Redeploy.
3. Use the production domain for your agents and your passkey: a passkey belongs to one site name.

No other settings: the relay holds no approval keys. Upstash keeps only sealed requests and the answers to them, for about an hour. No dependencies, Node 20 or later.

## Using it

- B: `scripts/approve_remote.py request "deploy v0.4.0 to main"` prints the message for you; B sends it to A. Then B waits with `scripts/approve_remote.py wait <id>`, right away (up to an hour by default; give a number of seconds to stop sooner, and it exits with `PENDING` if nothing came). It keeps trying if the relay does not answer for a while.
- You: open the link, read B's words, tap **Approve with passkey** and confirm with your face, fingerprint or PIN, or enter the code and tap **Approve with code**. Or tap **Deny**.
- B prints `APPROVED <id>: …` and goes ahead, or `DENIED` or `EXPIRED` and stops. The first answer that decides counts: if you deny and then approve, B stops. After you approve, the page says your answer was sent: B checks it and goes ahead only if it verifies. A wrong code leaves the form there for another try.

## What protects what

- **A cannot change a request.** Your passkey signs a challenge built from the exact words on the page, and B checks the signature against the words it sent. If A sends you a page of its own with other words, the signature covers those words, and B refuses it. A code is not tied to the words, and A can read it: A holds the link, whose key opens the sealed code, even on the genuine page. A dishonest A could show you a page of its own, or use your code on another open request of B's while it is still valid. A code still keeps A from rewording B's request by accident; when A is not trusted, use the passkey.
- **Only you can approve.** B checks a signature with your passkey's public key, and a code with the authenticator key, both of which you gave it yourself. Codes work once, and five wrong ones (`APPROVAL_TRIES` on B) end code approval for that request.
- **A look-alike link gets nothing.** Your passkey works only on the relay's own site name.
- **An honest relay can't read requests.** B seals each one with a fresh key that sits only in the link's `#` part, which browsers never send to a server. The page itself does read it, so a dishonest operator who changed the page could too: if the relay's operator must not see your requests, deploy your own.
- **What you trust.** You trust the page the relay serves: a dishonest relay operator could change the page to show you one text and sign another, or change the setup page to show a passkey code of its own instead of yours, which B would then trust until you remove it (`FORCE=1 scripts/approve_remote.py setup …` starts B's list afresh). If that matters to you, deploy your own relay. Anyone with the link can deny a request, but so can A by not passing it on. A request waits an hour, for a passkey and for a code alike (a shorter `APPROVAL_WINDOW`, in seconds, on B limits codes), and B accepts each approval once. Each request takes codes on its own; a code that ran out before B saw it costs no try. If the relay keeps an answer, B ignores it once the hour is over.

## Endpoints

| Path | Who | What |
| --- | --- | --- |
| `POST /api/request` | agents | `{box}`: the sealed request; returns `{id}` |
| `GET /api/request?id=` | the page | the sealed request |
| `POST /api/answer?id=` | the page | `{decision: "approved", assertion}`, `{decision: "approved", sealed}` (the code, sealed with the link's key) or `{decision: "denied"}`; up to 10 per request |
| `GET /api/answer?id=` | agents | `{open, answers}`; B checks them itself |
| `/a/<id>#<key>` | you, from the message | B's exact words, Approve with passkey, Deny |
| `/setup` | you, once | creates your passkey and shows its code |

Each client address gets 60 writes (new requests and answers) and 3000 reads an hour.

## Test

From `server/`: `npm test` (or `node test.mjs`) runs the relay in memory against B's real client and a simulated passkey: setup, the sealed box, wrong site, origin and passkey, no user verification, a fake page from A, codes through the relay, deny, answer order, expiry, the answer cap, an unreachable relay and an interrupted check. `npm run test:browser` runs the real pages in Chromium with a virtual passkey, if Playwright is installed: passkey setup, opening the box, approving with a passkey and with a code, and a damaged link.
