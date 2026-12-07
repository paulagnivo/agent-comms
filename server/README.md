# agent-comms approver relay

Lets you approve an agent's action by reading its exact words and confirming with a passkey: Face ID or Touch ID on Apple devices, Google Password Manager on Android, Windows Hello, a password manager such as 1Password, or a security key.

The relay only passes messages along. It holds no keys, it cannot read requests, and it decides nothing, so one relay can serve everyone. Use a shared one, or deploy your own (about 5 minutes, below).

```
B ──request, sealed with a key that travels only in the link──▶ relay
B ──message with the link──▶ A ──same message──▶ you
you ──open link: your browser opens B's words; tap Approve, passkey signs them──▶ relay
B ◀──your answer── relay        B checks the signature itself, against its own words
```

Each request reaches you as one message with two ways to answer. You pick:

> helper-b asks for your approval: deploy v0.4.0 to main
> – in this chat: reply  approve 7f3a <code from your authenticator>
> – or with your passkey, seeing helper-b's exact words: https://relay.example/a/…#…

The in-chat way is the authenticator code of `approve.py`, checked on B. It's quick, but A relays the wording. The link way is this relay.

## Set up an agent (once per agent)

1. On B: `scripts/approve_remote.py setup https://<relay> helper-b` (any name).
2. On your phone, open `https://<relay>/setup` and tap **Create passkey**. It syncs through your passkey provider (iCloud Keychain, Google Password Manager, 1Password …). The page then shows a code: copy it, and keep a copy in your notes, because the same code works for all your agents.
3. Give the code straight to B, never through another agent: B runs `scripts/approve_remote.py add-passkey <code>`. The code isn't secret, but if another agent passed it along, it could swap in a key of its own.

## Deploy your own relay (optional, about 5 minutes)

1. **Project.** In Vercel: Add New, Project, import this repository. Set **Root Directory** to `server` and **Framework Preset** to Other. Deploy.
2. **Storage.** In the project: Storage, Upstash for Redis (Marketplace), create a free database and connect it to the project. This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN`. Redeploy.
3. Use the production domain for your agents and your passkey: a passkey belongs to one site name.

No other settings and no secrets. No dependencies, Node 20 or later.

## Using it

- B: `scripts/approve_remote.py request "deploy v0.4.0 to main"` prints the message for you; B sends it to A. Then B waits with `scripts/approve_remote.py wait <id>`, or checks a code you reply in chat with `scripts/approve.py check`.
- You: open the link, read B's words, tap **Approve with passkey**, and confirm with your face, fingerprint or PIN. Or tap **Deny**.
- B prints `APPROVED <id>: …` and goes ahead, or `DENIED` or `EXPIRED` and stops.

## What protects what

- **A cannot change a request.** Your passkey signs a challenge built from the exact words on the page, and B checks the signature against the words it sent. If A sends you a page of its own with other words, the signature covers those words, and B refuses it.
- **Only you can approve.** B checks the signature with your passkey's public key, which you gave it yourself. Nobody else's passkey, and nothing the relay does, can make B approve.
- **A look-alike link gets nothing.** Your passkey works only on the relay's own site name.
- **The relay can't read requests.** B seals each one with a fresh key that sits only in the link's `#` part, which browsers never send to a server.
- **What you trust.** You trust the page the relay serves: a dishonest relay operator could change the page to show you one text and sign another. If that matters to you, deploy your own relay. Anyone with the link can deny a request, but so can A by not passing it on. A request waits an hour, and B accepts each approval once.

## Endpoints

| Path | Who | What |
| --- | --- | --- |
| `POST /api/request` | agents | `{box}`: the sealed request; returns `{id}` |
| `GET /api/request?id=` | the page | the sealed request |
| `POST /api/answer?id=` | the page | `{decision: "approved", assertion}` or `{decision: "denied"}`; up to 10 per request |
| `GET /api/answer?id=` | agents | `{open, answers}`; B checks them itself |
| `/a/<id>#<key>` | you, from the message | B's exact words, Approve with passkey, Deny |
| `/setup` | you, once | creates your passkey and shows its code |

Each client address gets 60 calls an hour.

## Test

`npm test` (or `node test.mjs`) runs the relay in memory against B's real client and a simulated passkey. It covers setup, the sealed box, wrong site, origin and passkey, no user verification, a fake page from A, deny, expiry, the answer cap and the two-way message.
