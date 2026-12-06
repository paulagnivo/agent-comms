# agent-comms approver

Lets you approve an agent's action from your own Claude app, reading the agent's exact words. Agent B sends its request straight here, so a relaying agent (A) cannot change it. You approve it through this server's MCP connector with a code from your authenticator. B checks the signed decision against its own copy of the request.

```
B ──request (signed with B's key)──▶ approver ◀──list / approve + code── you, in Claude
B ◀──decision (signed with B's key over the text's hash)── approver
```

No dependencies, Node 20 or later, Vercel Functions plus Upstash Redis.

## Deploy (once, about 10 minutes)

1. **Project.** In Vercel: Add New, Project, import this repository. Set **Root Directory** to `server` and **Framework Preset** to Other. Deploy.
2. **Storage.** In the project: Storage, Upstash for Redis (Marketplace), create a free database and connect it to the project. This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN`.
3. **Connector token.** Create a strong password with your phone's password manager (20 characters or more, letters, digits and hyphens only). In the project: Settings, Environment Variables, add `MCP_TOKEN` with it, for Production.
4. **Agent keys.** On agent B, run `scripts/approve_remote.py setup https://<your-deployment> helper-b` (any name). It prints `{"helper-b": "<key>"}`. Add `AGENT_KEYS` with that JSON. For more agents, put all of them in one object: `{"helper-b": "...", "helper-c": "..."}`. Copy it from B's own output to Vercel yourself; never pass it through another agent.
5. **Redeploy** (Deployments, the latest one, Redeploy) so the variables take effect.
6. **Authenticator.** On your phone, open `https://<your-deployment>/setup/<MCP_TOKEN>`, tap **Create my authenticator entry**, then **Add to authenticator**. Google Authenticator shows a new entry, "agent-comms approver". The page shows the secret once only.
7. **Connector.** In Claude: Settings, Connectors, Add custom connector. Name it "Approver" and give the URL `https://<your-deployment>/mcp/<MCP_TOKEN>`. In the connector's tool permissions, set `approve` to always ask.

Use the production domain. Vercel's deployment protection covers preview URLs only, and agents and Claude must reach this one.

## Using it

- B: `scripts/approve_remote.py request "deploy v0.4.0 to main"`, then `scripts/approve_remote.py wait <id>`.
- You, in Claude: "Any approval requests?" Claude lists them with their exact text. Then "approve `<id>` 482913", using the code your authenticator shows now. Or "deny `<id>`".
- B prints `APPROVED <id>: …` and goes ahead, or `DENIED` or `EXPIRED` and stops.

## What protects what

- **A cannot change a request.** B signs it, and B checks that the decision covers a hash of the text B itself sent.
- **A leaked connector URL approves nothing.** Approving also needs your current code. Five wrong codes deny the request, and each code works once.
- **Prompt injection.** The tools tell Claude that request text is data and to approve only on your typed word with your typed code. Setting `approve` to always ask adds your tap as well.
- **What you trust instead.** The server holds B's key and your authenticator secret, so you trust your Vercel and Upstash accounts. A request waits an hour (`APPROVAL_TTL`, in seconds). A decision is kept a day and B accepts it once.

## Endpoints

| Path | Who | What |
| --- | --- | --- |
| `POST /api/request` | agents | `{agent, text, ts, nonce}`, header `x-agent-signature` = HMAC-SHA256(agent key, body) |
| `GET /api/status?id=` | agents | `pending`, `expired`, or the signed decision (never the text) |
| `/mcp/<MCP_TOKEN>` | you, through Claude | MCP tools `list_requests`, `approve`, `deny` |
| `/setup/<MCP_TOKEN>` | you, once | creates the authenticator entry |

## Test

`npm test` (or `node test.mjs`) runs the server in memory against B's real client: setup page, signatures, wrong and reused codes, tampered text, and the lockout.
