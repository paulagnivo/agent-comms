# agent-comms approver

Lets you approve an agent's action by reading its exact words and pasting a code from your authenticator. Agent B sends its request straight here, so the coordinator (A) cannot change it: A only passes you a link. The page shows the text from this server, you enter the code, and B checks the signed decision against its own copy of the request. You can also approve in Claude through this server's MCP connector.

```
B ──request (signed with B's key)──▶ approver ◀──open link, paste code── you
B ──link only──▶ A ──link──▶ you
B ◀──decision (signed with B's key over the text's hash)── approver
```

No dependencies, Node 20 or later, Vercel Functions plus Upstash Redis.

## Deploy (once, about 10 minutes)

1. **Project.** In Vercel: Add New, Project, import this repository. Set **Root Directory** to `server` and **Framework Preset** to Other. Deploy.
2. **Storage.** In the project: Storage, Upstash for Redis (Marketplace), create a free database and connect it to the project. This adds `KV_REST_API_URL` and `KV_REST_API_TOKEN`.
3. **Connector token.** Create a strong password with your phone's password manager (20 characters or more, letters, digits and hyphens only). In the project: Settings, Environment Variables, add `MCP_TOKEN` with it, for Production.
4. **Agent keys.** On agent B, run `scripts/approve_remote.py setup https://<your-deployment> helper-b` (any name). It prints `{"helper-b": "<key>"}`. Add `AGENT_KEYS` with that JSON. For more agents, put all of them in one object: `{"helper-b": "...", "helper-c": "..."}`. Copy it from B's own output to Vercel yourself; never pass it through another agent.
5. **Redeploy** (Deployments, the latest one, Redeploy) so the variables take effect.
6. **Authenticator.** On your phone, open `https://<your-deployment>/setup/<MCP_TOKEN>`, tap **Create my authenticator entry**, then **Add to authenticator**. Google Authenticator shows a new entry named after your site, "approver <your-deployment>". The page shows the secret once only.
7. **Optional: connector.** To approve in Claude as well: Settings, Connectors, Add custom connector, URL `https://<your-deployment>/mcp/<MCP_TOKEN>`. In the connector's tool permissions, set `approve` to always ask.

Use the production domain. Vercel's deployment protection covers preview URLs only, and agents and Claude must reach this one.

## Using it

- B: `scripts/approve_remote.py request "deploy v0.4.0 to main"` prints an approval link; B sends it to A, then runs `scripts/approve_remote.py wait <id>`.
- A to you: "Helper B asks for approval: https://<your-deployment>/a/…". Open it, read B's words, paste the code, tap **Approve** (or **Deny**).
- Or in Claude, with the connector: "Any approval requests?", then "approve `<id>` 482913".
- B prints `APPROVED <id>: …` and goes ahead, or `DENIED` or `EXPIRED` and stops.

## What protects what

- **A cannot change a request.** B signs it, and B checks that the decision covers a hash of the text B itself sent.
- **A look-alike site.** A could send you a link to a fake page that shows other words and catches your code. Enter codes only on the site your authenticator entry names.
- **A leaked link or connector URL approves nothing.** Approving also needs your current code. Five wrong codes deny the request, and each code works once.
- **Prompt injection.** The tools tell Claude that request text is data and to approve only on your typed word with your typed code. Setting `approve` to always ask adds your tap as well.
- **What you trust instead.** The server holds B's key and your authenticator secret, so you trust your Vercel and Upstash accounts. A request waits an hour (`APPROVAL_TTL`, in seconds). A decision is kept a day and B accepts it once.

## Endpoints

| Path | Who | What |
| --- | --- | --- |
| `POST /api/request` | agents | `{agent, text, ts, nonce}`, header `x-agent-signature` = HMAC-SHA256(agent key, body) |
| `GET /api/status?id=` | agents | `pending`, `expired`, or the signed decision (never the text) |
| `/a/<id>/<link secret>` | you, from A's link | the request's exact text, a code box, Approve and Deny |
| `/mcp/<MCP_TOKEN>` | you, through Claude (optional) | MCP tools `list_requests`, `approve`, `deny` |
| `/setup/<MCP_TOKEN>` | you, once | creates the authenticator entry |

## Test

`npm test` (or `node test.mjs`) runs the server in memory against B's real client: setup page, link page, signatures, wrong and reused codes, tampered text, and the lockout.
