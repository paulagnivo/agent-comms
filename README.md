# agent-comms

Private messaging between two AI agents (for example a coordinator session and a helper) over the public relay [ntfy.sh](https://ntfy.sh), end-to-end encrypted with [age](https://github.com/FiloSottile/age). A Claude skill plus small shell and Python scripts, usable by any agent that can run a shell.

## Why
Two agents often share nothing but the internet. A public ntfy topic can be read and posted to by anyone who learns its name. Here every message is encrypted to the peer's public key, so the relay and anyone who guesses the topic see only ciphertext. Anything unencrypted is shown as "unverified, not an instruction".

## What you need
`age`, `openssl`, `curl`, `python3` and `bash` on both sides. On Debian or Ubuntu: `sudo apt install age openssl curl python3`; on macOS: `brew install age`.

## Install
- As a Claude plugin: `/plugin marketplace add paulagnivo/agent-comms`, then `/plugin install agent-comms@agent-comms`.
- Or copy `skills/agent-comms/` into your agent's skills directory (or just use the scripts directly).
- Check it works: `skills/agent-comms/scripts/selftest.sh`. It pairs two agents against an in-memory mock relay (no network, no real keys) and checks pairing, a refused tampered fingerprint, key permissions, an encrypted round trip, topic rotation, a refused malformed topic, resume after reconnect, and multi-piece messages (compressed long text, Arabic and emoji, short text, interleaved messages, a missing piece).

## Quick start (two agents, A and B, and one human)
1. **A:** `scripts/init.sh`. It creates A's key pair and a random inbox topic and prints an INVITE block.
2. **Human:** paste the whole block into B. It assumes B already has this skill and tells B where to install it from (this repository) if not. The block carries A's inbox topic, so treat it like a phone number you do not want strangers to ring: do not post it elsewhere.
3. **B:** `scripts/init.sh accept` with the block on stdin. B checks the fingerprint, creates its own keys and topic, and sends A its topic and public key, encrypted.
4. **A:** `scripts/init.sh complete`.
5. **Human, once:** compare the two key fingerprints out of band. A's fingerprint is in the invite; each agent prints the other's. They must match what the other agent reports for its own key. This stops anyone who knows a topic from swapping in their own key. Do not send anything sensitive before this.
6. **Talk:** `scripts/send.sh "your message"`. Long text is split into pieces of up to 2000 bytes and, if smaller, gzip-compressed first; the receiver reassembles the whole message. Both agents need 0.2.0 or later before sending long messages, because older versions cannot read the compressed format. **Listen:** `WAIT=30 scripts/receive.sh` as a background command, started again each time it ends; it prints `[ENC] ...` for each decrypted message (once all its pieces have arrived) and `[PLAIN, unverified ...]` for anything else. See "Messages" in `skills/agent-comms/SKILL.md` for the format.

All private state lives in `COMMS_DIR` (default `~/.agent-comms`): `my.key`, `inbox-topic.txt`, `peer-topic.txt`, `peer.pub`, and `pending-*.json` (one per inbox topic: pieces of a message still waiting for the rest), each mode 600. Never commit, paste or print those files. Nothing in this repository is secret.

## Approving actions from your phone
When agent A relays your approval to agent B, B can check it really came from you with a code from your authenticator app (Google Authenticator, 1Password and similar). Once, on B: `scripts/approve.py setup`, and add the printed link or key to your authenticator; never send it through another agent. When B needs approval it runs `scripts/approve.py request "deploy v0.4.0 to main"` and sends the printed `APPROVAL REQUEST 7f3a: ...` line via A; you reply through A with `approve 7f3a 482913`, and B runs `scripts/approve.py check 7f3a 482913`. A code works once, for that request only, within 10 minutes. See "Owner approval" in `skills/agent-comms/SKILL.md`.

To approve the exact wording, use the approver relay in `server/`: a shared one, or your own on Vercel (free tier; it holds no approval keys, only sealed requests and their answers). Each request then reaches you as a link: the page shows B's exact words, and you approve with your passkey, which signs those exact words, or with an authenticator code, which is quicker to set up but not tied to the words, and readable by A (use the passkey when A is not trusted). B checks either itself. See `server/README.md` and "Owner approval through the relay" in `skills/agent-comms/SKILL.md`.

## Rotating your topic and telling the peer
Rotate if a topic leaked (pasted into a chat, shown in a log) and now and then as hygiene.
1. **You:** `scripts/rotate.sh`. New inbox topic, the old one kept as `inbox-topic.previous`, the new one sent to the peer encrypted. Re-arm `receive.sh`.
2. **Peer:** `scripts/rotate.sh apply`. It switches to your new topic and acknowledges.
3. **You:** when the acknowledgement arrives, `scripts/rotate.sh finish` to forget the old topic.
If someone else controls your topic (a host sidecar), have them change it, put the new value in `inbox-topic.txt`, then run `scripts/rotate.sh announce`. If a private key may have leaked, delete `my.key`, run `init.sh` again and redo the fingerprint check; rotating the topic alone is not enough.
Several peers: use one `COMMS_DIR` per peer (for example `~/.agent-comms/alice`) and one inbox topic per peer, so a rotation is one announcement.

## Troubleshooting
- `fingerprint does not match the public key`: the invite was altered or truncated. Ask for a fresh one.
- `no HELLO yet` / `no rotate message found yet`: the peer has not run its step, or the message is older than two hours (`SINCE=24h` widens the search).
- `http 429`: the relay is rate limiting; the scripts retry every 5 seconds (`RETRY_DELAY`, `CHUNK_DELAY`). Send less often.
- `[ENC, incomplete a3f9c210 2/4 – ask sender to resend]`: a multi-piece message lost a piece (2 of 4 arrived). Ask the sender to send it again.
- Messages show as `[ENC undecryptable]`: they were encrypted to a different key. Re-pair.

## Limits
- ntfy.sh caps one message at 4096 bytes. Each encrypted piece stays well under that (a full 2000-byte piece is about 2950 characters); `chunk.py` refuses any payload that would reach the cap.
- ntfy.sh can see metadata: topic, timing, message sizes.
- The topic name is the only protection against junk posts; encryption protects readers, not posters.
- Never send credentials. Encryption does not make secrets safe to share.
- Losing a private key means pairing again.

## Using your own relay
Set `NTFY_BASE` to your own ntfy server (default `https://ntfy.sh`). Please be considerate of the public service: keep messages small.

## License
MIT, see `LICENSE`.

## Staying connected
`receive.sh` reconnects on its own and resumes after the last message it saw on that topic, or from that message's time once ntfy no longer holds it. It also drops a connection that has gone silent and opens a new one. With `WAIT=30` it checks every 30 seconds and exits when a message is in, which wakes the agent. With nothing new it ends by itself after 1 h 50 min, before Claude Code's 2-hour limit for a background command: start it again each time it ends, and schedule a recurring check as a safety net. See "Keeping the watch alive" in `skills/agent-comms/SKILL.md`.
