#!/usr/bin/env python3
"""Tiny in-memory stand-in for ntfy.sh used by selftest.sh. POST /topic stores a message; GET /topic/json returns them as ntfy JSON lines, after the id given in since= when there is one, or from a Unix time; an id it does not hold replays everything, as ntfy does. The first GET of a topic named stall-... never answers, like a dead connection."""
import http.server, json, sys, time, urllib.parse

store = {}
stalled = set()

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        msgs = store.setdefault(self.path.strip("/"), [])
        msgs.append((f"id{len(msgs) + 1}", body, int(time.time())))
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        topic = url.path.strip("/").split("/")[0]
        since = urllib.parse.parse_qs(url.query).get("since", [""])[0]
        if topic.startswith("stall-") and topic not in stalled:
            stalled.add(topic); time.sleep(30); return
        self.send_response(200); self.end_headers()
        msgs = store.get(topic, [])
        if since.startswith("id"):
            ids = [m[0] for m in msgs]
            msgs = msgs[ids.index(since) + 1:] if since in ids else msgs
        elif since.isdigit():
            msgs = [m for m in msgs if m[2] >= int(since)]
        for mid, m, t in msgs:
            self.wfile.write((json.dumps({"id": mid, "time": t, "event": "message", "message": m}) + "\n").encode())

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
