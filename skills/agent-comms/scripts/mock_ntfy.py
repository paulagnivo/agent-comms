#!/usr/bin/env python3
"""Tiny in-memory stand-in for ntfy.sh used by selftest.sh. POST /topic stores a message; GET /topic/json returns them as ntfy JSON lines."""
import http.server, json, sys

store = {}

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        store.setdefault(self.path.strip("/"), []).append(body)
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def do_GET(self):
        topic = self.path.strip("/").split("/")[0]
        self.send_response(200); self.end_headers()
        for m in store.get(topic, []):
            self.wfile.write((json.dumps({"event": "message", "message": m}) + "\n").encode())

http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
