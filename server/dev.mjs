// Local server for tests: routes like Vercel (api/*.js, plus the /mcp/:token rewrite). Not used in production.
import http from "node:http";

const routes = { "/api/mcp": "./api/mcp.js", "/api/request": "./api/request.js", "/api/status": "./api/status.js", "/api/setup": "./api/setup.js", "/api/a": "./api/a.js" };

export function serve(port = 0) {
  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, "http://localhost");
    const m = u.pathname.match(/^\/(mcp|setup)\/([^/]+)$/);
    if (m) { u.pathname = `/api/${m[1]}`; u.searchParams.set("token", decodeURIComponent(m[2])); }
    const l = u.pathname.match(/^\/a\/([^/]+)\/([^/]+)$/);
    if (l) { u.pathname = "/api/a"; u.searchParams.set("id", l[1]); u.searchParams.set("cap", l[2]); }
    const mod = routes[u.pathname] && (await import(routes[u.pathname]));
    const fn = mod?.[req.method];
    if (!fn) { res.writeHead(404).end(); return; }
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = ["GET", "HEAD"].includes(req.method) ? undefined : Buffer.concat(chunks);
    const r = await fn(new Request(u, { method: req.method, headers: req.headers, body }));
    res.writeHead(r.status, Object.fromEntries(r.headers));
    res.end(Buffer.from(await r.arrayBuffer()));
  });
  return new Promise((ok) => server.listen(port, "127.0.0.1", () => ok(server)));
}

if (import.meta.url === `file://${process.argv[1]}`) serve(Number(process.env.PORT || 3000)).then((s) => console.log(`on http://localhost:${s.address().port}`));
