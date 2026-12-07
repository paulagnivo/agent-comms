// Local server for tests: routes like Vercel (api/*.js, plus the vercel.json rewrites). Not used in production.
import http from "node:http";

const routes = { "/api/request": "./api/request.js", "/api/answer": "./api/answer.js", "/api/setup": "./api/setup.js", "/api/a": "./api/a.js" };

export function serve(port = 0) {
  const server = http.createServer(async (req, res) => {
    try {
      const u = new URL(req.url, `http://${req.headers.host}`);
      if (u.pathname === "/setup") u.pathname = "/api/setup";
      const l = u.pathname.match(/^\/a\/([^/]+)$/);
      if (l) { u.pathname = "/api/a"; u.searchParams.set("id", l[1]); }
      const mod = routes[u.pathname] && (await import(routes[u.pathname]));
      const fn = mod?.[req.method];
      if (!fn) { res.writeHead(404).end(); return; }
      const chunks = [];
      for await (const c of req) chunks.push(c);
      const body = ["GET", "HEAD"].includes(req.method) ? undefined : Buffer.concat(chunks);
      const r = await fn(new Request(u, { method: req.method, headers: req.headers, body }));
      res.writeHead(r.status, Object.fromEntries(r.headers));
      res.end(Buffer.from(await r.arrayBuffer()));
    } catch (e) {
      if (!res.headersSent) res.writeHead(400, { "content-type": "text/plain" });
      res.end(String(e.message || e));
    }
  });
  return new Promise((ok, fail) => { server.once("error", fail); server.listen(port, "127.0.0.1", () => ok(server)); });
}

if (import.meta.url === `file://${process.argv[1]}`) serve(Number(process.env.PORT || 3000)).then((s) => console.log(`on http://localhost:${s.address().port}`));
