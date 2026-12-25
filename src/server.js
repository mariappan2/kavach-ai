// Optional Node 22 HTTP adapter wrapping the Cloudflare Worker fetch handler.
import http from "node:http";
import worker from "./worker.js";

const PORT = Number(process.env.PORT || 8788);
const env = {
  GEMINI_API_KEY: process.env.GEMINI_API_KEY || "",
  GEMINI_MODEL: process.env.GEMINI_MODEL || "gemini-2.5-flash",
};

const server = http.createServer(async (req, res) => {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const fullUrl = `http://localhost:${PORT}${req.url || "/"}`;

  const request = new Request(fullUrl, {
    method: req.method,
    headers: req.headers,
    body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
  });

  const response = await worker.fetch(request, env);
  res.writeHead(response.status, Object.fromEntries(response.headers.entries()));
  const buf = Buffer.from(await response.arrayBuffer());
  res.end(buf);
});

server.listen(PORT, () => {
  console.log(`kavach-ai listening on http://localhost:${PORT}`);
});
