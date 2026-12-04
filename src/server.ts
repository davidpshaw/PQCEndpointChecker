import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { checkEndpoint } from './endpoint.ts';
import { assertOpenssl35 } from './openssl.ts';
import { TargetError } from './targets.ts';
import { createLimiter } from './limit.ts';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const STATIC: Record<string, string> = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/app.js': 'app.js',
  '/split.js': 'split.js',
  '/csv.js': 'csv.js',
  '/style.css': 'style.css',
};
const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
};
const MAX_BODY = 4096;

// Host allowlist (DNS-rebinding defence). Extend with ALLOWED_HOSTS=name1,name2 when serving on a real hostname.
const ALLOWED_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]',
  ...(process.env.ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean)]);
const limitChecks = createLimiter(Number(process.env.MAX_CONCURRENT_CHECKS ?? 10));

function hostnameOf(hostHeader: string): string {
  const h = hostHeader.toLowerCase();
  if (h.startsWith('[')) return h.slice(0, h.indexOf(']') + 1);
  return h.split(':')[0];
}

/** null if the request may proceed, else the reason to refuse it. */
function crossSiteProblem(req: http.IncomingMessage): string | null {
  const host = req.headers.host;
  if (!host || !ALLOWED_HOSTS.has(hostnameOf(host))) return 'Host not allowed (set ALLOWED_HOSTS to serve under another name)';
  const origin = req.headers.origin;
  if (origin !== undefined) {
    let originHost: string | undefined;
    try { originHost = new URL(origin).host.toLowerCase(); } catch { /* invalid */ }
    if (originHost !== host.toLowerCase()) return 'Cross-origin requests are not allowed';
  }
  return null;
}

function json(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function readBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size <= MAX_BODY) chunks.push(c); // keep draining so the client gets a clean 400
    });
    req.on('end', () => {
      if (size > MAX_BODY) reject(new TargetError('Request body too large'));
      else resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', reject);
  });
}

export function createApp(): http.Server {
  let versionPromise: Promise<string> | undefined;
  return http.createServer(async (req, res) => {
    try {
      const problem = crossSiteProblem(req);
      if (problem) return json(res, 403, { error: problem });
      const url = new URL(req.url ?? '/', 'http://localhost');
      if (url.pathname === '/api/health' && req.method === 'GET') {
        versionPromise ??= assertOpenssl35();
        return json(res, 200, { openssl: await versionPromise });
      }
      if (url.pathname === '/api/check') {
        if (req.method !== 'POST') return json(res, 405, { error: 'Use POST' });
        if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) return json(res, 415, { error: 'Content-Type must be application/json' });
        let parsed: unknown;
        try { parsed = JSON.parse(await readBody(req)); } catch (e) {
          if (e instanceof TargetError) return json(res, 400, { error: e.message });
          return json(res, 400, { error: 'Request body must be JSON' });
        }
        const target = (parsed as { target?: unknown } | null)?.target;
        if (typeof target !== 'string') return json(res, 400, { error: 'Body must be {"target": "<url or host[:port]>"}' });
        try {
          return json(res, 200, await limitChecks(() => checkEndpoint(target)));
        } catch (e) {
          if (e instanceof TargetError) return json(res, 400, { error: e.message });
          throw e;
        }
      }
      const file = req.method === 'GET' ? STATIC[url.pathname] : undefined;
      if (file) {
        const body = fs.readFileSync(path.join(PUBLIC_DIR, file));
        res.writeHead(200, { 'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream' });
        return void res.end(body);
      }
      return json(res, 404, { error: 'Not found' });
    } catch (e) {
      return json(res, 500, { error: e instanceof Error ? e.message : 'Internal error' });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const version = await assertOpenssl35();
    const port = Number(process.env.PORT ?? 8080);
    const host = process.env.HOST ?? '127.0.0.1';
    createApp().listen(port, host, () => console.log(`${version}\nListening on http://${host}:${port}`));
  } catch (e) {
    console.error(e instanceof Error ? e.message : e);
    process.exit(1);
  }
}
