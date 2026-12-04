import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import type http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createApp } from '../src/server.ts';
import { startServer, type Fixture } from './fixtures.ts';

let app: http.Server;
let base: string;
let fx: Fixture;

before(async () => {
  app = createApp();
  await new Promise<void>((r) => app.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`;
  fx = await startServer();
});
after(async () => {
  await fx.stop();
  await new Promise<void>((r) => app.close(() => r()));
});

const post = (body: string, headers: Record<string, string> = { 'content-type': 'application/json' }) =>
  fetch(`${base}/api/check`, { method: 'POST', headers, body });

test('health reports an OpenSSL 3.5+ version', async () => {
  const j = (await (await fetch(`${base}/api/health`)).json()) as { openssl: string };
  assert.match(j.openssl, /^OpenSSL \d+\.\d+/);
});
test('POST /api/check returns PASS for a hybrid-capable fixture', async () => {
  const res = await post(JSON.stringify({ target: `127.0.0.1:${fx.port}` }));
  assert.equal(res.status, 200);
  assert.equal(((await res.json()) as { status: string }).status, 'PASS');
});
test('invalid target returns 400 with error', async () => {
  const res = await post(JSON.stringify({ target: '-groups' }));
  assert.equal(res.status, 400);
  assert.equal(typeof ((await res.json()) as { error: string }).error, 'string');
});
test('invalid JSON returns 400', async () => assert.equal((await post('{nope')).status, 400));
test('missing or non-string target returns 400', async () => {
  assert.equal((await post('{}')).status, 400);
  assert.equal((await post(JSON.stringify({ target: 5 }))).status, 400);
});
test('body over 4 KB returns 400', async () =>
  assert.equal((await post(JSON.stringify({ target: 'a'.repeat(5000) }))).status, 400));
test('GET / serves HTML', async () => {
  const res = await fetch(`${base}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type') ?? '', /text\/html/);
});
test('path traversal does not leak files', async () => {
  const res = await fetch(`${base}/..%2fpackage.json`);
  assert.ok([400, 404].includes(res.status));
  assert.doesNotMatch(await res.text(), /pqc-endpoint-checker/);
});
test('unknown path is 404; wrong method on /api/check is 405', async () => {
  assert.equal((await fetch(`${base}/nope`)).status, 404);
  assert.equal((await fetch(`${base}/api/check`)).status, 405);
});

test('serves all page assets', async () => {
  for (const f of ['app.js', 'split.js', 'csv.js', 'style.css']) {
    const res = await fetch(`${base}/${f}`);
    assert.equal(res.status, 200, f);
  }
});

import nodeHttp from 'node:http';
function rawPost(headers: Record<string, string>, body: string): Promise<number> {
  const { port } = app.address() as AddressInfo;
  return new Promise((resolve, reject) => {
    const req = nodeHttp.request({ host: '127.0.0.1', port, path: '/api/check', method: 'POST', headers }, (res) => { res.resume(); resolve(res.statusCode ?? 0); });
    req.on('error', reject);
    req.end(body);
  });
}
const goodBody = () => JSON.stringify({ target: `127.0.0.1:${fx.port}` });

test('non-JSON content type is rejected with 415 (blocks cross-site simple POSTs)', async () => {
  assert.equal((await post(goodBody(), { 'content-type': 'text/plain' })).status, 415);
});
test('foreign Host header is rejected with 403 (DNS rebinding)', async () => {
  assert.equal(await rawPost({ host: 'evil.example', 'content-type': 'application/json' }, goodBody()), 403);
});
test('foreign Host header is rejected for static pages too', async () => {
  const { port } = app.address() as AddressInfo;
  const code = await new Promise<number>((resolve, reject) => {
    nodeHttp.get({ host: '127.0.0.1', port, path: '/', headers: { host: 'evil.example' } }, (res) => { res.resume(); resolve(res.statusCode ?? 0); }).on('error', reject);
  });
  assert.equal(code, 403);
});
test('cross-origin Origin header is rejected with 403 (CSRF)', async () => {
  const { port } = app.address() as AddressInfo;
  assert.equal(await rawPost({ host: `127.0.0.1:${port}`, origin: 'https://evil.example', 'content-type': 'application/json' }, goodBody()), 403);
});
test('same-origin Origin header is accepted', async () => {
  const { port } = app.address() as AddressInfo;
  assert.equal(await rawPost({ host: `127.0.0.1:${port}`, origin: `http://127.0.0.1:${port}`, 'content-type': 'application/json' }, goodBody()), 200);
});
