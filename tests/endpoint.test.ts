import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveStatus, checkEndpoint } from '../src/endpoint.ts';
import { TargetError } from '../src/targets.ts';
import type { CheckName, CheckOutcome, CheckResult } from '../src/types.ts';
import { startServer, closedPort } from './fixtures.ts';

const cr = (name: CheckName, outcome: CheckOutcome): CheckResult =>
  ({ name, pass: outcome === 'pass', outcome, reason: '', raw: '', durationMs: 1 });
const H = (o: CheckOutcome) => cr('hybrid', o);
const X = (o: CheckOutcome) => cr('x25519', o);
const P = (o: CheckOutcome) => cr('p256', o);

test('hybrid + x25519 pass is PASS', () => assert.equal(deriveStatus(H('pass'), X('pass'), P('fail')).status, 'PASS'));
test('hybrid + p256 pass is PASS', () => assert.equal(deriveStatus(H('pass'), X('fail'), P('pass')).status, 'PASS'));
test('hybrid pass, no classical is FAIL_NO_CLASSICAL', () =>
  assert.equal(deriveStatus(H('pass'), X('fail'), P('fail')).status, 'FAIL_NO_CLASSICAL'));
test('hybrid fail, classical pass is FAIL_NO_HYBRID', () =>
  assert.equal(deriveStatus(H('fail'), X('pass'), P('fail')).status, 'FAIL_NO_HYBRID'));
test('hybrid timeout, classical pass is PATH_SUSPECT with hint', () => {
  const r = deriveStatus(H('timeout'), X('pass'), P('pass'));
  assert.equal(r.status, 'PATH_SUSPECT');
  assert.match(r.hint ?? '', /firewall|inspection/i);
  assert.match(r.hint ?? '', /network/i);
});
test('hybrid reset, classical pass is PATH_SUSPECT', () =>
  assert.equal(deriveStatus(H('reset'), X('pass'), P('fail')).status, 'PATH_SUSPECT'));
test('all unreachable is ERROR', () =>
  assert.equal(deriveStatus(H('unreachable'), X('unreachable'), P('unreachable')).status, 'ERROR'));
test('all timeout is ERROR', () =>
  assert.equal(deriveStatus(H('timeout'), X('timeout'), P('timeout')).status, 'ERROR'));
test('mixed unreachable/timeout/reset with no pass is ERROR', () =>
  assert.equal(deriveStatus(H('reset'), X('timeout'), P('unreachable')).status, 'ERROR'));
test('hybrid fail and both classical fail is FAIL_NO_HYBRID with no-classical hint', () => {
  const r = deriveStatus(H('fail'), X('fail'), P('fail'));
  assert.equal(r.status, 'FAIL_NO_HYBRID');
  assert.match(r.hint ?? '', /classical/i);
});

test('integration: default server is PASS and tls12 is populated', async () => {
  const s = await startServer();
  try {
    const r = await checkEndpoint(`127.0.0.1:${s.port}`);
    assert.equal(r.status, 'PASS');
    assert.equal(r.host, '127.0.0.1');
    assert.equal(r.port, s.port);
    assert.equal(r.checks.length, 3);
    assert.equal(r.tls12?.pass, true);
  } finally { await s.stop(); }
});
test('integration: X25519-only server is FAIL_NO_HYBRID', async () => {
  const s = await startServer({ groups: 'X25519' });
  try { assert.equal((await checkEndpoint(`127.0.0.1:${s.port}`)).status, 'FAIL_NO_HYBRID'); } finally { await s.stop(); }
});
test('integration: closed port is ERROR', async () => {
  const p = await closedPort();
  assert.equal((await checkEndpoint(`127.0.0.1:${p}`)).status, 'ERROR');
});
test('integration: TLS 1.3-only server leaves status untouched, tls12 fails', async () => {
  const s = await startServer({ tls: '1.3' });
  try {
    const r = await checkEndpoint(`127.0.0.1:${s.port}`);
    assert.equal(r.status, 'PASS');
    assert.equal(r.tls12?.pass, false);
  } finally { await s.stop(); }
});
test('integration: silent server is ERROR with a short timeout', async () => {
  const s = await startServer({ behaviour: 'silent' });
  try { assert.equal((await checkEndpoint(`127.0.0.1:${s.port}`, 500)).status, 'ERROR'); } finally { await s.stop(); }
});
test('invalid input rejects fast with TargetError and spawns nothing', async () => {
  const t0 = Date.now();
  await assert.rejects(checkEndpoint('-groups'), TargetError);
  assert.ok(Date.now() - t0 < 100);
});

test('integration: middlebox that resets the large hybrid ClientHello is PATH_SUSPECT, not FAIL_NO_HYBRID', async () => {
  const s = await startServer({ behaviour: 'reset-large-hello' });
  try {
    const r = await checkEndpoint(`127.0.0.1:${s.port}`);
    assert.equal(r.checks[0].outcome, 'reset');
    assert.equal(r.status, 'PATH_SUSPECT');
  } finally { await s.stop(); }
});

test('hybrid unreachable (one flaky connect) with classical pass is PATH_SUSPECT, not FAIL_NO_HYBRID', () =>
  assert.equal(deriveStatus(H('unreachable'), X('pass'), P('pass')).status, 'PATH_SUSPECT'));
test('hybrid error with classical pass is PATH_SUSPECT', () =>
  assert.equal(deriveStatus(H('error'), X('pass'), P('fail')).status, 'PATH_SUSPECT'));
test('hybrid reset with both classical fail is ERROR (inconclusive)', () =>
  assert.equal(deriveStatus(H('reset'), X('fail'), P('fail')).status, 'ERROR'));
test('all three error (e.g. non-TLS server or broken local openssl) is ERROR', () =>
  assert.equal(deriveStatus(H('error'), X('error'), P('error')).status, 'ERROR'));
test('hybrid alert with classical checks inconclusive is FAIL_NO_HYBRID without claiming "no classical fallback"', () => {
  const r = deriveStatus(H('fail'), X('timeout'), P('unreachable'));
  assert.equal(r.status, 'FAIL_NO_HYBRID');
  assert.doesNotMatch(r.hint ?? '', /no classical fallback/i);
});
test('integration: plain HTTP server is ERROR, never FAIL_NO_HYBRID', async () => {
  const s = await startServer({ behaviour: 'http' });
  try { assert.equal((await checkEndpoint(`127.0.0.1:${s.port}`)).status, 'ERROR'); } finally { await s.stop(); }
});
