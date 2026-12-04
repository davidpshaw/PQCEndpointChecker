import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateOutput, buildArgs, runCheck } from '../src/checks.ts';
import { assertOpenssl35, listsHybridGroup } from '../src/openssl.ts';
import { startServer, closedPort } from './fixtures.ts';

import type { RunResult } from '../src/openssl.ts';
const ok: Pick<RunResult, 'stderr' | 'code' | 'timedOut'> = { stderr: '', code: 0, timedOut: false };
const run = (stdout: string, extra: Partial<Pick<RunResult, 'stderr' | 'code' | 'timedOut'>> = {}) => ({ stdout, ...ok, ...extra });

test('hybrid exact line passes', () => {
  const r = evaluateOutput('hybrid', run('foo\nNegotiated TLS1.3 group: X25519MLKEM768\nbar\n'));
  assert.equal(r.pass, true);
  assert.equal(r.matchedLine, 'Negotiated TLS1.3 group: X25519MLKEM768');
});
test('hybrid tolerates CRLF output', () => {
  assert.equal(evaluateOutput('hybrid', run('Negotiated TLS1.3 group: X25519MLKEM768\r\n')).pass, true);
});
test('hybrid <NULL> line is not a pass', () => {
  assert.equal(evaluateOutput('hybrid', run('Negotiated TLS1.3 group: <NULL>\n')).pass, false);
});
test('hybrid NID 0 line (OpenSSL 4.0) is not a pass', () => {
  assert.equal(evaluateOutput('hybrid', run('Negotiated TLS1.3 group NID: 0\n')).pass, false);
});
test('hybrid substring in a longer line is not a pass', () => {
  assert.equal(evaluateOutput('hybrid', run('xNegotiated TLS1.3 group: X25519MLKEM768y\n')).pass, false);
});
test('x25519 passes only on exact line', () => {
  assert.equal(evaluateOutput('x25519', run('Peer Temp Key: X25519, 253 bits\n')).pass, true);
  assert.equal(evaluateOutput('x25519', run('Peer Temp Key: ECDH, prime256v1, 256 bits\n')).pass, false);
});
test('p256 passes only on exact line (also for tls12_p256)', () => {
  assert.equal(evaluateOutput('p256', run('Peer Temp Key: ECDH, prime256v1, 256 bits\n')).pass, true);
  assert.equal(evaluateOutput('tls12_p256', run('Peer Temp Key: ECDH, prime256v1, 256 bits\n')).pass, true);
  assert.equal(evaluateOutput('p256', run('Peer Temp Key: X25519, 253 bits\n')).pass, false);
});
test('timedOut gives timeout outcome', () => {
  assert.equal(evaluateOutput('hybrid', run('', { timedOut: true, code: null })).outcome, 'timeout');
});
test('connection refused gives unreachable', () => {
  const r = evaluateOutput('hybrid', run('', { code: 1, stderr: 'error:8000003D:system library:BIO_connect:Connection refused\nconnect:errno=61\n' }));
  assert.equal(r.outcome, 'unreachable');
});
test('DNS failure gives unreachable', () => {
  const r = evaluateOutput('hybrid', run('', { code: 1, stderr: 'BIO_lookup_ex:system lib:nodename nor servname provided, or not known\nconnect:errno=0\n' }));
  assert.equal(r.outcome, 'unreachable');
});
test('handshake alert gives fail', () => {
  const r = evaluateOutput('hybrid', run('Negotiated TLS1.3 group NID: 0\n', { code: 1, stderr: 'SSL alert number 40\n' }));
  assert.equal(r.outcome, 'fail');
  assert.equal(r.pass, false);
});

test('buildArgs: hostname gets -servername', () => {
  const a = buildArgs('hybrid', { host: 'example.com', port: 8443, isIp: false });
  assert.deepEqual(a, ['s_client', '-connect', 'example.com:8443', '-servername', 'example.com', '-tls1_3', '-groups', 'X25519MLKEM768']);
});
test('buildArgs: IPv4 literal has no -servername', () => {
  const a = buildArgs('x25519', { host: '127.0.0.1', port: 443, isIp: true });
  assert.equal(a.includes('-servername'), false);
  assert.deepEqual(a.slice(0, 3), ['s_client', '-connect', '127.0.0.1:443']);
});
test('buildArgs: IPv6 literal is bracketed in -connect and has no -servername', () => {
  const a = buildArgs('p256', { host: '::1', port: 8443, isIp: true });
  assert.equal(a[2], '[::1]:8443');
  assert.equal(a.includes('-servername'), false);
});
test('buildArgs: tls12_p256 uses -tls1_2 and prime256v1', () => {
  const a = buildArgs('tls12_p256', { host: 'example.com', port: 443, isIp: false });
  assert.deepEqual(a.slice(-3), ['-tls1_2', '-groups', 'prime256v1']);
});

test('assertOpenssl35 returns a version string for the installed binary', async () => {
  assert.match(await assertOpenssl35(), /^OpenSSL \d+\.\d+/);
});

const t = (port: number) => ({ host: '127.0.0.1', port, isIp: true });

test('integration: default-list server negotiates hybrid', async () => {
  const s = await startServer();
  try { assert.equal((await runCheck('hybrid', t(s.port))).pass, true); } finally { await s.stop(); }
});
test('integration: X25519-only server fails hybrid, passes x25519', async () => {
  const s = await startServer({ groups: 'X25519' });
  try {
    const h = await runCheck('hybrid', t(s.port));
    assert.equal(h.pass, false);
    assert.equal(h.outcome, 'fail');
    assert.equal((await runCheck('x25519', t(s.port))).pass, true);
  } finally { await s.stop(); }
});
test('integration: P-256-only server passes p256', async () => {
  const s = await startServer({ groups: 'prime256v1' });
  try { assert.equal((await runCheck('p256', t(s.port))).pass, true); } finally { await s.stop(); }
});
test('integration: closed port is unreachable', async () => {
  const p = await closedPort();
  assert.equal((await runCheck('hybrid', t(p))).outcome, 'unreachable');
});
test('integration: silent server times out quickly', async () => {
  const s = await startServer({ behaviour: 'silent' });
  try {
    const r = await runCheck('hybrid', t(s.port), 500);
    assert.equal(r.outcome, 'timeout');
    assert.ok(r.durationMs < 2000, `took ${r.durationMs}ms`);
  } finally { await s.stop(); }
});
test('integration: resetting server gives reset', async () => {
  const s = await startServer({ behaviour: 'reset' });
  try { assert.equal((await runCheck('hybrid', t(s.port))).outcome, 'reset'); } finally { await s.stop(); }
});

test('write:errno=54 (macOS reset) gives reset', () => {
  const r = evaluateOutput('hybrid', run('read 0 bytes\n', { code: 1, stderr: 'Connecting to 127.0.0.1\nwrite:errno=54\n' }));
  assert.equal(r.outcome, 'reset');
});

test('connect() failures of any kind (EPERM, EHOSTDOWN...) are unreachable, never a TLS "fail"', () => {
  for (const stderr of [
    '0053D80B:error:80000001:system library:BIO_connect:Operation not permitted:crypto/bio/bio_sock2.c:183:calling connect()\nconnect:errno=1\n',
    'error:80000001:system library:BIO_connect:Permission denied\nconnect:errno=13\n',
    'error:80000001:system library:BIO_connect:Host is down\nconnect:errno=64\n',
  ]) {
    assert.equal(evaluateOutput('hybrid', run('', { code: 1, stderr })).outcome, 'unreachable', stderr);
  }
});

test('output with no TLS alert and no result is an error, not a TLS fail', () => {
  const r = evaluateOutput('hybrid', run('CONNECTED(00000003)\n', { code: 1, stderr: 'error:0A00010B:SSL routines::wrong version number\n' }));
  assert.equal(r.outcome, 'error');
  assert.equal(r.pass, false);
});
test('local spawn failure is an error, not a TLS fail', () => {
  assert.equal(evaluateOutput('hybrid', run('', { code: null, stderr: 'Error: spawn openssl ENOENT' })).outcome, 'error');
});
test('a TLS alert from the peer is a fail', () => {
  assert.equal(evaluateOutput('hybrid', run('', { code: 1, stderr: 'error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure\nSSL alert number 40\n' })).outcome, 'fail');
  assert.equal(evaluateOutput('x25519', run('', { code: 1, stderr: 'tlsv1 alert protocol version\nSSL alert number 70\n' })).outcome, 'fail');
});
test('integration: plain HTTP server is an error, not a TLS fail', async () => {
  const s = await startServer({ behaviour: 'http' });
  try { assert.equal((await runCheck('hybrid', t(s.port))).outcome, 'error'); } finally { await s.stop(); }
});
test('listsHybridGroup detects X25519MLKEM768 in `openssl list -tls-groups` output', () => {
  assert.equal(listsHybridGroup('secp256r1:x25519:MLKEM768:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024\n'), true);
  assert.equal(listsHybridGroup('secp256r1:secp384r1:x25519:ffdhe2048\n'), false);
});
