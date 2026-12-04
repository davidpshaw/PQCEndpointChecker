import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseTarget, TargetError } from '../src/targets.ts';

test('plain host defaults to port 443', () => {
  assert.deepEqual(parseTarget('example.com'), { host: 'example.com', port: 443, isIp: false });
});
test('host:port lowercases host', () => {
  assert.deepEqual(parseTarget('Example.COM:8443'), { host: 'example.com', port: 8443, isIp: false });
});
test('https URL with path and query', () => {
  assert.deepEqual(parseTarget('https://example.com:444/path?x=1'), { host: 'example.com', port: 444, isIp: false });
});
test('https URL without port', () => {
  assert.equal(parseTarget('https://example.com/').port, 443);
});
test('bracketed IPv6 with port', () => {
  assert.deepEqual(parseTarget('[::1]:8443'), { host: '::1', port: 8443, isIp: true });
});
test('IPv4 literal', () => {
  assert.deepEqual(parseTarget('10.1.2.3'), { host: '10.1.2.3', port: 443, isIp: true });
});
test('surrounding whitespace is trimmed', () => {
  assert.equal(parseTarget('  example.com \t').host, 'example.com');
});

const bad = ['', 'https://', '-groups', 'host;rm -rf /', 'a b', 'http://example.com', 'ftp://x',
  'example.com:0', 'example.com:70000', 'example.com:abc', 'a'.repeat(254), '-x.example.com',
  'exa_mple.com', '$(id).com', 'example.com:443:1', 'ex ample.com'];
for (const input of bad) {
  test(`rejects ${JSON.stringify(input.length > 30 ? input.slice(0, 10) + '…' : input)}`, () => {
    assert.throws(() => parseTarget(input), TargetError);
  });
}
