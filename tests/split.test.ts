import { test } from 'node:test';
import assert from 'node:assert/strict';
import { splitTargetList } from '../public/split.js';
import { toCsv } from '../public/csv.js';

test('handles CRLF, blanks and surrounding whitespace', () => {
  const r = splitTargetList('  a.example.com \r\n\r\n\tb.example.com:8443\r\n   \r\n');
  assert.deepEqual(r.targets, ['a.example.com', 'b.example.com:8443']);
  assert.equal(r.truncated, false);
});
test('drops # comment lines', () => {
  assert.deepEqual(splitTargetList('# prod\na.example.com\n  # staging\nb.example.com').targets, ['a.example.com', 'b.example.com']);
});
test('dedupes case-insensitively, keeping the first', () => {
  assert.deepEqual(splitTargetList('Example.com\nexample.com\nEXAMPLE.COM\nother.com').targets, ['Example.com', 'other.com']);
});
test('caps at 100 and flags truncation', () => {
  const text = Array.from({ length: 150 }, (_, i) => `h${i}.example.com`).join('\n');
  const r = splitTargetList(text);
  assert.equal(r.targets.length, 100);
  assert.equal(r.truncated, true);
});
test('custom max', () => {
  assert.equal(splitTargetList('a\nb\nc', 2).targets.length, 2);
});
test('empty input gives no targets', () => {
  assert.deepEqual(splitTargetList('  \n# only a comment\n'), { targets: [], truncated: false });
});

const res = (target: string, status: string, hint?: string) => ({
  target, status, hint,
  checks: [{ name: 'hybrid', pass: status === 'PASS' }, { name: 'x25519', pass: true }, { name: 'p256', pass: false }],
  tls12: { name: 'tls12_p256', pass: true },
});
test('toCsv has the header and one row per result', () => {
  const lines = toCsv([res('a.com', 'PASS')]).trimEnd().split('\r\n');
  assert.equal(lines[0], 'target,status,hybrid,x25519,p256,tls12_p256,hint');
  assert.equal(lines[1], 'a.com,PASS,pass,pass,fail,pass,');
});
test('toCsv quotes commas, quotes and newlines (RFC 4180)', () => {
  const out = toCsv([res('a.com', 'PATH_SUSPECT', 'a "b", c\nd')]);
  assert.ok(out.includes('"a ""b"", c\nd"'));
});
test('toCsv neutralises spreadsheet formula injection in the target', () => {
  const out = toCsv([res('=HYPERLINK("x")', 'ERROR')]);
  assert.ok(out.split('\r\n')[1].startsWith("\"'=HYPERLINK"));
});
test('toCsv marks a null tls12 as n/a and error rows (no checks) safely', () => {
  const r = { ...res('a.com', 'ERROR'), tls12: null };
  assert.equal(toCsv([r]).split('\r\n')[1], 'a.com,ERROR,fail,pass,fail,n/a,');
  assert.equal(toCsv([{ target: 'bad host', error: 'Invalid hostname' }]).split('\r\n')[1], 'bad host,INVALID,,,,,Invalid hostname');
});
