import { runOpenssl, type RunResult } from './openssl.ts';
import type { CheckName, CheckOutcome, CheckResult, Target } from './types.ts';

const GROUPS: Record<CheckName, string> = {
  hybrid: 'X25519MLKEM768',
  x25519: 'X25519',
  p256: 'prime256v1',
  tls12_p256: 'prime256v1',
};

// Exact whole lines from the Omnissa PQC Phase 1 standard ("Check the endpoint").
const EXPECTED_LINE: Record<CheckName, string> = {
  hybrid: 'Negotiated TLS1.3 group: X25519MLKEM768',
  x25519: 'Peer Temp Key: X25519, 253 bits',
  p256: 'Peer Temp Key: ECDH, prime256v1, 256 bits',
  tls12_p256: 'Peer Temp Key: ECDH, prime256v1, 256 bits',
};

// Only an alert actually sent by the peer proves it declined the offered group/version.
const PEER_ALERT = /SSL alert number|tls alert|tlsv1 alert|sslv3 alert/i;
const RAW_LIMIT = 8 * 1024;
// Any error raised while looking up or connecting means TCP never came up: never report it as a TLS result.
const UNREACHABLE = /BIO_connect|BIO_lookup|Connection refused|nodename nor servname|Name or service not known|Temporary failure in name resolution|No route to host|Network is unreachable|getaddrinfo|connect:errno=\d+/i;
const CONN_TIMEOUT = /Connection timed out|connect:errno=(60|110)\b/i;
const RESET = /Connection reset|unexpected eof|ECONNRESET|Broken pipe|\b(?:read|write|connect):errno=(54|104|32)\b/i;

export function buildArgs(name: CheckName, target: Target): string[] {
  const hostPort = target.host.includes(':') ? `[${target.host}]:${target.port}` : `${target.host}:${target.port}`;
  const args = ['s_client', '-connect', hostPort];
  if (!target.isIp) args.push('-servername', target.host);
  args.push(name === 'tls12_p256' ? '-tls1_2' : '-tls1_3', '-groups', GROUPS[name]);
  return args;
}

export function evaluateOutput(
  name: CheckName,
  run: Pick<RunResult, 'stdout' | 'stderr' | 'code' | 'timedOut'>,
): { pass: boolean; outcome: CheckOutcome; matchedLine?: string; reason: string } {
  const expected = EXPECTED_LINE[name];
  if (run.timedOut) return { pass: false, outcome: 'timeout', reason: 'No handshake completed before the timeout' };
  const line = run.stdout.split(/\r?\n/).find((l) => l === expected);
  if (line !== undefined) return { pass: true, outcome: 'pass', matchedLine: line, reason: `Matched: ${expected}` };
  const text = `${run.stderr}\n${run.stdout}`;
  if (CONN_TIMEOUT.test(text)) return { pass: false, outcome: 'timeout', reason: 'Connection timed out' };
  if (RESET.test(text)) return { pass: false, outcome: 'reset', reason: 'Connection was reset or closed during the handshake' };
  if (UNREACHABLE.test(text)) return { pass: false, outcome: 'unreachable', reason: 'Could not connect (DNS failure, connection refused or blocked)' };
  if (PEER_ALERT.test(text)) return { pass: false, outcome: 'fail', reason: `The endpoint rejected the handshake (wanted: ${expected})` };
  return { pass: false, outcome: 'error', reason: 'No TLS handshake result: the peer may not speak TLS, or OpenSSL failed to run' };
}

export async function runCheck(name: CheckName, target: Target, timeoutMs = 10_000): Promise<CheckResult> {
  const run = await runOpenssl(buildArgs(name, target), timeoutMs);
  const ev = evaluateOutput(name, run);
  const raw = `${run.stdout}${run.stderr ? `\n--- stderr ---\n${run.stderr}` : ''}`.slice(0, RAW_LIMIT);
  return { name, ...ev, raw, durationMs: run.durationMs };
}
