import { runCheck } from './checks.ts';
import { parseTarget } from './targets.ts';
import type { CheckResult, EndpointResult, Status } from './types.ts';

// Outcomes that say nothing about what the endpoint supports: the handshake never got an answer.
const INCONCLUSIVE = new Set(['unreachable', 'timeout', 'reset', 'error']);

export function deriveStatus(
  hybrid: CheckResult,
  x25519: CheckResult,
  p256: CheckResult,
): { status: Status; hint?: string } {
  const classicalPass = x25519.pass || p256.pass;
  if (hybrid.pass) {
    return classicalPass
      ? { status: 'PASS' }
      : { status: 'FAIL_NO_CLASSICAL', hint: 'Hybrid group works, but neither X25519 nor P-256 completed a handshake: no classical fallback.' };
  }
  if (INCONCLUSIVE.has(hybrid.outcome)) {
    if (classicalPass) {
      return {
        status: 'PATH_SUSPECT',
        hint: 'Classical groups work but the hybrid attempt got no answer (timeout, reset or connection error). A firewall or inspection device may be dropping the larger ClientHello. Retry from another network before concluding the endpoint lacks the group.',
      };
    }
    return { status: 'ERROR', hint: 'No check completed a handshake: host unreachable, blocked, timed out, reset, or not speaking TLS. Nothing can be concluded about PQC support.' };
  }
  // The endpoint answered the hybrid offer with a TLS alert: it declined.
  if (classicalPass) {
    return { status: 'FAIL_NO_HYBRID', hint: 'The endpoint completes classical handshakes but does not negotiate X25519MLKEM768.' };
  }
  if (x25519.outcome === 'fail' && p256.outcome === 'fail') {
    return { status: 'FAIL_NO_HYBRID', hint: 'Hybrid group not negotiated, and there is no classical fallback either (the group also needs TLS 1.3).' };
  }
  return { status: 'FAIL_NO_HYBRID', hint: 'The endpoint rejected the hybrid group; the classical checks were inconclusive (no answer), so classical fallback is unknown.' };
}

export async function checkEndpoint(input: string, timeoutMs = 10_000): Promise<EndpointResult> {
  const target = parseTarget(input);
  const [hybrid, x25519, p256] = await Promise.all([
    runCheck('hybrid', target, timeoutMs),
    runCheck('x25519', target, timeoutMs),
    runCheck('p256', target, timeoutMs),
  ]);
  const { status, hint } = deriveStatus(hybrid, x25519, p256);
  // Informational only: does not change the status.
  const tls12 = status === 'ERROR' ? null : await runCheck('tls12_p256', target, timeoutMs);
  const result: EndpointResult = { target: input, host: target.host, port: target.port, status, checks: [hybrid, x25519, p256], tls12 };
  if (hint) result.hint = hint;
  return result;
}
