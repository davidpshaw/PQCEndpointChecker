export type Target = { host: string; port: number; isIp: boolean };
export type CheckName = 'hybrid' | 'x25519' | 'p256' | 'tls12_p256';
export type CheckOutcome = 'pass' | 'fail' | 'timeout' | 'reset' | 'unreachable' | 'error';
export interface CheckResult {
  name: CheckName;
  pass: boolean;
  outcome: CheckOutcome;
  matchedLine?: string;
  reason: string;
  raw: string;
  durationMs: number;
}
export type Status = 'PASS' | 'FAIL_NO_HYBRID' | 'FAIL_NO_CLASSICAL' | 'PATH_SUSPECT' | 'ERROR';
export interface EndpointResult {
  target: string;
  host: string;
  port: number;
  status: Status;
  hint?: string;
  checks: CheckResult[];
  tls12: CheckResult | null;
}
