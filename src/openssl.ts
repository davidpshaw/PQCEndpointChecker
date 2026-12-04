import { spawn } from 'node:child_process';

export const OPENSSL_BIN = process.env.OPENSSL_BIN ?? 'openssl';

export interface RunResult {
  stdout: string;
  stderr: string;
  code: number | null;
  timedOut: boolean;
  durationMs: number;
}

/** Spawn the OpenSSL CLI with an argument array (never a shell) and stdin closed. */
export function runOpenssl(args: string[], timeoutMs: number): Promise<RunResult> {
  return new Promise((resolve) => {
    const start = Date.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    const child = spawn(OPENSSL_BIN, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ stdout, stderr, code, timedOut, durationMs: Date.now() - start });
    };
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, timeoutMs);
    child.stdout.on('data', (d) => { if (stdout.length < 1 << 20) stdout += d; });
    child.stderr.on('data', (d) => { if (stderr.length < 1 << 20) stderr += d; });
    child.on('error', (e) => { stderr += String(e); finish(null); });
    child.on('close', (code) => finish(code));
  });
}

/** True when the output of `openssl list -tls-groups` names the hybrid group. */
export function listsHybridGroup(output: string): boolean {
  return output.split(/[:\s,]+/).includes('X25519MLKEM768');
}

/** Resolves with the version line; rejects if OpenSSL is missing, older than 3.5, or cannot offer X25519MLKEM768. */
export async function assertOpenssl35(): Promise<string> {
  const r = await runOpenssl(['version'], 5000);
  const line = r.stdout.trim();
  const m = /^OpenSSL (\d+)\.(\d+)/.exec(line);
  if (!m) throw new Error(`Could not run "${OPENSSL_BIN} version": ${(r.stderr || line).trim() || 'no output'}`);
  const major = Number(m[1]);
  const minor = Number(m[2]);
  if (major < 3 || (major === 3 && minor < 5)) {
    throw new Error(`OpenSSL 3.5 or later is required (found: ${line})`);
  }
  const groups = await runOpenssl(['list', '-tls-groups'], 5000);
  if (!listsHybridGroup(groups.stdout)) {
    throw new Error(`This OpenSSL build cannot offer X25519MLKEM768 (check its FIPS/provider configuration): ${line}`);
  }
  return line;
}
