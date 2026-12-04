import { isIP } from 'node:net';
import type { Target } from './types.ts';

export class TargetError extends Error {}

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function parsePort(s: string): number {
  if (!/^\d{1,5}$/.test(s)) throw new TargetError(`Invalid port: ${s}`);
  const n = Number(s);
  if (n < 1 || n > 65535) throw new TargetError(`Port out of range: ${s}`);
  return n;
}

function validHostname(h: string): boolean {
  if (h.length === 0 || h.length > 253) return false;
  return h.split('.').every((l) => LABEL.test(l));
}

export function parseTarget(input: string): Target {
  let s = input.trim();
  if (!s) throw new TargetError('Empty target');
  let host: string;
  let port = 443;

  const scheme = /^([a-z][a-z0-9+.-]*):\/\//i.exec(s);
  if (scheme) {
    if (scheme[1].toLowerCase() !== 'https') throw new TargetError('Only https:// URLs are accepted');
    s = s.slice(scheme[0].length).split(/[/?#]/, 1)[0];
    if (!s) throw new TargetError('Missing host');
  }
  if (s.includes('@')) throw new TargetError('Credentials are not allowed in a target');

  if (s.startsWith('[')) {
    const m = /^\[([0-9a-fA-F:.]+)\](?::(\d+))?$/.exec(s);
    if (!m || isIP(m[1]) !== 6) throw new TargetError(`Invalid IPv6 target: ${s}`);
    host = m[1].toLowerCase();
    if (m[2] !== undefined) port = parsePort(m[2]);
    return { host, port, isIp: true };
  }

  const parts = s.split(':');
  if (parts.length > 2) throw new TargetError(`Invalid target (IPv6 needs brackets): ${s}`);
  host = parts[0].toLowerCase();
  if (parts.length === 2) port = parsePort(parts[1]);

  if (isIP(host) === 4) return { host, port, isIp: true };
  if (!validHostname(host)) throw new TargetError(`Invalid hostname: ${host.slice(0, 80)}`);
  return { host, port, isIp: false };
}
