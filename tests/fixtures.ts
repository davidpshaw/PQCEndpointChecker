import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const OPENSSL = process.env.OPENSSL_BIN ?? 'openssl';
let certDir: string | undefined;

function ensureCert(): { cert: string; key: string } {
  if (!certDir) {
    certDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqc-fixture-'));
    execFileSync(OPENSSL, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', path.join(certDir, 'k.pem'), '-out', path.join(certDir, 'c.pem'), '-days', '2', '-subj', '/CN=localhost'],
      { stdio: 'ignore' });
  }
  return { cert: path.join(certDir, 'c.pem'), key: path.join(certDir, 'k.pem') };
}

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
    s.on('error', reject);
  });
}

export const closedPort = freePort;

export interface Fixture { port: number; stop(): Promise<void> }
export interface ServerOpts {
  groups?: string;
  tls?: '1.2' | '1.3';
  behaviour?: 'openssl' | 'silent' | 'reset' | 'reset-large-hello' | 'http';
}

function waitListening(port: number): Promise<void> {
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 5000;
    const attempt = () => {
      const c = net.connect(port, '127.0.0.1');
      c.once('connect', () => { c.destroy(); resolve(); });
      c.once('error', () => {
        c.destroy();
        if (Date.now() > deadline) reject(new Error('fixture server did not start'));
        else setTimeout(attempt, 50);
      });
    };
    attempt();
  });
}

/** A middlebox that resets any connection whose first packet is a large (hybrid-sized) ClientHello, else forwards to a real s_server. */
async function startLargeHelloDropper(opts: ServerOpts): Promise<Fixture> {
  const backend = await startServer({ groups: opts.groups, tls: opts.tls });
  const port = await freePort();
  const sockets = new Set<net.Socket>();
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on('error', () => {});
    client.on('close', () => sockets.delete(client));
    client.once('data', (first) => {
      if (first.length > 1000) return client.resetAndDestroy();
      const up = net.connect(backend.port, '127.0.0.1');
      sockets.add(up);
      up.on('error', () => client.destroy());
      up.on('close', () => sockets.delete(up));
      up.write(first);
      client.pipe(up);
      up.pipe(client);
    });
  });
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
  return {
    port,
    stop: async () => {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
      await backend.stop();
    },
  };
}

export async function startServer(opts: ServerOpts = {}): Promise<Fixture> {
  const behaviour = opts.behaviour ?? 'openssl';
  if (behaviour === 'reset-large-hello') return startLargeHelloDropper(opts);
  const port = await freePort();
  if (behaviour === 'openssl') {
    const { cert, key } = ensureCert();
    const args = ['s_server', '-accept', String(port), '-cert', cert, '-key', key];
    if (opts.tls) args.push(opts.tls === '1.3' ? '-tls1_3' : '-tls1_2');
    if (opts.groups) args.push('-groups', opts.groups);
    // s_server exits on stdin EOF, so keep stdin open (a pipe nobody writes to).
    const child: ChildProcess = spawn(OPENSSL, args, { stdio: ['pipe', 'ignore', 'ignore'] });
    await waitListening(port);
    return {
      port,
      stop: () => new Promise((resolve) => {
        if (child.exitCode !== null || child.signalCode !== null) return resolve();
        child.once('exit', () => resolve());
        child.kill('SIGKILL');
      }),
    };
  }
  const sockets = new Set<net.Socket>();
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on('error', () => {});
    sock.on('close', () => sockets.delete(sock));
    if (behaviour === 'http') sock.once('data', () => sock.end('HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n'));
    if (behaviour === 'reset') sock.once('data', () => sock.resetAndDestroy());
  });
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
  return {
    port,
    stop: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      server.close(() => resolve());
    }),
  };
}
