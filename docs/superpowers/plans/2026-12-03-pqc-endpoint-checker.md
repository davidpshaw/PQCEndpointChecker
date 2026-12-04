# PQC Endpoint Checker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A containerised web app that checks whether TLS endpoints negotiate the X25519MLKEM768 hybrid group, following the Omnissa PQC Phase 1 "Check the endpoint" procedure, for one or many hosts at once.

**Architecture:** A dependency-free Node.js (TypeScript, run with Node's native type stripping, no build step) HTTP server exposes `POST /api/check` for one target. It runs the standard's `openssl s_client` commands via an argument array and matches exact output lines. A static page splits the pasted list, calls the API with limited concurrency, renders rows as results arrive, and exports CSV.

**Tech Stack:** Node.js 24 (`node:test`, `node:http`, `node:child_process`), TypeScript (erasable syntax only), OpenSSL 3.5.x CLI, Docker (`node:24-trixie-slim` plus the `openssl` apt package).

**Spec:** `docs/superpowers/specs/2026-12-03-pqc-endpoint-checker-design.md`

## Global Constraints

- OpenSSL CLI must be 3.5 or later; the server refuses to start otherwise (`openssl version` checked at startup). Binary path overridable with env `OPENSSL_BIN` (default `openssl`).
- Exact match strings, whole-line (`grep -Fx` semantics), not substring:
  - hybrid: `Negotiated TLS1.3 group: X25519MLKEM768`
  - x25519: `Peer Temp Key: X25519, 253 bits`
  - p256: `Peer Temp Key: ECDH, prime256v1, 256 bits`
- Commands: `s_client -connect HOST:PORT -servername HOST -tls1_3 -groups <G>` with groups `X25519MLKEM768`, `X25519`, `prime256v1`; TLS 1.2 re-check uses `-tls1_2 -groups prime256v1`. Stdin is empty (closed) so `s_client` exits.
- OpenSSL is spawned with an argument array, never a shell. Targets starting with `-` or with invalid hostname/IP/port characters are rejected before spawning.
- Omit `-servername` for IP-literal targets. Default port 443. Accepted inputs: `host`, `host:port`, `https://host[:port][/path]`, bracketed IPv6. Other schemes rejected.
- Certificates are not validated.
- Defaults: 10 s timeout per OpenSSL call; the three main checks per host run in parallel; client concurrency 5; max 100 targets per run.
- Container publishes to `127.0.0.1` only.
- No database, no persistence.
- UI styling follows the Omnissa brand design system.
- Failed-handshake lines ("Negotiated TLS1.3 group: <NULL>") must never count as a pass.

## Review Focus

1. Target string `-groups` / `host;rm -rf /` / `a b` / empty / `https://`: rejected with a clear error, OpenSSL never spawned.
2. Server that accepts TCP but never answers: the check returns `timeout` near the 10 s limit (test uses a short limit), never hangs.
3. Server that resets the connection on the hybrid ClientHello but serves classical groups: status `PATH_SUSPECT`, not `FAIL_NO_HYBRID`.
4. Pasted list with CRLF line endings, blank lines, `#` comments, duplicate hosts with different case, surrounding whitespace.
5. IPv6 literal `[::1]:8443` and IPv4 literal: parsed correctly and no `-servername` passed.

---

### Task 1: Project scaffold and target parser

**Files:**
- Create: `package.json`, `tsconfig.json`, `.gitignore`, `src/types.ts`, `src/targets.ts`, `tests/targets.test.ts`
- Run: `git init`

**Interfaces:**
- Produces (`src/types.ts`):
  - `type Target = { host: string; port: number; isIp: boolean }`
  - `type CheckName = 'hybrid' | 'x25519' | 'p256' | 'tls12_p256'`
  - `type CheckOutcome = 'pass' | 'fail' | 'timeout' | 'reset' | 'unreachable'`
  - `interface CheckResult { name: CheckName; pass: boolean; outcome: CheckOutcome; matchedLine?: string; reason: string; raw: string; durationMs: number }`
  - `type Status = 'PASS' | 'FAIL_NO_HYBRID' | 'FAIL_NO_CLASSICAL' | 'PATH_SUSPECT' | 'ERROR'`
  - `interface EndpointResult { target: string; host: string; port: number; status: Status; hint?: string; checks: CheckResult[]; tls12: CheckResult | null }`
- Produces (`src/targets.ts`): `class TargetError extends Error`; `parseTarget(input: string): Target` (lowercases host, strips brackets from IPv6, throws `TargetError`).

- [ ] **Step 1: Scaffold.** `package.json` with `"type": "module"`, scripts `test` = `node --test tests/`, `start` = `node src/server.ts`; no runtime dependencies; `devDependencies` only `@types/node` and `typescript` (used for `tsc --noEmit` type checking). `tsconfig.json` with `erasableSyntaxOnly`, `noEmit`, strict. Run `git init`.
- [ ] **Step 2: Write failing tests** in `tests/targets.test.ts` using `node:test`: asserts `parseTarget('example.com')` equals `{host:'example.com',port:443,isIp:false}`; `'Example.COM:8443'` → host lowercased, port 8443; `'https://example.com:444/path?x=1'` → port 444; `'[::1]:8443'` → `{host:'::1',port:8443,isIp:true}`; `'10.1.2.3'` → `isIp:true`; and `assert.throws(..., TargetError)` for `''`, `'https://'`, `'-groups'`, `'host;rm -rf /'`, `'a b'`, `'http://example.com'`, `'ftp://x'`, `'example.com:0'`, `'example.com:70000'`, `'example.com:abc'`, and a 254-char hostname.
- [ ] **Step 3: Run** `npm test`; expected FAIL (module missing).
- [ ] **Step 4: Implement** `parseTarget` in `src/targets.ts`. Use `new URL` only for the `https://` form; otherwise hand-parse `host[:port]` and bracketed IPv6. Hostname labels `[a-z0-9-]`, ≤63 chars each, no leading `-` on the whole string or on any label, total ≤253. Validate IP literals with `node:net` `isIP`.
- [ ] **Step 5: Run** `npm test`; expected PASS.
- [ ] **Step 6: Commit** `feat: scaffold project and target parser`.

---

### Task 2: OpenSSL runner and per-check evaluation

**Files:**
- Create: `src/openssl.ts`, `src/checks.ts`, `tests/fixtures.ts`, `tests/checks.test.ts`

**Interfaces:**
- Consumes: `Target`, `CheckName`, `CheckResult`, `CheckOutcome` from Task 1.
- Produces (`src/openssl.ts`):
  - `runOpenssl(args: string[], timeoutMs: number): Promise<{ stdout: string; stderr: string; code: number | null; timedOut: boolean; durationMs: number }>` (spawn, no shell, stdin closed, kills on timeout)
  - `assertOpenssl35(): Promise<string>` returns the version string, rejects if the major.minor is below 3.5 or the binary is missing.
- Produces (`src/checks.ts`):
  - `runCheck(name: CheckName, target: Target, timeoutMs?: number): Promise<CheckResult>`
  - `evaluateOutput(name: CheckName, run: { stdout: string; stderr: string; code: number | null; timedOut: boolean }): { pass: boolean; outcome: CheckOutcome; matchedLine?: string; reason: string }` (pure, unit-testable).
- Produces (`tests/fixtures.ts`): `startServer(opts: { groups?: string; tls?: '1.2' | '1.3'; behaviour?: 'openssl' | 'silent' | 'reset' }): Promise<{ port: number; stop(): Promise<void> }>` and `closedPort(): Promise<number>`. `openssl` behaviour spawns `openssl s_server` with a self-signed P-256 cert generated once into `$TMPDIR`; `silent` is a `node:net` server that accepts and never writes; `reset` is a `node:net` server that destroys the socket on first data.

- [ ] **Step 1: Write failing tests for `evaluateOutput`** (pure, canned strings): the exact hybrid line passes; `Negotiated TLS1.3 group: <NULL>` fails; `Negotiated TLS1.3 group NID: 0` fails; a line containing the hybrid string as a substring (`xNegotiated TLS1.3 group: X25519MLKEM768y`) fails; x25519 and p256 lines pass only on exact match; `timedOut: true` gives outcome `timeout`; stderr with `Connection refused` gives `unreachable`; stderr with `getaddrinfo`/`Name or service not known` gives `unreachable`; stderr with `Connection reset` or `unexpected eof` gives `reset`; handshake-alert output gives `fail`. (Builder: capture the real stderr wording from OpenSSL 3.5 for each case with the fixtures and use those strings.)
- [ ] **Step 2: Write failing integration tests** in `tests/checks.test.ts` using fixtures: default-list server → `runCheck('hybrid', …)` passes; `groups: 'X25519'` server → hybrid fails with outcome `fail`, `x25519` passes; `groups: 'prime256v1'` server → `p256` passes; `closedPort()` → `unreachable`; `silent` with `timeoutMs: 500` → `timeout` and `durationMs < 2000`; `reset` → `reset`; target `127.0.0.1` passes no `-servername` (assert via a `runCheck` option or by exposing `buildArgs(name: CheckName, target: Target): string[]` and testing that directly, including that the args array for `[::1]` contains `::1` unbracketed host in `-connect` as `[::1]:PORT`).
- [ ] **Step 3: Run** `npm test`; expected FAIL.
- [ ] **Step 4: Implement** `src/openssl.ts`, then `buildArgs` and `evaluateOutput` and `runCheck` in `src/checks.ts`. Whole-line match: split stdout on `\r?\n`, compare trimmed-end lines with `===`. `raw` is stdout plus stderr truncated to 8 KB. `-connect` value is `host:port`, or `[host]:port` for IPv6.
- [ ] **Step 5: Run** `npm test`; expected PASS.
- [ ] **Step 6: Commit** `feat: openssl runner and per-check evaluation`.

---

### Task 3: Endpoint verdict

**Files:**
- Create: `src/endpoint.ts`, `tests/endpoint.test.ts`

**Interfaces:**
- Consumes: `parseTarget`, `runCheck`, `CheckResult`, `EndpointResult`, `Status`.
- Produces:
  - `deriveStatus(hybrid: CheckResult, x25519: CheckResult, p256: CheckResult): { status: Status; hint?: string }` (pure)
  - `checkEndpoint(input: string, timeoutMs?: number): Promise<EndpointResult>` (runs hybrid, x25519, p256 in parallel; then `tls12_p256` only informationally; throws `TargetError` on bad input)

- [ ] **Step 1: Write failing tests for `deriveStatus`** with constructed `CheckResult`s covering every branch: hybrid pass + any classical pass → `PASS`; hybrid pass + both classical fail → `FAIL_NO_CLASSICAL`; hybrid `fail` + classical pass → `FAIL_NO_HYBRID`; hybrid `timeout` + classical pass → `PATH_SUSPECT` (hint mentions firewall/inspection and trying another network); hybrid `reset` + classical pass → `PATH_SUSPECT`; all three `unreachable`, or all `timeout`, or a mix of `unreachable`/`timeout`/`reset` with no pass → `ERROR`; hybrid `fail` and both classical `fail` → `FAIL_NO_HYBRID` with hint that no classical fallback either.
- [ ] **Step 2: Write failing integration tests** for `checkEndpoint` against fixtures: default server → `PASS` and `tls12` is populated; `groups: 'X25519'` → `FAIL_NO_HYBRID`; closed port → `ERROR`; a `tls: '1.3'`-only server → `tls12.pass === false` and status unaffected; invalid input rejects with `TargetError` and spawns nothing (assert by passing `-groups` and observing rejection time < 100 ms).
- [ ] **Step 3: Run** `npm test`; expected FAIL.
- [ ] **Step 4: Implement** `deriveStatus` and `checkEndpoint`. `EndpointResult.target` echoes the original input string.
- [ ] **Step 5: Run** `npm test`; expected PASS.
- [ ] **Step 6: Commit** `feat: endpoint verdict logic`.

---

### Task 4: HTTP server and API

**Files:**
- Create: `src/server.ts`, `tests/server.test.ts`
- Modify: none

**Interfaces:**
- Consumes: `checkEndpoint`, `assertOpenssl35`, `TargetError`.
- Produces:
  - `createApp(): http.Server` (not listening)
  - `POST /api/check` body `{ "target": string }` → `200` `EndpointResult` JSON; `400` `{ "error": string }` for `TargetError`, malformed JSON, missing/non-string target, or body over 4 KB.
  - `GET /api/health` → `{ "openssl": string }`.
  - `GET /` and `/app.js`, `/split.js`, `/style.css` served from `public/` (path traversal blocked).
  - Entry (`node src/server.ts`): calls `assertOpenssl35()` (exits non-zero with a clear message on failure), listens on `PORT` (default 8080) on `HOST` (default `127.0.0.1`; the container sets `0.0.0.0` internally).

- [ ] **Step 1: Write failing tests** starting `createApp()` on an ephemeral port: health returns an OpenSSL 3.5+ version; `POST /api/check` with a fixture default server returns `status: 'PASS'`; with `{target:'-groups'}` returns 400 with `error`; with invalid JSON returns 400; `GET /../package.json` returns 404/400, not file contents; `GET /` returns 200 HTML.
- [ ] **Step 2: Run** `npm test`; expected FAIL.
- [ ] **Step 3: Implement** with `node:http` only. Create a minimal `public/index.html` placeholder so `GET /` passes; the real page is Task 5.
- [ ] **Step 4: Run** `npm test`; expected PASS.
- [ ] **Step 5: Commit** `feat: http server and check API`.

---

### Task 5: Web UI with batching and CSV

**Files:**
- Create/replace: `public/index.html`, `public/app.js`, `public/split.js`, `public/style.css`, `tests/split.test.ts`

**Interfaces:**
- Consumes: `POST /api/check` and `EndpointResult` shape from Tasks 3–4.
- Produces (`public/split.js`, plain ES module, importable by both browser and node tests): `splitTargetList(text: string, max?: number): { targets: string[]; truncated: boolean }`: splits on `\r?\n`, trims, drops blanks and lines starting with `#`, dedupes case-insensitively keeping first occurrence, caps at `max` (default 100) and sets `truncated`.
- Produces (`public/app.js`): `runBatch(targets, concurrency = 5)` calling the API per target; `toCsv(results): string` (header `target,status,hybrid,x25519,p256,tls12_p256,hint`, RFC 4180 quoting).

- [ ] **Step 1: Write failing tests** `tests/split.test.ts`: CRLF input; blank lines; `# comment`; `Example.com` and `example.com` deduped to the first; surrounding whitespace trimmed; 150 lines yields 100 targets and `truncated: true`.
- [ ] **Step 2: Run** `npm test`; expected FAIL.
- [ ] **Step 3: Implement** `split.js`; run tests; expected PASS.
- [ ] **Step 4: Build the page.** Textarea, Check button, results table (target, status badge, hybrid / X25519 / P-256 / TLS 1.2 cells, expandable raw output per row, a pending/"checking…" state, an inline error row for a 400), CSV download button (client-side Blob), the note that results depend on where the app runs (VPN, proxy, inspection devices can drop the larger ClientHello), and a notice when the list was truncated at 100. Omnissa brand styling. Batch concurrency 5; one failed request must not stop the others.
- [ ] **Step 5: Manual check** (record in the commit message): start with `npm start`, open the page, check `pq.cloudflareresearch.com` (expect PASS), a closed port (expect ERROR), and a mixed pasted list with a bad line (expect that row to show a validation error while others complete).
- [ ] **Step 6: Commit** `feat: web UI with batch checks and CSV export`.

---

### Task 6: Docker image and README

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `README.md`
- Modify: none

**Interfaces:**
- Consumes: the server entry from Task 4.

- [ ] **Step 1: Write `Dockerfile`** from `node:24-trixie-slim`: `apt-get install -y --no-install-recommends openssl`, copy `package.json`, `src`, `public`; `ENV HOST=0.0.0.0 PORT=8080`; run as non-root; `CMD ["node","src/server.ts"]`. `.dockerignore` excludes `node_modules`, `docs`, `tests`, `.git`.
- [ ] **Step 2: Build and verify.** `docker build -t pqc-checker .`; `docker run --rm pqc-checker openssl version` must print 3.5.x. If the trixie package is not 3.5.x, switch the base to a pinned image that is, and say so in the README.
- [ ] **Step 3: Run and verify.** `docker run --rm -p 127.0.0.1:8080:8080 pqc-checker`; `curl -s localhost:8080/api/health` shows the version; `curl -s -X POST localhost:8080/api/check -d '{"target":"pq.cloudflareresearch.com"}'` returns `"status":"PASS"`.
- [ ] **Step 4: Write `README.md`**: what it checks and verdict meanings; run command; that results depend on network path; that tests need local OpenSSL 3.5+ (or run `docker run --rm -v "$PWD":/app -w /app pqc-checker-dev npm test` equivalent); that intranet deployment needs authentication and a host allowlist before exposure; that OpenSSL 4.0 prints different failed-handshake text so the image is pinned to 3.5.x; Out-of-scope list from the spec.
- [ ] **Step 5: Commit** `feat: dockerfile and README`.

---

## Self-review notes

- Spec coverage: batch input (Task 5), exact checks and verdicts (Tasks 2–3), PATH_SUSPECT (Task 3), raw output and CSV (Task 5), injection defence (Tasks 1, 4), version check (Tasks 2, 4), localhost binding and Docker (Task 6), tests with `s_server` fixtures (Task 2), intranet-auth note (Task 6).
- Types and names match across tasks (`CheckResult`, `deriveStatus`, `checkEndpoint`, `splitTargetList`).
- Open for the implementer: how TLS 1.2 acceptance is exercised in fixtures, exact OpenSSL stderr wording, CSS details.
