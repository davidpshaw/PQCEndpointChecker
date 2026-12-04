# PQC Endpoint Checker: Design

Status: awaiting approval. Source standard: "PQC Phase 1: X25519MLKEM768 hybrid key exchange" (the PDF the user supplied), section "Check the endpoint".

## Intent

Omnissa product teams must enable the X25519MLKEM768 hybrid TLS 1.3 key-exchange group on every TLS endpoint (PSEC-500). The user wants a small web app to audit their own servers against that standard: paste hosts, see which endpoints negotiate the hybrid group, which only fall back to classical groups, and which are unreachable. It automates the standard's manual `openssl s_client` checks so the audit is repeatable and the evidence (raw OpenSSL output) is visible.

## Goals

- Check one or many endpoints (pasted list, one per line) in a single run.
- For each endpoint, run exactly the standard's checks and report PASS / FAIL with reasons.
- Show the raw OpenSSL output per check so a human can verify the verdict.
- Distinguish "endpoint does not offer the group" from "something on the path broke the handshake" (the standard warns that firewalls and inspection devices can drop the larger ClientHello).
- Export results as CSV.
- Run locally in Docker on the user's laptop now; be deployable on the intranet later.

## Non-goals

- Client-side checks (the standard's test-server procedure).
- Inspecting configuration: Java, Go, Python, .NET, FIPS-module versions, AWS ALB policies, nginx/HAProxy config. Black-box endpoint behaviour only.
- Post-quantum certificates or signatures (ML-DSA). Key exchange only.
- Packet capture, history, database, scheduled scans, accounts.
- Certificate validation. The audit is about key exchange; unreachable-cert or self-signed endpoints must still be checkable.

## Anti-goals

- A false PASS. The standard warns that a loose match passes on a failed handshake ("Negotiated TLS1.3 group: <NULL>"). Matching must be the exact full line.
- Silently treating a network error as "no PQC".
- Becoming an open proxy: shell injection or argument injection through the target string.

## Constraints

- Backend must use OpenSSL 3.5 or later (container base image provides it, e.g. Debian trixie or Alpine 3.22). Check `openssl version` at startup and refuse to start, or show a prominent error, if older.
- Must follow the standard's commands and exact match strings:
  - Hybrid: `openssl s_client -connect HOST:PORT -servername HOST -tls1_3 -groups X25519MLKEM768`, pass only on the line `Negotiated TLS1.3 group: X25519MLKEM768`.
  - Classical X25519: `-groups X25519`, exact line `Peer Temp Key: X25519, 253 bits`.
  - Classical P-256: `-groups prime256v1`, exact line `Peer Temp Key: ECDH, prime256v1, 256 bits`.
  - If TLS 1.2 is accepted, repeat the P-256 check with `-tls1_2`.
  - OpenSSL 4.0 prints a different failed-handshake line ("Negotiated TLS1.3 group NID: 0"); the builder should keep the base image pinned to 3.5.x and note this.
- Verdict rules from the standard: hybrid check fails means the endpoint does not offer the group. Both classical checks failing means no classical fallback (also a failure). One classical pass is enough.
- Run OpenSSL via an argument array, never a shell. Reject targets that start with `-` or contain characters invalid in a hostname, IP literal or port.
- Network results depend on where the app runs (VPN, proxy, inspection). The UI must say so.

## Approaches considered

1. **Web server shelling out to `openssl s_client` (chosen by the user).** Most faithful to the standard; raw output easy to show. Cost: depends on OpenSSL's text output, mitigated by pinning the version and exact-line matching.
2. Python 3.15 `ssl` module with `set_groups()` / `group()`. No text parsing, but Python 3.15 is new and the module does not expose the classical "Peer Temp Key" lines, so the checks would diverge from the standard.
3. Node.js built-in TLS. Not confident it can offer only the hybrid group or report the negotiated group name. Rejected.

## Design

### Shape

One Docker container: a Node.js (TypeScript) HTTP server plus a static HTML page. No database. Port published to `127.0.0.1` only.

### API

`POST /api/check` with `{ "target": "<url or host[:port]>" }` returns one endpoint's result as JSON. The browser runs the batch: it splits the textarea, calls the API per target with a small client-side concurrency limit, and fills in rows as results arrive (progress for free; server stays stateless).

### Input parsing

Accepts `host`, `host:port`, `https://host[:port][/path]`, bracketed IPv6. Default port 443. Rejects other schemes. For IP-literal targets, omit `-servername`. Duplicates are collapsed. Blank lines and `#` comment lines are ignored.

### Result per endpoint

- `target`, resolved `host`, `port`
- `status`: one of
  - `PASS`: hybrid check passed and at least one classical check passed.
  - `FAIL_NO_HYBRID`: handshake works with a classical group but the hybrid group was not negotiated.
  - `FAIL_NO_CLASSICAL`: hybrid passed but neither X25519 nor P-256 passed (the standard calls this a failure).
  - `PATH_SUSPECT`: hybrid attempt timed out or the connection was reset while a classical check succeeded. Hint text: possible firewall or inspection device dropping the larger ClientHello, or run from another network.
  - `ERROR`: DNS failure, connection refused, or timeout on all checks.
- Per-check records: name, pass boolean, exact matched line or reason, raw stdout/stderr (truncated), duration.
- TLS 1.2 P-256 re-check, informational only, does not change `status`. How "accepts TLS 1.2" is detected is left to the builder (suggested: a plain `-tls1_2` handshake succeeding).

### UI

Single page: textarea, "Check" button, results table (one row per endpoint: status badge, hybrid / X25519 / P-256 / TLS 1.2 cells), expandable raw output per row, CSV download, and a note about network-path dependence. Styling follows the Omnissa brand design system.

### Operational

- Per-OpenSSL-call timeout (suggested 10 s), with the three checks per host run in parallel.
- Max targets per run (suggested 100) and client concurrency (suggested 5 hosts at a time).
- Connections to private and internal addresses are allowed (that is the purpose).
- Intranet deployment later requires authentication and probably a host allowlist, because the service makes outbound connections to user-chosen hosts. Out of scope for v1; documented in the README.

### Testing

Automated tests against local `openssl s_server` fixtures with a self-signed cert: hybrid-only server (PASS path needs hybrid plus classical, so also a server with the default list), classical-only server (`-groups X25519`: FAIL_NO_HYBRID), P-256-only server, closed port (ERROR), and a silent socket (timeout). Parser tests for input forms and injection attempts (`-foo`, `host;rm`, spaces). Manual smoke test against `pq.cloudflareresearch.com`, which the standard itself uses as a known hybrid endpoint.

## Left to the builder

Project layout and test runner, exact CSS, the TLS 1.2 detection method, wording of hint text, README.

## Assumptions (labelled)

- Limits and timeouts above are suggestions, not user decisions.
- Node.js/TypeScript and the single-page layout are the assistant's calls.
- Data unavailable: whether the user's targets include IP-literal endpoints, SNI-required virtual hosts behind load balancers beyond the hostname itself, or non-443 ports; the design handles them generically.
