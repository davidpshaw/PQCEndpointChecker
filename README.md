# PQC Endpoint Checker

Checks whether TLS endpoints negotiate the `X25519MLKEM768` hybrid key-exchange group, following the "Check the endpoint" procedure of the Omnissa PQC Phase 1 standard. Paste one or many endpoints, get a verdict per endpoint, expand the raw OpenSSL output, export CSV.

## Run

```sh
docker build -t pqc-checker .
docker run --rm -p 127.0.0.1:38080:8080 pqc-checker
# open http://127.0.0.1:38080
```

Or with Compose: `docker compose up --build` (stop with `docker compose down`). In VS Code, the **Run and Debug** panel has "PQC checker: docker compose up --build" and "…down" entries (`.vscode/launch.json`).

Without Docker (needs the OpenSSL 3.5+ CLI and Node.js 24+): `npm start`. Override the OpenSSL binary with `OPENSSL_BIN=/path/to/openssl`.

## What it checks

For each endpoint, three TLS 1.3 handshakes run in parallel, each offering one group, and the output is matched **as an exact whole line**:

| Check | Offers | Passes on |
|---|---|---|
| hybrid | `X25519MLKEM768` | `Negotiated TLS1.3 group: X25519MLKEM768` |
| x25519 | `X25519` | `Peer Temp Key: X25519, 253 bits` |
| p256 | `prime256v1` | `Peer Temp Key: ECDH, prime256v1, 256 bits` |

If the endpoint is reachable, a TLS 1.2 `prime256v1` re-check runs too; it is informational and never changes the verdict.

| Status | Meaning |
|---|---|
| `PASS` | Hybrid negotiated and at least one classical group works |
| `FAIL_NO_HYBRID` | The endpoint does not negotiate the hybrid group |
| `FAIL_NO_CLASSICAL` | Hybrid works but neither X25519 nor P-256 does (no classical fallback) |
| `PATH_SUSPECT` | Hybrid timed out or was reset while classical worked: a firewall or inspection device may be dropping the larger ClientHello. Retry from another network |
| `ERROR` | Host unreachable, refused, blocked, or every check timed out or was reset |

## Caveats

- **Results depend on where the app runs.** VPNs, proxies and inspection devices can break the hybrid handshake.
- Certificates are not validated; this audits key exchange only. Post-quantum certificates, client-side checks, FIPS modules and product configuration are out of scope.
- The container image is pinned to OpenSSL 3.5.x. OpenSSL 4.0 prints different failed-handshake text; the exact-line matching still never passes a failed handshake, but the image base should stay on 3.5.x.
- Limits: 100 endpoints per run and 5 checked at a time (browser side), at most 10 endpoint checks at once server side (`MAX_CONCURRENT_CHECKS`), 10 s per OpenSSL call.
- The server only answers requests whose `Host` is `localhost`, `127.0.0.1` or `[::1]` and rejects cross-origin and non-JSON requests (defence against other web pages driving it through your browser). To serve under another name set `ALLOWED_HOSTS=name1,name2`.
- **Before deploying on the intranet:** the service makes outbound TLS connections to any host a user types. Put authentication in front of it and add a host allowlist. The container binds `127.0.0.1` only in the command above.

## Tests

`npm test` (needs a local OpenSSL 3.5+ CLI; fixtures start `openssl s_server` with a throwaway self-signed certificate).

## Status of this build

The Dockerfile has not been built or run yet (no Docker available where it was written). The app and tests were exercised against OpenSSL 4.0.3 locally. Confirm `docker run --rm pqc-checker openssl version` prints 3.5.x; the server also refuses to start on anything older.
