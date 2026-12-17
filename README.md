# edge-resilience-kit

[![CI](https://github.com/frds3445/edge-resilience-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/frds3445/edge-resilience-kit/actions/workflows/ci.yml)

Zero-dependency TypeScript primitives built on Web Standard APIs for Cloudflare Workers and Node 22+: KV/SQLite failover storage, bounded binary Protocol Buffers codecs, RFC 8725 Web Crypto JWT / PBKDF2 authentication, and response security header injection.

## Modules and Security Hardening

| Module | File | Guarantees |
| :--- | :--- | :--- |
| Failover store | `src/failover-store.ts` | Circuits writes to backup KV storage with bounded key TTLs when primary SQL connections time out or return transient errors |
| Binary protobuf codec | `src/proto-wire.ts` | Encodes and decodes varints and length-delimited wire fields (`TextEncoder` / `DataView`) with a 5-byte 32-bit varint limit, non-zero field-number validation, and strict payload bounds checking |
| Web Crypto JWT & PBKDF2 | `src/edge-jwt.ts` | Validates Base64URL padding prior to `atob`, verifies HMAC-SHA256 signatures via constant-time `crypto.subtle.verify`, enforces `alg === "HS256"` and `typ === "JWT"`, checks finite numeric `exp` and optional `nbf` claims (RFC 8725), and derives salted 100,000-iteration PBKDF2-SHA256 password digests with constant-length hex validation |
| Security header policy | `src/security-headers.ts` | Attaches strict Content-Security-Policy, HSTS preload, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cross-Origin-Resource-Policy: same-origin`, and `upgrade-insecure-requests` without mutable global defaults |

## Verification

```bash
npm install
npm test
```

`tests/edge-resilience.test.mjs` compiles with strict TypeScript (`ES2022` / `NodeNext`) and runs 6 unit tests covering failover promotion on primary timeout, binary protobuf round-trips and malformed varint rejection, RFC 8725 JWT `alg: none` and expired/unpadded token rejection, PBKDF2 constant-time hex verification, and immutable security header cloning.

## Operational Boundaries and Non-Goals

`src/edge-jwt.ts` targets symmetric `HS256` HMAC validation where signing secrets reside strictly inside KMS or Worker secret bindings; asymmetric JWKS discovery (`RS256` / `ES256`) and key rotation endpoints are outside the zero-dependency scope of this library. Binary protobuf parsing handles canonical scalar and length-delimited fields up to 32-bit wire lengths and does not implement dynamic `.proto` schema reflection or `packed` repeated floating-point extension tables.

## Security Policy

Report timing-channel findings, token validation flaws, or header bypasses per [SECURITY.md](SECURITY.md).
