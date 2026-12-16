# edge-resilience-kit

Zero-dependency TypeScript primitives engineered for serverless Edge runtimes (Cloudflare Workers, Pages Functions, Deno, and Node.js 20+).

## Included Modules

1. **SQL-to-KV Failover Store (`src/failover-store.ts`):** Mirrors write mutations into a KV mirror and trips a half-open circuit breaker on primary SQL quota or runtime exceptions, serving consistent fallback reads without blocking user traffic.
2. **Protocol Buffers Binary Wire Codec (`src/proto-wire.ts`):** Encodes and decodes Base-128 `varint`, length-delimited UTF-8/byte fields, nested submessages, and unpadded Base64URL envelopes without generated `.proto` stubs or runtime bloat.
3. **Web Crypto Stateless Auth (`src/edge-jwt.ts`):** Implements `PBKDF2-SHA256` (`100,000` iterations) password hashing, constant-time byte comparison, and `HMAC-SHA256` JWT validation enforcing a minimum 32-character secret with zero fallback keys.
4. **OWASP Edge Security Hardener (`src/security-headers.ts`):** Strips spoofable reverse-proxy headers (`x-forwarded-host`, `x-real-ip`, `x-forwarded-server`) and injects strict CSP, HSTS, COOP, and frame-ancestors protections.

## System Context (C4 Level 1)

```mermaid
flowchart LR
  Client["Browser / API Client"] -->|"HTTPS Request"| Edge["Edge Worker Runtime"]
  Edge -->|"Verify Auth & Headers"| Auth["Web Crypto JWT + OWASP Headers"]
  Edge -->|"Query / Write-Through"| Store["EdgeFailoverStore"]
  Store -->|"Primary Path"| Sql["Edge SQL (D1 / SQLite)"]
  Store -->|"Circuit-Open Mirror"| Kv["Workers KV Mirror"]
```

## Quickstart

Compile with TypeScript and run the Node test suite (requires Node.js 20+ with Web Crypto):

```bash
npm run test
```

## Documentation Map (Diataxis)

- **Architecture & Circuit-Breaker Trade-Offs:** [ARCHITECTURE.md](./ARCHITECTURE.md)
- **Tutorials & Runnable Verification:** [tests/edge-resilience.test.mjs](./tests/edge-resilience.test.mjs)
- **Reference Implementation:** [src/index.ts](./src/index.ts)
