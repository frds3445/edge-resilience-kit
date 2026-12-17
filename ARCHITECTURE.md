# Architecture: edge-resilience-kit

Every primitive relies strictly on globals shared by Cloudflare `workerd` isolates and Node 22+ (`crypto.subtle`, `TextEncoder`, `DataView`, `Response`, `Headers`), avoiding Node built-in polyfills and bundler shims.

```
[Incoming Edge Request]
          |
          v
  +-----------------------+
  | edge-jwt.ts           |  strict Base64URL normalization -> header/payload parse
  |                       |  -> alg/typ check -> subtle.verify(HMAC-SHA256) -> nbf/exp check
  +-----------------------+
          |
          +-----> Primary Store Available -----> [SQL State Mutation]
          |
          +-----> Timeout / Error Fallback ----> [KV Failover Store] (bounded TTL)
          |
          v
  +-----------------------+
  | security-headers.ts   |  clones Headers, injects CSP / CORP / HSTS / nosniff
  +-----------------------+
```

## Wire and Cryptography Constraints

JWT verification rejects tokens lacking explicit `alg: "HS256"` and valid Base64URL padding prior to decoding JSON headers, closing algorithm-confusion and parser-differential classes noted in RFC 8725. Binary varint decoding enforces an upper 5-byte boundary (`shift < 35`) and nonzero field numbers so malformed inputs cannot wrap 32-bit offsets or trigger unbounded allocations.
