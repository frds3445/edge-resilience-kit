# Architecture Overview (`edge-resilience-kit`)

## C4 Level 2: Edge Failover State Machine

```mermaid
stateDiagram-v2
  [*] --> Closed: "Primary SQL Healthy"
  Closed --> Open: "Quota / Network Error (Cooldown 30s)"
  Open --> HalfOpen: "now() >= openUntilEpochMs"
  HalfOpen --> Closed: "Primary SQL Probe Succeeds"
  HalfOpen --> Open: "Probe Fails (Extend Cooldown)"
```

## Engineering Invariants

1. **Zero Secret Fallback Policy (`src/edge-jwt.ts`):**
   `requireHighEntropySecret()` rejects any HMAC signing key shorter than 32 characters (`MIN_SECRET_LENGTH = 32`), failing fast rather than silently falling back to a default key when environment bindings are misconfigured.
2. **Write-Through Consistency Before Primary Commit (`src/failover-store.ts`):**
   `writeThrough()` persists mutations into `KVMirrorStore` before dispatching the SQL statement so that a primary quota exhaustion or transient SQL failure leaves the secondary KV snapshot up to date immediately.
3. **Wire-Format Bounds Checking (`src/proto-wire.ts`):**
   `readNextWireField()` checks payload lengths against `buffer.length` prior to slicing via `subarray()`, preventing out-of-bounds allocations on malformed binary streams.
4. **Reverse-Proxy Header Hygiene (`src/security-headers.ts`):**
   `sanitizeForwardedHeaders()` deletes untrusted upstream `x-forwarded-host`, `x-forwarded-server`, `x-forwarded-for`, and `x-real-ip` headers before re-binding `x-forwarded-proto: https` and the edge-verified client IP.
