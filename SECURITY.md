# Security Policy

## Scope

This repository contains zero-dependency Web Standard primitives for Cloudflare Workers edge backends: KV/SQLite failover buffering, bounded binary Protocol Buffers codecs, RFC 8725 HMAC-SHA256 JWT / PBKDF2 Web Crypto verification, and response security header injection.

## Supported Versions

Only the current tip of the `main` branch receives security updates.

## Reporting a Vulnerability

Do not publish unpatched flaws involving timing side-channels, token claim validation (`alg`, `typ`, `nbf`, `exp`), protobuf length-prefixed buffer boundaries, or header injection in public issues.

Report findings privately via GitHub Private Vulnerability Reporting or send details to `frds3445@gmail.com` / `security@kalopsia.me`, including the affected TypeScript module, payload sample, runtime (`workerd` or Node.js version), and impact description.

Triage acknowledgement is provided within 72 hours, and verified fixes ship with unit regression tests prior to release notes.
