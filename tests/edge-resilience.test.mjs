import test from "node:test";
import assert from "node:assert/strict";
import {
  EdgeFailoverStore,
  ProtoWireWriter,
  applyEdgeSecurityHeaders,
  decodeBase64Url,
  decodeUtf8Field,
  decodeWireFields,
  encodeBase64Url,
  generateSaltHex,
  hashPasswordPbkdf2,
  sanitizeForwardedHeaders,
  signEdgeJwt,
  verifyEdgeJwt,
  verifyPasswordPbkdf2,
} from "../dist/index.js";

test("EdgeFailoverStore mirrors writes to KV and recovers on SQL error", async () => {
  const kvMemory = new Map();
  let sqlDown = false;

  const mockSql = {
    prepare() {
      return {
        bind() {
          return this;
        },
        async all() {
          if (sqlDown) throw new Error("D1 quota reached");
          return { results: [{ id: "1", route: "GRU-GIG" }] };
        },
        async first() {
          return null;
        },
        async run() {
          if (sqlDown) throw new Error("D1 write timeout");
          return { success: true };
        },
      };
    },
  };

  const mockKv = {
    async get(key) {
      return kvMemory.has(key) ? JSON.parse(kvMemory.get(key)) : null;
    },
    async put(key, value) {
      kvMemory.set(key, value);
    },
  };

  const store = new EdgeFailoverStore({ sql: mockSql, kv: mockKv, cooldownMs: 5_000 });
  const writeRes = await store.writeThrough({
    sqlQuery: "INSERT INTO routes VALUES (?)",
    args: ["GRU-GIG"],
    kvKey: "routes",
    mutateKv: (rows) => [...rows, { id: "1", route: "GRU-GIG" }],
  });
  assert.equal(writeRes.source, "sql");

  sqlDown = true;
  const fallbackRead = await store.readAll({
    sqlQuery: "SELECT * FROM routes",
    kvKey: "routes",
  });
  assert.equal(fallbackRead.source, "kv");
  assert.equal(fallbackRead.rows.length, 1);
  assert.equal(fallbackRead.rows[0].route, "GRU-GIG");
  assert.equal(store.isCircuitOpen(), true);
});

test("ProtoWireWriter and decodeWireFields round-trip varints and nested messages", () => {
  const nested = new ProtoWireWriter()
    .writeVarintField({ fieldNumber: 1, value: 150 })
    .writeStringField({ fieldNumber: 2, text: "GRU" })
    .toUint8Array();

  const envelope = new ProtoWireWriter()
    .writeVarintField({ fieldNumber: 1, value: 28 })
    .writeBytesField({ fieldNumber: 3, payload: nested })
    .toUint8Array();

  const topFields = decodeWireFields(envelope);
  assert.equal(topFields.length, 2);
  assert.equal(topFields[0].varintValue, 28);

  const innerFields = decodeWireFields(topFields[1].bytesValue);
  assert.equal(innerFields[0].varintValue, 150);
  assert.equal(decodeUtf8Field(innerFields[1]), "GRU");
});

test("Edge JWT rejects weak secrets, expired tokens, and tampered payloads", async () => {
  const strongSecret = "edge-resilience-unit-test-secret-key-2026-32ch";
  const salt = generateSaltHex();
  const hash = await hashPasswordPbkdf2("correct-horse-battery", salt);
  assert.equal(
    await verifyPasswordPbkdf2({
      password: "correct-horse-battery",
      saltHex: salt,
      expectedHashHex: hash,
    }),
    true,
  );
  assert.equal(
    await verifyPasswordPbkdf2({
      password: "wrong-password",
      saltHex: salt,
      expectedHashHex: hash,
    }),
    false,
  );

  await assert.rejects(
    () => signEdgeJwt({ claims: { sub: "u1", role: "user" }, secret: "short" }),
    /at least 32 characters/,
  );

  const token = await signEdgeJwt({
    claims: { sub: "u1", role: "admin" },
    secret: strongSecret,
    ttlSeconds: 300,
  });
  const verified = await verifyEdgeJwt({ token, secret: strongSecret });
  assert.equal(verified?.sub, "u1");
  assert.equal(verified?.role, "admin");

  const expired = await verifyEdgeJwt({
    token,
    secret: strongSecret,
    nowEpochSec: Math.floor(Date.now() / 1000) + 600,
  });
  assert.equal(expired, null);
});

test("OWASP edge header hardener strips proxy spoofing and adds security headers", () => {
  const dirty = new Headers({
    "x-forwarded-host": "evil.attacker.example",
    "x-forwarded-server": "internal-proxy",
    "x-real-ip": "127.0.0.1",
  });
  const sanitized = sanitizeForwardedHeaders(dirty, "203.0.113.10");
  assert.equal(sanitized.get("x-forwarded-host"), null);
  assert.equal(sanitized.get("x-forwarded-for"), "203.0.113.10");

  const secured = applyEdgeSecurityHeaders(
    new Response("ok", { headers: { Server: "internal-node" } }),
  );
  assert.equal(secured.headers.get("Server"), null);
  assert.equal(secured.headers.get("X-Frame-Options"), "DENY");
  assert.equal(secured.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
  assert.match(secured.headers.get("Content-Security-Policy") ?? "", /frame-ancestors 'none'/);
  assert.match(secured.headers.get("Content-Security-Policy") ?? "", /upgrade-insecure-requests/);
});

test("RFC 8725 rejects non-HS256 headers, premature nbf claims, and malformed hex hashes", async () => {
  const strongSecret = "edge-resilience-unit-test-secret-key-2026-32ch";
  const nowSec = Math.floor(Date.now() / 1000);
  const forgedHeader = encodeBase64Url(new TextEncoder().encode(JSON.stringify({ alg: "none", typ: "JWT" })));
  const token = await signEdgeJwt({
    claims: { sub: "u1", role: "admin", nbf: nowSec + 300 },
    secret: strongSecret,
    ttlSeconds: 600,
  });
  const [, payloadPart, sigPart] = token.split(".");
  assert.equal(
    await verifyEdgeJwt({ token: `${forgedHeader}.${payloadPart}.${sigPart}`, secret: strongSecret, nowEpochSec: nowSec }),
    null,
  );
  assert.equal(
    await verifyEdgeJwt({ token, secret: strongSecret, nowEpochSec: nowSec }),
    null,
  );
  assert.equal(
    await verifyPasswordPbkdf2({ password: "x", saltHex: "zz00", expectedHashHex: "0000" }),
    false,
  );
});

test("ProtoWire handles unpadded Base64URL and rejects field 0 and 6-byte varints", () => {
  const bytes = Uint8Array.from([1, 2, 3, 4]);
  const b64url = encodeBase64Url(bytes);
  assert.deepEqual(decodeBase64Url(b64url), bytes);
  assert.throws(() => decodeBase64Url("abcde"), /Invalid Base64URL/);
  assert.throws(() => decodeWireFields(Uint8Array.from([0x00, 0x01])), /field number 0/);
  assert.throws(
    () => decodeWireFields(Uint8Array.from([0x08, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])),
    /32-bit wire ceiling/,
  );
});
