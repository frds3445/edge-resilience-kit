// Stateless Edge authentication via Web Crypto PBKDF2-SHA256 and strict HMAC-SHA256 JWT tokens.
// Enforces explicit high-entropy secret configuration with zero insecure hardcoded fallbacks.

import { decodeBase64Url, encodeBase64Url } from "./proto-wire.js";

export interface JwtClaimsPayload {
  sub: string;
  role: string;
  exp: number;
  [key: string]: unknown;
}

export interface SignJwtInput {
  claims: Omit<JwtClaimsPayload, "exp">;
  secret: string;
  ttlSeconds?: number;
}

export interface VerifyJwtInput {
  token: string;
  secret: string;
  nowEpochSec?: number;
}

export interface VerifyPasswordInput {
  password: string;
  saltHex: string;
  expectedHashHex: string;
}

const PBKDF2_ITERATIONS = 100_000;
const MIN_SECRET_LENGTH = 32;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function requireHighEntropySecret(secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length < MIN_SECRET_LENGTH) {
    throw new Error(`JWT secret must be at least ${MIN_SECRET_LENGTH} characters.`);
  }
  return trimmed;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  const validated = requireHighEntropySecret(secret);
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(validated),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export function generateSaltHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export async function hashPasswordPbkdf2(password: string, saltHex: string): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"],
  );
  const saltBytes = hexToBytes(saltHex);
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes.buffer as ArrayBuffer,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    256,
  );
  return bytesToHex(new Uint8Array(derivedBits));
}

export async function verifyPasswordPbkdf2(input: VerifyPasswordInput): Promise<boolean> {
  const computed = await hashPasswordPbkdf2(input.password, input.saltHex);
  if (computed.length !== input.expectedHashHex.length) return false;
  let diff = 0;
  for (let i = 0; i < computed.length; i++) {
    diff |= computed.charCodeAt(i) ^ input.expectedHashHex.charCodeAt(i);
  }
  return diff === 0;
}

export async function signEdgeJwt(input: SignJwtInput): Promise<string> {
  const headerB64 = encodeBase64Url(encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const exp = Math.floor(Date.now() / 1000) + (input.ttlSeconds ?? 7 * 24 * 60 * 60);
  const payloadB64 = encodeBase64Url(encoder.encode(JSON.stringify({ ...input.claims, exp })));
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await importHmacKey(input.secret);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput));
  return `${signingInput}.${encodeBase64Url(new Uint8Array(sig))}`;
}

export async function verifyEdgeJwt(input: VerifyJwtInput): Promise<JwtClaimsPayload | null> {
  const parts = input.token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  try {
    const key = await importHmacKey(input.secret);
    const sigBytes = decodeBase64Url(sigB64);
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes.buffer as ArrayBuffer,
      encoder.encode(`${headerB64}.${payloadB64}`),
    );
    if (!valid) return null;
    const payload = JSON.parse(decoder.decode(decodeBase64Url(payloadB64))) as JwtClaimsPayload;
    const nowSec = input.nowEpochSec ?? Math.floor(Date.now() / 1000);
    return typeof payload.exp === "number" && payload.exp >= nowSec ? payload : null;
  } catch {
    return null;
  }
}
