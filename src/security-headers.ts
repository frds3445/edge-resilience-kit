// OWASP HTTP security header hardener and untrusted proxy header sanitizer for Edge Workers.

export interface EdgeSecurityPolicyOptions {
  contentSecurityPolicy?: string;
  stripServerFingerprint?: boolean;
}

export const DEFAULT_STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
  "upgrade-insecure-requests",
].join("; ");

export const BASE_EDGE_SECURITY_HEADERS: Record<string, string> = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "X-XSS-Protection": "0",
};

const SPOOFABLE_PROXY_HEADERS = [
  "x-forwarded-server",
  "x-forwarded-host",
  "x-forwarded-for",
  "x-real-ip",
];

export function sanitizeForwardedHeaders(incoming: Headers, trustedClientIp?: string): Headers {
  const clean = new Headers(incoming);
  for (const headerName of SPOOFABLE_PROXY_HEADERS) {
    clean.delete(headerName);
  }
  clean.set("x-forwarded-proto", "https");
  if (trustedClientIp) {
    clean.set("x-forwarded-for", trustedClientIp);
  }
  return clean;
}

export function applyEdgeSecurityHeaders(
  response: Response,
  options: EdgeSecurityPolicyOptions = {},
): Response {
  const headers = new Headers(response.headers);
  const csp = options.contentSecurityPolicy ?? DEFAULT_STRICT_CSP;
  if (!headers.has("Content-Security-Policy")) {
    headers.set("Content-Security-Policy", csp);
  }
  for (const [key, value] of Object.entries(BASE_EDGE_SECURITY_HEADERS)) {
    if (!headers.has(key)) {
      headers.set(key, value);
    }
  }
  if (options.stripServerFingerprint !== false) {
    headers.delete("Server");
    headers.delete("X-Powered-By");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}
