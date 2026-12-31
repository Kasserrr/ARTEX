const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Validates NEXT_PUBLIC_API_BASE for a split build and returns its origin (scheme://host[:port]). */
export function normalizeApiBase(raw) {
  const value = (raw ?? "").trim();
  if (!value) {
    throw new Error("NEXT_PUBLIC_API_BASE is required for the Cloudflare build, for example https://api.example.com");
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error("NEXT_PUBLIC_API_BASE is not a URL; use scheme://host[:port]");
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname))) {
    throw new Error("NEXT_PUBLIC_API_BASE must use https:// (http:// is accepted for localhost only)");
  }
  if (url.username || url.password || url.search || url.hash || url.pathname !== "/") {
    throw new Error("NEXT_PUBLIC_API_BASE must be an origin only: scheme://host[:port], no path, query or credentials");
  }
  return url.origin;
}

/** The Cloudflare `_headers` file: the console's security headers plus the API origin in connect-src. */
export function renderHeaders(apiOrigin) {
  const wsOrigin = apiOrigin.replace(/^http/, "ws");
  const csp = [
    "frame-ancestors 'self'",
    "img-src 'self' data: blob:",
    `connect-src 'self' ${apiOrigin} ${wsOrigin}`,
  ].join("; ");
  return [
    "/*",
    "  X-Content-Type-Options: nosniff",
    "  Referrer-Policy: same-origin",
    "  X-Frame-Options: SAMEORIGIN",
    "  Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "  Cross-Origin-Opener-Policy: same-origin",
    "  Cross-Origin-Resource-Policy: same-origin",
    `  Content-Security-Policy: ${csp}`,
    "",
    "/_next/static/*",
    "  Cache-Control: public, max-age=31536000, immutable",
    "",
  ].join("\n");
}

/** KEY=VALUE lines of an env file; blank lines and # comments are skipped, surrounding quotes dropped. */
export function parseEnvFile(text) {
  const env = {};
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
    if (!match || line.trimStart().startsWith("#")) continue;
    env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, "$2");
  }
  return env;
}
