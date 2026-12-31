import { normalizeApiBase, parseEnvFile, renderHeaders } from "./cf-config.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

test("the API base is reduced to its origin", () => {
  assert.equal(normalizeApiBase(" https://API.example.com/ "), "https://api.example.com");
  assert.equal(normalizeApiBase("https://api.example.com:443"), "https://api.example.com");
  assert.equal(normalizeApiBase("https://api.example.com:8443"), "https://api.example.com:8443");
  assert.equal(normalizeApiBase("http://localhost:8787"), "http://localhost:8787");
  assert.equal(normalizeApiBase("http://127.0.0.1:8787"), "http://127.0.0.1:8787");
});

test("anything that is not a bare https origin is refused", () => {
  for (const bad of [
    undefined,
    "",
    "  ",
    "api.example.com",
    "http://api.example.com",
    "ftp://api.example.com",
    "https://api.example.com/v1",
    "https://u:p@api.example.com",
    "https://api.example.com/?x=1",
    "https://api.example.com/#x",
  ]) {
    assert.throws(() => normalizeApiBase(bad), /^Error: NEXT_PUBLIC_API_BASE /, String(bad));
  }
});

test("connect-src allows the console, the API and its WebSocket, and nothing else", () => {
  const csp = (origin) =>
    renderHeaders(origin)
      .split("\n")
      .find((line) => line.startsWith("  Content-Security-Policy: "));
  assert.ok(
    csp("https://api.example.com").endsWith("; connect-src 'self' https://api.example.com wss://api.example.com"),
  );
  assert.ok(csp("http://localhost:8787").endsWith("connect-src 'self' http://localhost:8787 ws://localhost:8787"));
});

test("the _headers file keeps to Cloudflare's format", () => {
  const lines = renderHeaders("https://api.example.com").split("\n");
  const rules = lines.filter((line) => line && !line.startsWith(" "));
  assert.deepEqual(rules, ["/*", "/_next/static/*"]);
  for (const line of lines) {
    assert.ok(line.length < 2000);
    if (line.startsWith(" ")) assert.match(line, /^ {2}[A-Za-z-]+: \S/);
  }
});

test("the env file reader takes KEY=VALUE lines only", () => {
  assert.deepEqual(parseEnvFile('# c\nNEXT_PUBLIC_API_BASE = "https://a.example"\n\nX=1\nbad line\n#Y=2\n'), {
    NEXT_PUBLIC_API_BASE: "https://a.example",
    X: "1",
  });
});
