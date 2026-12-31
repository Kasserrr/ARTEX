import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

// NEXT_PUBLIC_API_BASE: the one place that decides which origin the console
// calls (src/lib/api-fetch.ts), and the WebSocket built on it.
const transpile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
const apiFetchSource = transpile("../src/lib/api-fetch.ts");
const resourceSocketSource = transpile("../src/lib/resource-socket.ts");

function load({ env, protocol = "https:", host = "console.test" } = {}) {
  const requests = [];
  const sockets = [];
  const api = {};
  const socket = {};
  const globals = {
    window: { location: { protocol, host } },
    localStorage: { getItem: () => "synthetic-session" },
    Headers,
    fetch: async (url, init) => {
      requests.push({ url, init });
      return { status: 200, ok: true };
    },
    WebSocket: class {
      constructor(...args) {
        sockets.push(args);
      }
    },
    // Without env there is no `process` global at all, as in scripts/upload.test.mjs.
    ...(env ? { process: { env } } : {}),
  };
  const modules = {
    "@/i18n": { t: (key) => key },
    "@/lib/auth": { clearSession: () => assert.fail("unexpected sign-out") },
    "@/lib/api-fetch": api,
  };
  const require = (name) => modules[name] ?? assert.fail(`Unexpected import: ${name}`);
  vm.runInNewContext(apiFetchSource, { ...globals, exports: api, require });
  vm.runInNewContext(resourceSocketSource, { ...globals, exports: socket, require });
  return { ...api, ...socket, requests, sockets };
}

const RESOURCES = "/api/system/resources/ws";

test("without a base every URL stays on the console's own origin", async () => {
  for (const env of [undefined, {}, { NEXT_PUBLIC_API_BASE: "" }, { NEXT_PUBLIC_API_BASE: "  " }]) {
    const c = load({ env });
    assert.equal(c.apiBase(), "");
    assert.equal(c.apiUrl("/api/tasks"), "/api/tasks");
    assert.equal(c.apiWebSocketUrl(RESOURCES), `wss://console.test${RESOURCES}`);
    await c.apiFetch("/tasks");
    assert.equal(c.requests[0].url, "/api/tasks");
  }
  const local = load({ env: {}, protocol: "http:", host: "127.0.0.1:8787" });
  assert.equal(local.apiWebSocketUrl("/api/x"), "ws://127.0.0.1:8787/api/x");
});

test("with a base, calls and the WebSocket go to that origin", async () => {
  const c = load({ env: { NEXT_PUBLIC_API_BASE: " https://api.example.test/ " } });
  await c.apiFetch("/tasks");
  const [{ url, init }] = c.requests;
  assert.equal(url, "https://api.example.test/api/tasks");
  assert.equal(init.headers.get("Authorization"), "Bearer synthetic-session");
  // No cookie goes to the API origin, and a redirect there is an error.
  assert.equal(init.credentials, "same-origin");
  assert.equal(init.redirect, "error");

  c.openResourceSocket({});
  const [[socketUrl, protocols]] = c.sockets;
  assert.equal(socketUrl, `wss://api.example.test${RESOURCES}`);
  assert.deepEqual([...protocols], ["artex.resources.v1", "artex.bearer.synthetic-session"]);
});

test("an http base for local tests gives a ws: URL, whatever the page's scheme", () => {
  const c = load({ env: { NEXT_PUBLIC_API_BASE: "http://localhost:8787" } });
  assert.equal(c.apiUrl("/api/x"), "http://localhost:8787/api/x");
  assert.equal(c.apiWebSocketUrl("/api/x"), "ws://localhost:8787/api/x");
});
