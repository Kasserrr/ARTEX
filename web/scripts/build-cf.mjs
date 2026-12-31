// Builds the console for a host of its own (Cloudflare Workers Static Assets):
// a static export with the API origin compiled in, plus the `_headers` file.
// The result is in out-cf/, never in out/: out/ is what build.sh, install.sh and
// the Dockerfile copy into the Go binary, and that console must stay same-origin.
//
//   NEXT_PUBLIC_API_BASE=https://api.example.com npm run build:cf
//
// The variable may also be in web/.env.cf.local (ignored by git, and not a file
// Next.js loads on its own).

import { normalizeApiBase, parseEnvFile, renderHeaders } from "./cf-config.mjs";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.join(web, "out");
const dist = path.join(web, "out-cf");

function fail(message) {
  console.error(`build:cf: ${message}`);
  process.exit(1);
}

// A split build must not stay in out/, where the embedded console is taken from.
function discard(message) {
  rmSync(out, { recursive: true, force: true });
  fail(message);
}

const envFile = path.join(web, ".env.cf.local");
const fileEnv = existsSync(envFile) ? parseEnvFile(readFileSync(envFile, "utf8")) : {};
let apiOrigin = "";
try {
  apiOrigin = normalizeApiBase(process.env.NEXT_PUBLIC_API_BASE || fileEnv.NEXT_PUBLIC_API_BASE);
} catch (error) {
  fail(error.message);
}
if (process.env.NEXT_PUBLIC_MOCK === "1") fail("NEXT_PUBLIC_MOCK=1 builds the demo, which has no backend");

const build = spawnSync(process.execPath, [path.join(web, "node_modules/next/dist/bin/next"), "build"], {
  cwd: web,
  stdio: "inherit",
  env: {
    ...process.env,
    NEXT_EXPORT: "1",
    NEXT_PUBLIC_API_BASE: apiOrigin,
    // It wins over the API base in sseUrl(). A value left in the environment or in
    // an .env file would send the streams to an origin that connect-src blocks.
    NEXT_PUBLIC_SSE_BASE: apiOrigin,
  },
});
if (build.status !== 0) discard(build.error?.message ?? "next build failed");

for (const file of ["index.html", "404.html"]) {
  if (!existsSync(path.join(out, file))) discard(`out/${file} is missing after the build`);
}
// The API origin must be compiled into the bundle. Without it the console would
// call its own host and every request would end in the 404 page.
const scripts = readdirSync(path.join(out, "_next"), { recursive: true })
  .map(String)
  .filter((name) => name.endsWith(".js"));
if (!scripts.some((name) => readFileSync(path.join(out, "_next", name), "utf8").includes(apiOrigin))) {
  discard(`${apiOrigin} is not in the built JavaScript: NEXT_PUBLIC_API_BASE was not compiled in`);
}

writeFileSync(path.join(out, "_headers"), renderHeaders(apiOrigin));
rmSync(dist, { recursive: true, force: true });
renameSync(out, dist);
console.log(`build:cf: API ${apiOrigin}, ${scripts.length} scripts, output in out-cf/`);
