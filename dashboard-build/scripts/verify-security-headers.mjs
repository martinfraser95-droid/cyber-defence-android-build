import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";

const config = JSON.parse(await readFile(new URL("../vercel.json", import.meta.url), "utf8"));
assert.equal(config.installCommand, "npm ci", "Vercel must install exactly from the audited lockfile");
const headers = config.headers?.flatMap((entry) => entry.headers ?? []) ?? [];
const byName = new Map(headers.map((header) => [header.key.toLowerCase(), header.value]));
const required = [
  "strict-transport-security",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "content-security-policy",
];
for (const name of required) assert.ok(byName.has(name), `Missing security header: ${name}`);

assert.match(byName.get("strict-transport-security"), /max-age=63072000/);
assert.match(byName.get("x-content-type-options"), /nosniff/i);
assert.match(byName.get("x-frame-options"), /DENY/i);
const csp = byName.get("content-security-policy");
for (const directive of ["default-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'"]) {
  assert.ok(csp.includes(directive), `CSP is missing ${directive}`);
}
assert.ok(csp.includes("https://*.supabase.co"), "CSP must allow the configured Supabase HTTPS API");
assert.ok(csp.includes("wss://*.supabase.co"), "CSP must allow Supabase Realtime WebSockets");
assert.ok(!csp.includes("'unsafe-eval'"), "CSP must not allow unsafe-eval");
assert.ok(!csp.includes("'unsafe-inline'"), "CSP must not allow inline scripts or styles");
assert.ok(config.rewrites?.some((route) => route.source === "/dashboard" && route.destination === "/dashboard/index.html"), "Dashboard sign-in route must resolve to the SPA entry point");
console.log("Security header policy passed all checks.");
