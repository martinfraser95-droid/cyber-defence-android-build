import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const read = (path) => readFile(new URL(path, import.meta.url), "utf8");

test("main website route is a public landing page with no inline script or style", async () => {
  const html = await read("../index.html");
  assert.match(html, /CyberDefence AI — Clearer digital security/);
  assert.match(html, /href="\/landing\.css"/);
  assert.match(html, /src="\/redirect-auth\.js"/);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i);
  assert.doesNotMatch(html, /<style\b/i);
});

test("secure dashboard has a separate React entry point", async () => {
  const html = await read("../dashboard/index.html");
  assert.match(html, /id="root"/);
  assert.match(html, /src="\/src\/main\.jsx"/);
});

test("magic-link callback tokens are preserved when routing to the dashboard", async () => {
  const script = await read("../public/redirect-auth.js");
  assert.match(script, /access_token/);
  assert.match(script, /queryParams\.has\("code"\)/);
  assert.match(script, /queryParams\.has\("token_hash"\)/);
  assert.match(script, /destination\.hash = window\.location\.hash/);
  assert.match(script, /destination\.search = window\.location\.search/);
  assert.match(script, /\/dashboard\//);
});

test("Vercel routes dashboard paths to the React dashboard entry", async () => {
  const config = JSON.parse(await read("../vercel.json"));
  assert.ok(config.rewrites.some((rule) => rule.source === "/dashboard" && rule.destination === "/dashboard/index.html"));
  assert.ok(config.rewrites.some((rule) => rule.source === "/dashboard/(.*)" && rule.destination === "/dashboard/index.html"));
});

test("public legal pages remain visibly marked as working drafts", async () => {
  const privacy = await read("../public/privacy.html");
  const terms = await read("../public/terms.html");
  assert.match(privacy, /Working draft|working draft|not yet approved/i);
  assert.match(terms, /Working draft|working draft|not yet approved/i);
});
