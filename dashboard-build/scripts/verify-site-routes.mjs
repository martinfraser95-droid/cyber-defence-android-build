import test from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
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


test("magic-link redirects preserve hash tokens and PKCE query codes", async () => {
  const script = await read("../public/redirect-auth.js");
  const runRedirect = (hash, search) => {
    let destination;
    const location = {
      origin: "https://cyberdefenceai.shop",
      hash,
      search,
      replace: (value) => { destination = value; }
    };
    runInNewContext(script, { window: { location }, URL, URLSearchParams });
    return destination;
  };

  assert.equal(
    runRedirect("#access_token=access&refresh_token=refresh", ""),
    "https://cyberdefenceai.shop/dashboard/#access_token=access&refresh_token=refresh"
  );
  assert.equal(
    runRedirect("", "?code=pkce-code"),
    "https://cyberdefenceai.shop/dashboard/?code=pkce-code"
  );
  assert.equal(
    runRedirect("", "?token_hash=one-time&type=magiclink"),
    "https://cyberdefenceai.shop/dashboard/?token_hash=one-time&type=magiclink"
  );
  assert.equal(runRedirect("", ""), undefined);
});

test("Supabase client flow matches the implicit-token callback handler", async () => {
  const app = await read("../src/main.jsx");
  assert.match(app, /flowType:'implicit'/);
  assert.match(app, /detectSessionInUrl:true/);
});

test("magic-link callback redirect preserves PKCE query and token hash at runtime", async () => {
  const script = await read("../public/redirect-auth.js");
  let navigated = "";
  const window = {
    location: {
      origin: "https://cyberdefenceai.shop",
      search: "?code=pkce-code",
      hash: "#access_token=access&refresh_token=refresh",
      replace(url) { navigated = url; }
    }
  };
  runInNewContext(script, { window, URL, URLSearchParams });
  const destination = new URL(navigated);
  assert.equal(destination.pathname, "/dashboard/");
  assert.equal(destination.search, "?code=pkce-code");
  assert.equal(destination.hash, "#access_token=access&refresh_token=refresh");
});

test("ordinary homepage visits are not redirected", async () => {
  const script = await read("../public/redirect-auth.js");
  let navigated = false;
  const window = {
    location: {
      origin: "https://cyberdefenceai.shop",
      search: "",
      hash: "",
      replace() { navigated = true; }
    }
  };
  runInNewContext(script, { window, URL, URLSearchParams });
  assert.equal(navigated, false);
});

test("dashboard sign-in accepts both slash and no-slash routes", async () => {
  const app = await read("../src/main.jsx");
  assert.ok(app.includes(String.raw`const dashboardPath=window.location.pathname.replace(/\/+$/,'')==='/dashboard';`));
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

test("dashboard keeps existing password sign-in and a secure email-link fallback", async () => {
  const app = await read("../src/main.jsx");
  assert.match(app, /supabase\.auth\.signInWithPassword/);
  assert.match(app, /supabase\.auth\.signInWithOtp/);
  assert.match(app, /autoComplete="current-password"/);
  assert.match(app, /Send a secure sign-in link instead/);
});
