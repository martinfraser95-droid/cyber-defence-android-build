import { readFile } from "node:fs/promises";
import assert from "node:assert/strict";

const file = new URL("../security/capability-catalog.json", import.meta.url);
const catalog = JSON.parse(await readFile(file, "utf8"));
const allowedStatuses = new Set(["planned", "in_development", "testing", "active", "retired"]);
const allowedCustomerStatuses = new Set(["not_available_yet", "in_development", "needs_attention", "active"]);

assert.equal(catalog.catalog_version, 2, "Unsupported capability catalog version");
assert.equal(catalog.capabilities.length, 24, "The catalogue must contain 23 additions plus one core capability");
const ids = new Set();
for (const capability of catalog.capabilities) {
  assert.match(capability.id, /^[a-z0-9]+(?:-[a-z0-9]+)*$/, "Capability IDs must be stable slugs");
  assert.ok(!ids.has(capability.id), `Duplicate capability ID: ${capability.id}`);
  ids.add(capability.id);
  assert.ok(capability.name && capability.description && capability.category, `Missing required description fields: ${capability.id}`);
  assert.ok(allowedStatuses.has(capability.status), `Invalid engineering status: ${capability.id}`);
  assert.ok(allowedCustomerStatuses.has(capability.customer_status), `Invalid customer status: ${capability.id}`);
  assert.ok(["additional", "core"].includes(capability.scope), `Missing or invalid scope: ${capability.id}`);
  if (capability.customer_status === "active" || capability.status === "active") {
    assert.ok(capability.evidence, `Active capability has no verification evidence: ${capability.id}`);
    assert.ok(capability.evidence.verified_at, `Active capability has no verification date: ${capability.id}`);
    assert.ok(Array.isArray(capability.evidence.platforms) && capability.evidence.platforms.length > 0, `Active capability has no verified platforms: ${capability.id}`);
    assert.ok(Array.isArray(capability.evidence.tests) && capability.evidence.tests.length > 0, `Active capability has no test evidence: ${capability.id}`);
  }
  if (capability.release_blocking) {
    assert.notEqual(capability.customer_status, "active", `Release-blocking capability unexpectedly active without review: ${capability.id}`);
  }
}
assert.equal(catalog.capabilities.filter(c => c.scope === "additional").length, 23, "All 23 approved additions must be represented");
assert.equal(catalog.capabilities.filter(c => c.scope === "core").length, 1, "Core capabilities must be identified separately");
assert.ok(ids.has("anti-tampering-protection"), "Anti-Tampering Protection must be included");
console.log("Capability catalogue valid: 23 additional capabilities plus one core capability; no unverified active claims.");
