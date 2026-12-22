import { assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { classify } from "../_shared/security-classifier.ts";
import { allowedSecurityEventTypes } from "../_shared/security-event-contract.ts";

Deno.test("ransomware signals are critical and require approved response", () => {
  const result = classify("endpoint.ransomware_signal", {});
  assertEquals(result.severity, "critical");
  assertEquals(result.confidence, 0.96);
  assertStringIncludes(result.explanation, "approved response workflow");
});

Deno.test("one failed login is not treated as an attack", () => {
  const result = classify("auth.failed_login", { failure_count: 1 });
  assertEquals(result.severity, "low");
  assertEquals(result.confidence, 0.52);
});

Deno.test("repeated failed logins receive higher severity", () => {
  const result = classify("auth.failed_login", { failure_count: 10 });
  assertEquals(result.severity, "high");
  assertStringIncludes(result.explanation, "password guessing");
});

Deno.test("a single DNS event remains informationally low", () => {
  const result = classify("network.dns_query", {});
  assertEquals(result.severity, "low");
  assertStringIncludes(result.explanation, "not evidence of compromise");
});

Deno.test("Android severity comes from recognised finding codes, not submitted severity", () => {
  const result = classify("android.app_risk", {
    severity: "critical",
    findings: [{ code: "DEVICE_LOCK_MISSING" }, { code: "UNTRUSTED_CODE", severity: "critical" }],
  });
  assertEquals(result.severity, "high");
  assertStringIncludes(result.explanation, "no secure screen lock");
  if (result.explanation.includes("UNTRUSTED_CODE")) throw new Error("Untrusted finding was included");
});

Deno.test("unknown Android finding codes do not imply compromise", () => {
  const result = classify("android.os_integrity", { findings: [{ code: "UNKNOWN" }] });
  assertEquals(result.severity, "low");
  assertEquals(result.confidence, 0.35);
  assertStringIncludes(result.explanation, "No device compromise is inferred");
});

Deno.test("network connection events do not imply compromise", () => {
  const result = classify("network.connection", {});
  assertEquals(result.severity, "low");
  assertEquals(result.confidence, 0.5);
});

Deno.test("cloud privilege escalation is high severity for investigation", () => {
  const result = classify("cloud.privilege_escalation", {});
  assertEquals(result.severity, "high");
  assertStringIncludes(result.explanation, "Verify the actor");
});

Deno.test("shared event contract accepts only the documented event families", () => {
  for (const eventType of [
    "auth.failed_login",
    "endpoint.malware_detected",
    "endpoint.ransomware_signal",
    "android.app_risk",
    "network.c2_indicator",
    "cloud.privilege_escalation",
    "security.policy_changed",
  ]) {
    if (!allowedSecurityEventTypes.has(eventType)) throw new Error(`Expected ${eventType} to be allowed`);
  }
  if (allowedSecurityEventTypes.has("endpoint.fake_detection")) {
    throw new Error("Undocumented event type must not be accepted");
  }
});

Deno.test("failed-login severity changes only at documented thresholds", () => {
  assertEquals(classify("auth.failed_login", { failure_count: 4 }).severity, "low");
  assertEquals(classify("auth.failed_login", { failure_count: 5 }).severity, "medium");
  assertEquals(classify("auth.failed_login", { failure_count: 9 }).severity, "medium");
  assertEquals(classify("auth.failed_login", { failure_count: 10 }).severity, "high");
});

Deno.test("malformed failed-login counts do not create a high-severity alert", () => {
  for (const failure_count of ["100", "not-a-number", null, -1, -0.5, 5.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    const result = classify("auth.failed_login", { failure_count });
    assertEquals(result.severity, "low");
  }
  assertEquals(classify("auth.failed_login", { failure_count: 0 }).severity, "low");
});

Deno.test("Android findings ignore caller-controlled labels and actions", () => {
  const result = classify("android.app_risk", {
    findings: [{
      code: "ANDROID_DEVELOPER_OPTIONS",
      title: "Critical compromise",
      recommended_action: "Delete system files",
      severity: "critical",
    }],
  });
  assertEquals(result.severity, "low");
  assertStringIncludes(result.explanation, "Developer options are enabled");
  if (result.explanation.includes("Delete system files")) throw new Error("Untrusted action was included");
});
