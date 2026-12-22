import { cleanPosture, isSupportedAgentPlatform } from "./heartbeat-contract.ts";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

Deno.test("iOS is an accepted endpoint platform", () => {
  assert(isSupportedAgentPlatform("ios"), "iOS platform must be accepted");
  assert(isSupportedAgentPlatform("android"), "Android platform must remain accepted");
  assert(isSupportedAgentPlatform("windows"), "Windows platform must remain accepted");
  assert(!isSupportedAgentPlatform("network_sensor"), "Network sensors do not use endpoint heartbeat");
});

Deno.test("iOS posture is accepted and unknown keys are removed", () => {
  const posture = cleanPosture({
    ios_version: "27.1",
    manufacturer: "Apple",
    model: "iPhone",
    checked_at: 1797919000000,
    vpn_transport_active: false,
    customer_secret: "discard-me"
  });
  assert(posture !== null, "Valid iOS posture should be accepted");
  assert(posture.ios_version === "27.1", "iOS version should be preserved");
  assert(posture.model === "iPhone", "Device model should be preserved");
  assert(!("customer_secret" in posture), "Unknown fields must be discarded");
});

Deno.test("invalid iOS posture values are rejected", () => {
  assert(cleanPosture({ ios_version: 27, checked_at: 1797919000000 }) === null, "Numeric iOS version must be rejected");
  assert(cleanPosture({ ios_version: "x".repeat(81) }) === null, "Oversized iOS version must be rejected");
  assert(cleanPosture({ ios_version: "27.1", checked_at: -1 }) === null, "Negative check timestamp must be rejected");
});

Deno.test("existing Android posture remains accepted", () => {
  const posture = cleanPosture({
    android_sdk: 36,
    android_release: "16",
    security_patch: "2026-11-01",
    security_patch_age_days: 51,
    device_secure_lock: true,
    adb_enabled: false,
    developer_options_enabled: false,
    storage_encrypted: true,
    checked_at: 1797919000000
  });
  assert(posture !== null && posture.android_sdk === 36, "Valid Android posture must remain accepted");
});

Deno.test("existing Windows posture remains accepted", () => {
  const posture = cleanPosture({
    windows_version: "Windows 11",
    windows_build: "26100",
    defender_service_running: true,
    firewall_private_profile_enabled: true,
    uac_enabled: true,
    remote_desktop_disabled: true,
    secure_boot_status: "enabled",
    administrator_context: false,
    checked_at: 1797919000000
  });
  assert(posture !== null && posture.defender_service_running === true, "Valid Windows posture must remain accepted");
});
