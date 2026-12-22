import test from "node:test";
import assert from "node:assert/strict";
import { supportsDeviceKeyRotation } from "../../supabase/functions/_shared/device-platform.ts";
import { cleanPosture, isSupportedAgentPlatform } from "../../supabase/functions/_shared/heartbeat-contract.ts";

test("only endpoint agent platforms are accepted", () => {
  assert.equal(isSupportedAgentPlatform("android"), true);
  assert.equal(isSupportedAgentPlatform("windows"), true);
  assert.equal(isSupportedAgentPlatform("ios"), true);
  assert.equal(isSupportedAgentPlatform("network_sensor"), false);
  assert.equal(isSupportedAgentPlatform("unknown"), false);
});

test("valid iOS posture is accepted and unknown fields are discarded", () => {
  const posture = cleanPosture({
    ios_version: "27.1",
    manufacturer: "Apple",
    model: "iPhone",
    checked_at: 1797919000000,
    vpn_transport_active: false,
    customer_secret: "must-not-be-stored"
  });
  assert.deepEqual(posture, {
    ios_version: "27.1",
    manufacturer: "Apple",
    model: "iPhone",
    checked_at: 1797919000000,
    vpn_transport_active: false
  });
});

test("malformed iOS posture fields are rejected", () => {
  assert.equal(cleanPosture({ ios_version: 27, checked_at: 1797919000000 }), null);
  assert.equal(cleanPosture({ ios_version: "x".repeat(81) }), null);
  assert.equal(cleanPosture({ ios_version: "27.1", checked_at: -1 }), null);
});

test("existing Android posture contract remains valid", () => {
  const posture = cleanPosture({
    android_sdk: 36,
    android_release: "16",
    security_patch: "2026-11-01",
    security_patch_age_days: 51,
    device_secure_lock: true,
    adb_enabled: false,
    developer_options_enabled: false,
    storage_encrypted: true,
    vpn_transport_active: false,
    checked_at: 1797919000000
  });
  assert.ok(posture);
  assert.equal(posture.android_sdk, 36);
  assert.equal(posture.device_secure_lock, true);
});

test("existing Windows posture contract remains valid", () => {
  const posture = cleanPosture({
    windows_version: "Windows 11",
    windows_build: "26100",
    defender_service_running: true,
    firewall_domain_profile_enabled: true,
    firewall_private_profile_enabled: true,
    firewall_public_profile_enabled: true,
    uac_enabled: true,
    remote_desktop_disabled: true,
    secure_boot_status: "enabled",
    administrator_context: false,
    checked_at: 1797919000000
  });
  assert.ok(posture);
  assert.equal(posture.defender_service_running, true);
  assert.equal(posture.secure_boot_status, "enabled");
});

test("invalid booleans, oversized app inventories and malformed app rows are rejected", () => {
  assert.equal(cleanPosture({ vpn_transport_active: "false" }), null);
  assert.equal(cleanPosture({ installed_launcher_app_count: 41 }), null);
  assert.equal(cleanPosture({ installed_launcher_apps: [{ package_name: "x" }] }), null);
});

test("Android, Windows and iOS endpoints can renew device connection keys", () => {
  for (const platform of ["android", "Android 16", "windows", "Windows 11", "ios", "iOS 27.1", "iPhone", "iPad"]) {
    assert.equal(supportsDeviceKeyRotation(platform), true, platform);
  }
});

test("unknown and malformed platform labels cannot renew device connection keys", () => {
  for (const platform of [null, undefined, 7, "", "notios", "myandroid", "network_sensor", "macOS"]) {
    assert.equal(supportsDeviceKeyRotation(platform), false, String(platform));
  }
});

console.log("Heartbeat platform and posture contract verified.");
