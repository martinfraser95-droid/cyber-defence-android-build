import test from "node:test";
import assert from "node:assert/strict";
import { supportsDeviceKeyRotation } from "./device-platform.ts";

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
