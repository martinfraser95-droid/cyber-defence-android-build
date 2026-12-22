import { assertEquals } from "jsr:@std/assert@1";
import { supportsDeviceKeyRotation } from "./device-platform.ts";

Deno.test("canonical Android, Windows and iOS platform labels are accepted", () => {
  for (const platform of ["Android", "Android 16", "Windows", "Windows 11", "iOS", "iOS 26"]) {
    assertEquals(supportsDeviceKeyRotation(platform), true, platform);
  }
});

Deno.test("unknown, malformed and caller-controlled platform labels are rejected", () => {
  for (const platform of ["", "linux", "macOS", "iPhone", "iPad", "android-malware", "windows.exe", "ios<script>", "Android 16 malware", null, 12, {}, []]) {
    assertEquals(supportsDeviceKeyRotation(platform), false, String(platform));
  }
});
