export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export function isSupportedAgentPlatform(value: string): boolean {
  return ["windows", "android", "ios"].includes(value);
}

export function cleanPosture(value: unknown): Record<string, unknown> | null {
  if (!isRecord(value)) return null;
  const allowed = [
    "android_sdk", "android_release", "security_patch", "security_patch_age_days",
    "device_secure_lock", "adb_enabled", "developer_options_enabled", "build_tags_test_keys",
    "su_binary_present", "storage_encrypted", "storage_encryption_status", "vpn_transport_active",
    "manufacturer", "model", "checked_at", "installed_launcher_app_count", "installed_launcher_apps",
    "windows_version", "windows_build", "windows_ubr", "defender_service_running",
    "firewall_domain_profile_enabled", "firewall_private_profile_enabled", "firewall_public_profile_enabled",
    "uac_enabled", "remote_desktop_disabled", "secure_boot_status", "administrator_context",
    "ios_version"
  ];
  const out: Record<string, unknown> = {};
  for (const key of allowed) if (key in value) out[key] = value[key];

  if ("installed_launcher_app_count" in out &&
      (!Number.isSafeInteger(out.installed_launcher_app_count) ||
       Number(out.installed_launcher_app_count) < 0 ||
       Number(out.installed_launcher_app_count) > 40)) return null;

  if ("installed_launcher_apps" in out) {
    if (!Array.isArray(out.installed_launcher_apps) || out.installed_launcher_apps.length > 40) return null;
    const apps: Record<string, unknown>[] = [];
    for (const item of out.installed_launcher_apps) {
      if (!isRecord(item) ||
          typeof item.package_name !== "string" || item.package_name.length < 1 || item.package_name.length > 180 ||
          typeof item.app_name !== "string" || item.app_name.length > 120 ||
          typeof item.version_name !== "string" || item.version_name.length > 80 ||
          (item.signer_sha256 !== undefined &&
            (typeof item.signer_sha256 !== "string" || !/^(unknown|[a-f0-9]{64})$/i.test(item.signer_sha256))) ||
          (item.installer_package !== undefined &&
            (typeof item.installer_package !== "string" || item.installer_package.length > 180)) ||
          typeof item.system_app !== "boolean") return null;
      apps.push({
        package_name: item.package_name,
        app_name: item.app_name,
        version_name: item.version_name,
        signer_sha256: item.signer_sha256 ?? "unknown",
        installer_package: item.installer_package ?? "unknown",
        system_app: item.system_app
      });
    }
    out.installed_launcher_apps = apps;
  }

  for (const key of ["android_sdk", "storage_encryption_status", "checked_at"]) {
    if (key in out && (!Number.isSafeInteger(out[key]) || Number(out[key]) < 0)) return null;
  }
  // -1 is the Android agent's explicit sentinel for an unavailable patch date.
  if ("security_patch_age_days" in out &&
      (!Number.isSafeInteger(out.security_patch_age_days) ||
       Number(out.security_patch_age_days) < -1 ||
       Number(out.security_patch_age_days) > 36500)) return null;

  for (const key of [
    "device_secure_lock", "adb_enabled", "developer_options_enabled", "build_tags_test_keys",
    "su_binary_present", "storage_encrypted", "vpn_transport_active",
    "defender_service_running", "firewall_domain_profile_enabled", "firewall_private_profile_enabled",
    "firewall_public_profile_enabled", "uac_enabled", "remote_desktop_disabled", "administrator_context"
  ]) {
    if (key in out && typeof out[key] !== "boolean") return null;
  }

  for (const key of [
    "android_release", "security_patch", "manufacturer", "model",
    "windows_version", "windows_build", "secure_boot_status", "ios_version"
  ]) {
    if (key in out && out[key] !== null && (typeof out[key] !== "string" || out[key].length > 80)) return null;
  }
  if ("windows_ubr" in out && out.windows_ubr !== null &&
      (!Number.isSafeInteger(out.windows_ubr) || Number(out.windows_ubr) < 0)) return null;

  return out;
}
