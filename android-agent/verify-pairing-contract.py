#!/usr/bin/env python3
"""Offline contract checks for the Android one-tap pairing and heartbeat flow."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parent
base = root / "app" / "src" / "main"
main = (base / "java/shop/cyberdefence/agent/MainActivity.java").read_text(encoding="utf-8")
pair = (base / "java/shop/cyberdefence/agent/PairingClient.java").read_text(encoding="utf-8")
worker = (base / "java/shop/cyberdefence/agent/SecurityWorker.java").read_text(encoding="utf-8")
manifest = (base / "AndroidManifest.xml").read_text(encoding="utf-8")
gradle = (root / "app/build.gradle").read_text(encoding="utf-8")

checks = {
    "Android accepts the CyberDefence pairing deep link": 'android:scheme="cyberdefenceai"' in manifest and 'android:host="pair"' in manifest,
    "Android accepts a dashboard-triggered security check": 'android:host="check"' in manifest and '"check".equals(uri.getHost())' in main and "runDeviceCheck()" in main,
    "pairing activity supports an already-open app": "onNewIntent(Intent intent)" in main and "handlePairingLink(intent)" in main,
    "manual connection keys are removed from the normal app UI": "EditText" not in main and "keyInput" not in main and "save = new Button" not in main,
    "phone app explains the limited scope in plain language": "Phone security check" in main and "up to 40 apps shown in your launcher" in main,
    "background scheduling failure cannot crash the foreground phone check": "catch (RuntimeException e)" in main and "A scheduler failure must not crash the foreground device check" in main,
    "phone app explains it does not read personal content": "does not read your messages, photos, personal files or passwords" in main,
    "new users can open the dashboard from the phone app": "openDashboard.setOnClickListener" in main and "https://cyber-defence-console-rebuild-git-r-7e3eb9-frasermartin122-1704.vercel.app" in main,
    "expired pairing links show a dashboard recovery path": "This connection link has expired or could not be used" in main and "openDashboard.setVisibility(View.VISIBLE)" in main,

    "pairing code is validated before redemption": 'pair_[a-f0-9]{64}' in main,
    "pairing redemption runs away from the UI thread": "new Thread(() ->" in main and "PairingClient.redeem(this, code)" in main,
    "sensor key is stored using the secure key store": "SensorKeyStore.save(this, sensorKey)" in main,
    "pairing client calls the one-use redemption endpoint": "/functions/v1/redeem-device-pairing" in pair,
    "pairing client checks successful redemption response": 'response.optBoolean("connected", false)' in pair and 'response.optString("sensor_key", "")' in pair,
    "pairing client accepts only the exact 256-bit sensor credential format": 'key.matches("cdef_[a-f0-9]{64}")' in pair,
    "saved Android sensor credential is validated before use": 'token.matches("cdef_[a-f0-9]{64}")' in (base / "java/shop/cyberdefence/agent/SensorKeyStore.java").read_text(encoding="utf-8"),
    "Android preview only completes supported quick posture checks": '"quick".equalsIgnoreCase(scanType)' in worker and 'supportedQuickCheck ? "completed" : "failed"' in worker and '"unsupported_scan_type"' in worker,
    "agent reports heartbeat to the authenticated endpoint": 'post("agent-heartbeat", heartbeat, token)' in worker,
    "Android heartbeat health reflects detected posture findings": '.put("health", postureFindings.length() == 0 ? "healthy" : "degraded")' in worker,
    "agent reports Android posture without claiming antivirus": '"android"' in worker and "buildFindings(posture)" in worker,
    "device check collects screen-lock and encryption posture": '"device_secure_lock"' in worker and '"storage_encryption_status"' in worker,
    "device check collects debugging and developer-mode posture": '"adb_enabled"' in worker and '"developer_options_enabled"' in worker,
    "Android can read active network capabilities for VPN posture": '"android.permission.ACCESS_NETWORK_STATE"' in manifest and "getActiveNetwork()" in worker and "TRANSPORT_VPN" in worker,
    "device check collects Android security patch age": '"security_patch_age_days"' in worker and "ChronoUnit.DAYS.between" in worker,
    "device check treats root paths only as indicators": '"su_binary_present"' in worker and "ANDROID_ROOT_INDICATOR" in worker and "does not prove compromise" in worker,
    "findings use actionable security setting guidance": "DEVICE_LOCK_MISSING" in worker and "ANDROID_ADB_ENABLED" in worker and "ANDROID_SECURITY_PATCH_OLD" in worker,
    "app inventory is limited to launcher-visible apps": "Intent.CATEGORY_LAUNCHER" in worker and "QUERY_ALL_PACKAGES" not in manifest,
    "Android declares launcher app visibility for modern package-visibility rules": "<queries>" in manifest and '<category android:name="android.intent.category.LAUNCHER" />' in manifest,
    "inventory certificate fingerprints are SHA-256": "signingCertificateSha256" in worker and "MessageDigest.getInstance(\"SHA-256\")" in worker,
    "release version is the expected preview build": "versionCode 11" in gradle and "versionName '0.3.10'" in gradle,
}
failed = [name for name, passed in checks.items() if not passed]
for name, passed in checks.items():
    print(("PASS" if passed else "FAIL") + " - " + name)
print(f"\\n{len(checks) - len(failed)}/{len(checks)} checks passed")
if failed:
    sys.exit(1)
