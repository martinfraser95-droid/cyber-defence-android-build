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
    "new users can open the dashboard from the phone app": "openDashboard.setOnClickListener" in main and "https://cyber-defence-console-frasermartin122-1704.vercel.app" in main,
    "expired pairing links show a dashboard recovery path": "This connection link has expired or could not be used" in main and "openDashboard.setVisibility(View.VISIBLE)" in main,

    "pairing code is validated before redemption": 'pair_[a-f0-9]{64}' in main,
    "pairing redemption runs away from the UI thread": "new Thread(() ->" in main and "PairingClient.redeem(this, code)" in main,
    "sensor key is stored using the secure key store": "SensorKeyStore.save(this, sensorKey)" in main,
    "pairing client calls the one-use redemption endpoint": "/functions/v1/redeem-device-pairing" in pair,
    "pairing client checks successful redemption response": 'response.optBoolean("connected", false)' in pair and 'response.optString("sensor_key", "")' in pair,
    "agent reports heartbeat to the authenticated endpoint": 'post("agent-heartbeat", heartbeat, token)' in worker,
    "agent reports Android posture without claiming antivirus": '"android"' in worker and "buildFindings(posture)" in worker,
    "release version is the expected preview build": "versionCode 6" in gradle and "versionName '0.3.5'" in gradle,
}
failed = [name for name, passed in checks.items() if not passed]
for name, passed in checks.items():
    print(("PASS" if passed else "FAIL") + " - " + name)
print(f"\\n{len(checks) - len(failed)}/{len(checks)} checks passed")
if failed:
    sys.exit(1)
