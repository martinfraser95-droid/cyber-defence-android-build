#!/usr/bin/env python3
"""Guard the Android app-inventory permission transparency contract."""
from pathlib import Path

source = Path("app/src/main/java/shop/cyberdefence/agent/SecurityWorker.java").read_text()
review = Path("app/src/main/java/shop/cyberdefence/agent/AppReviewAssessment.java").read_text()
checks = {
    "inventory includes sensitive permission metadata": '.put("sensitive_permissions", collectSensitivePermissions(pi))' in source,
    "permission collector reads declared package permissions": "pi.requestedPermissions" in source,
    "camera permission is covered": "android.permission.CAMERA" in source,
    "microphone permission is covered": "android.permission.RECORD_AUDIO" in source,
    "location permissions are covered": "android.permission.ACCESS_FINE_LOCATION" in source and "android.permission.ACCESS_BACKGROUND_LOCATION" in source,
    "contacts and SMS permissions are covered": "android.permission.READ_CONTACTS" in source and "android.permission.READ_SMS" in source,
    "media access permissions are covered": "android.permission.READ_MEDIA_IMAGES" in source,
    "permission data is explicitly not a malware verdict": "never a malware verdict" in source,
    "runtime-granted permission metadata is included": '.put("granted_sensitive_permissions", collectGrantedSensitivePermissions(pi))' in source,
    "granted state uses Android permission flags": "PackageInfo.REQUESTED_PERMISSION_GRANTED" in source,
    "debuggable app metadata is included": '.put("debuggable", (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0)' in source,
    "debuggable metadata is explicitly not a compromise verdict": "not proof of compromise" in source,
    "package inventory requests permission metadata": "PackageManager.GET_PERMISSIONS" in source and "getInventoryPackageInfo(pm, packageName)" in source,
    "Android 13+ uses typed PackageInfo flags": "PackageInfoFlags.of(flags)" in source,
    "app review assessment is called during device checks": "AppReviewAssessment.buildFindings(posture)" in source,
    "app review findings are reported separately": "reportAppReviewEvent(ctx, posture, appReviewFindings, token)" in source,
    "app review uses the accepted Android event type": '.put("event_type", "android.app_risk")' in source,
    "app review event retries use separate idempotency state": "app_review_pending_event_id" in source,
    "app review event payload is capped below ingestion limit": "getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 12000" in source and "findings_truncated" in source,
    "scan task summary reports app review count without duplicating app inventory": '.put("app_review_items", appReviewFindings.length())' in source and '.put("app_review_findings", appReviewFindings)' not in source,
    "debuggable third-party apps receive a low-priority review indicator": 'app.optBoolean("debuggable", false)' in review and 'app.optBoolean("system_app", false)' in review and '.put("severity", "low")' in review,
    "powerful permission combination requires both granted permissions": "contains(granted, INSTALL_PACKAGES) && contains(granted, SYSTEM_ALERT_WINDOW)" in review,
    "app review explicitly avoids malware claims": "not proof of compromise" in review and "not proof of malicious activity" in review,
    "unknown installer alone is not a finding": 'installer_package", installer' in review and 'installer.equals' not in review,
}
for label, passed in checks.items():
    print(("PASS" if passed else "FAIL") + ": " + label)
if not all(checks.values()):
    raise SystemExit(1)
print(f"Android app inventory and review contract passed ({len(checks)} checks).")
