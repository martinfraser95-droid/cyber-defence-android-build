package shop.cyberdefence.agent;

import org.json.JSONArray;
import org.json.JSONObject;

/** Conservative app-review rules. These indicators are not malware detections. */
final class AppReviewAssessment {
    private static final String INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES";
    private static final String SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW";

    private AppReviewAssessment() { }

    static JSONArray buildFindings(JSONObject posture) throws Exception {
        JSONArray findings = new JSONArray();
        JSONArray apps = posture.optJSONArray("installed_launcher_apps");
        if (apps == null) return findings;
        for (int i = 0; i < apps.length(); i++) {
            JSONObject app = apps.optJSONObject(i);
            if (app == null || app.optBoolean("system_app", false)) continue;
            String packageName = app.optString("package_name", "unknown");
            String appName = app.optString("app_name", packageName);
            String installer = app.optString("installer_package", "unknown");
            String signer = app.optString("signer_sha256", "unknown");

            // Debuggable third-party builds can expose developer diagnostics.
            // This is a low-priority review signal, not proof of compromise.
            if (app.optBoolean("debuggable", false)) {
                findings.put(new JSONObject()
                        .put("severity", "low")
                        .put("code", "ANDROID_APP_DEBUGGABLE_BUILD")
                        .put("title", "App is installed with debugging enabled")
                        .put("description", "A non-system app is marked as debuggable. Review it if you did not expect a developer or test version; this alone does not mean the app is malicious.")
                        .put("app_name", appName)
                        .put("package_name", packageName)
                        .put("installer_package", installer)
                        .put("signer_sha256", signer));
            }

            // Combining app-install capability with overlay capability deserves review,
            // but both permissions can be legitimate for some app categories.
            JSONArray granted = app.optJSONArray("granted_sensitive_permissions");
            if (contains(granted, INSTALL_PACKAGES) && contains(granted, SYSTEM_ALERT_WINDOW)) {
                findings.put(new JSONObject()
                        .put("severity", "low")
                        .put("code", "ANDROID_APP_INSTALL_AND_OVERLAY_ACCESS")
                        .put("title", "App has two powerful permissions")
                        .put("description", "This app has permission to request package installation and display over other apps. Check that both capabilities are expected; this combination is not proof of malicious activity.")
                        .put("app_name", appName)
                        .put("package_name", packageName)
                        .put("installer_package", installer)
                        .put("signer_sha256", signer)
                        .put("permissions", new JSONArray().put(INSTALL_PACKAGES).put(SYSTEM_ALERT_WINDOW)));
            }
        }
        return findings;
    }

    private static boolean contains(JSONArray values, String expected) {
        if (values == null) return false;
        for (int i = 0; i < values.length(); i++) {
            if (expected.equals(values.optString(i))) return true;
        }
        return false;
    }
}
