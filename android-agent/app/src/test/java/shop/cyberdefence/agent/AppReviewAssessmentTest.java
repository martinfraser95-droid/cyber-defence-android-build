package shop.cyberdefence.agent;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;

public class AppReviewAssessmentTest {
    private JSONObject app(String name) throws Exception {
        return new JSONObject()
                .put("app_name", name)
                .put("package_name", "example." + name.toLowerCase())
                .put("installer_package", "unknown")
                .put("signer_sha256", "test-fingerprint")
                .put("system_app", false);
    }

    private JSONArray assess(JSONObject... apps) throws Exception {
        JSONArray inventory = new JSONArray();
        for (JSONObject app : apps) inventory.put(app);
        return AppReviewAssessment.buildFindings(
                new JSONObject().put("installed_launcher_apps", inventory));
    }

    @Test public void debuggableThirdPartyAppIsLowPriorityReview() throws Exception {
        JSONArray findings = assess(app("DebugTool").put("debuggable", true));
        assertEquals(1, findings.length());
        assertEquals("low", findings.getJSONObject(0).getString("severity"));
        assertEquals("ANDROID_APP_DEBUGGABLE_BUILD", findings.getJSONObject(0).getString("code"));
        assertTrue(findings.getJSONObject(0).getString("description").contains("not mean the app is malicious"));
    }

    @Test public void systemAppsAreExcludedEvenIfDebuggable() throws Exception {
        JSONArray permissions = new JSONArray()
                .put("android.permission.REQUEST_INSTALL_PACKAGES")
                .put("android.permission.SYSTEM_ALERT_WINDOW");
        assertEquals(0, assess(app("SystemTool").put("system_app", true)
                .put("debuggable", true)
                .put("granted_sensitive_permissions", permissions)).length());
    }

    @Test public void bothGrantedPowerfulPermissionsCreateReviewFinding() throws Exception {
        JSONArray permissions = new JSONArray()
                .put("android.permission.REQUEST_INSTALL_PACKAGES")
                .put("android.permission.SYSTEM_ALERT_WINDOW");
        JSONArray findings = assess(app("Utility").put("granted_sensitive_permissions", permissions));
        assertEquals(1, findings.length());
        assertEquals("ANDROID_APP_INSTALL_AND_OVERLAY_ACCESS", findings.getJSONObject(0).getString("code"));
        assertEquals(2, findings.getJSONObject(0).getJSONArray("permissions").length());
    }

    @Test public void eitherPermissionAloneDoesNotCreateFinding() throws Exception {
        JSONArray onlyInstall = new JSONArray().put("android.permission.REQUEST_INSTALL_PACKAGES");
        JSONArray onlyOverlay = new JSONArray().put("android.permission.SYSTEM_ALERT_WINDOW");
        assertEquals(0, assess(app("Installer").put("granted_sensitive_permissions", onlyInstall)).length());
        assertEquals(0, assess(app("Overlay").put("granted_sensitive_permissions", onlyOverlay)).length());
    }

    @Test public void unknownInstallerAloneIsNotSuspicious() throws Exception {
        assertEquals(0, assess(app("Ordinary").put("installer_package", "unknown")).length());
    }

    @Test public void missingInventoryReturnsNoFindings() throws Exception {
        assertEquals(0, AppReviewAssessment.buildFindings(new JSONObject()).length());
    }
    @Test public void nullInventoryEntriesAreIgnored() throws Exception {
        JSONArray inventory = new JSONArray().put(JSONObject.NULL).put(app("Safe"));
        JSONArray findings = AppReviewAssessment.buildFindings(
                new JSONObject().put("installed_launcher_apps", inventory));
        assertEquals(0, findings.length());
    }

    @Test public void independentSignalsProduceSeparateReviewFindings() throws Exception {
        JSONArray permissions = new JSONArray()
                .put("android.permission.REQUEST_INSTALL_PACKAGES")
                .put("android.permission.SYSTEM_ALERT_WINDOW");
        JSONArray findings = assess(app("ReviewMe")
                .put("debuggable", true)
                .put("granted_sensitive_permissions", permissions));
        assertEquals(2, findings.length());
        assertNotEquals(findings.getJSONObject(0).getString("code"),
                findings.getJSONObject(1).getString("code"));
    }

    @Test public void missingOptionalAppFieldsAreSafe() throws Exception {
        JSONObject minimal = new JSONObject().put("package_name", "example.minimal");
        assertEquals(0, assess(minimal).length());
    }

    @Test public void duplicatePermissionEntriesDoNotDuplicateFinding() throws Exception {
        JSONArray permissions = new JSONArray()
                .put("android.permission.REQUEST_INSTALL_PACKAGES")
                .put("android.permission.REQUEST_INSTALL_PACKAGES")
                .put("android.permission.SYSTEM_ALERT_WINDOW");
        JSONArray findings = assess(app("DuplicatePermission")
                .put("granted_sensitive_permissions", permissions));
        assertEquals(1, findings.length());
    }

}
