package shop.cyberdefence.agent;

import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.provider.Settings;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.UUID;
import java.security.MessageDigest;
import android.content.SharedPreferences;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;

final class SecurityWorker {
    private static volatile boolean lastHeartbeatSaved = false;
    private static volatile boolean lastCredentialRejected = false;
    private static volatile boolean lastVpnPeerRemovalPending = false;
    static boolean wasHeartbeatSaved() { return lastHeartbeatSaved; }
    static boolean wasCredentialRejected() { return lastCredentialRejected; }
    static boolean isVpnPeerRemovalPending() { return lastVpnPeerRemovalPending; }

    // Prevent a scheduled check and a user-started check from running concurrently.
    static synchronized boolean run(Context ctx) {
        lastHeartbeatSaved = false;
        lastCredentialRejected = false;
        lastVpnPeerRemovalPending = false;
        String token = null;
        try {
            token = SensorKeyStore.load(ctx);
            if (token == null || token.isEmpty()) return false;
            JSONObject posture = collectPosture(ctx);
            // The heartbeat endpoint rejects bodies above 8 KB. Keep a safety margin
            // and trim only the optional app inventory rather than losing the whole heartbeat.
            trimPostureToPayloadLimit(posture, 7000);
            JSONArray postureFindings = buildFindings(posture);
            JSONArray appReviewFindings = AppReviewAssessment.buildFindings(posture);
            JSONObject heartbeat = new JSONObject().put("agent_platform", "android").put("agent_version", BuildConfig.VERSION_NAME)
                    .put("health", postureFindings.length() == 0 ? "healthy" : "degraded").put("posture", posture);
            JSONObject hb = post("agent-heartbeat", heartbeat, token);
            if (!hb.optBoolean("saved", false)) return false;
            lastHeartbeatSaved = true;
            if (!reportPostureEvent(ctx, posture, postureFindings, token)) return false;
            if (!reportAppReviewEvent(ctx, posture, appReviewFindings, token)) return false;
            JSONObject claim = post("scan-agent-tasks", new JSONObject().put("operation", "claim"), token);
            JSONObject job = claim.optJSONObject("job");
            if (job != null && job.has("id")) {
                JSONArray findings = postureFindings;
                String scanType = job.optString("scan_type", "");
                boolean supportedQuickCheck = "quick".equalsIgnoreCase(scanType);
                JSONObject summary = new JSONObject()
                        .put("scan_scope", supportedQuickCheck ? "device_posture_only" : "unsupported_scan_type")
                        .put("scan_type", scanType)
                        .put("items_flagged", findings.length())
                        .put("findings", findings)
                        .put("app_review_items", appReviewFindings.length())
                        .put("engine_version", "android-posture-app-review-0.3.0");
                JSONObject complete = new JSONObject().put("operation", "complete").put("job_id", job.getString("id"))
                        .put("outcome", supportedQuickCheck ? "completed" : "failed")
                        .put("failure_reason", supportedQuickCheck ? JSONObject.NULL :
                                "This Android preview supports device security-settings checks only. The requested scan type is not implemented.")
                        .put("result_summary", summary);
                JSONObject result = post("scan-agent-tasks", complete, token);
                if (!result.optBoolean("saved", false) && !result.optBoolean("completed", false)) return false;
            }
            return true;
        } catch (AgentServiceException e) {
            if (e.statusCode == 401) {
                lastCredentialRejected = true;
                ctx.getSharedPreferences("agent_event_state", Context.MODE_PRIVATE).edit()
                        .putBoolean("credential_revoked", true)
                        .putBoolean("vpn_peer_removal_pending", true).commit();
                // A revoked credential must not leave a stale local VPN tunnel running.
                try { VPNController.disconnect(ctx); } catch (Exception ignored) { }
                try {
                    if (token == null || token.isEmpty()) {
                        lastVpnPeerRemovalPending = true;
                        return false;
                    }
                    boolean peerRemoved = VPNPeerClient.revoke(token);
                    if (!peerRemoved) {
                        lastVpnPeerRemovalPending = true;
                        return false;
                    }
                    WireGuardKeyStore.delete(ctx);
                    SensorKeyStore.delete(ctx);
                    boolean stateSaved = ctx.getSharedPreferences("vpn_secure_config", Context.MODE_PRIVATE)
                            .edit().putBoolean("peer_registered", false).commit();
                    if (!stateSaved) throw new java.io.IOException("Could not save VPN cleanup status.");
                    boolean cleanupSaved = ctx.getSharedPreferences("agent_event_state", Context.MODE_PRIVATE).edit()
                            .putBoolean("vpn_peer_removal_pending", false).commit();
                    if (!cleanupSaved) throw new java.io.IOException("Could not save VPN cleanup status.");
                } catch (Exception cleanupError) {
                    lastVpnPeerRemovalPending = true;
                }
            }
            return false;
        } catch (Exception e) { return false; }
    }

    private static final class AgentServiceException extends java.io.IOException {
        final int statusCode;
        AgentServiceException(int statusCode) {
            super("Agent service rejected the device credential.");
            this.statusCode = statusCode;
        }
    }

    private static void trimPostureToPayloadLimit(JSONObject posture, int maxBytes) throws Exception {
        JSONArray apps = posture.optJSONArray("installed_launcher_apps");
        if (apps == null) return;
        while (posture.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > maxBytes
                && apps.length() > 0) {
            apps.remove(apps.length() - 1);
        }
        posture.put("installed_launcher_app_count", apps.length());
    }

    private static JSONObject post(String function, JSONObject body, String token) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(BuildConfig.SUPABASE_URL + "/functions/v1/" + function).openConnection();
        try {
            c.setRequestMethod("POST");
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(12000);
            c.setReadTimeout(12000);
            c.setUseCaches(false);
            c.setDoInput(true);
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            c.setRequestProperty("apikey", BuildConfig.SUPABASE_PUBLISHABLE_KEY);
            c.setRequestProperty("Authorization", "Bearer " + token);
            try (OutputStream out = c.getOutputStream()) {
                out.write(body.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                out.flush();
            }
            int code = c.getResponseCode();
            InputStream responseStream = code >= 200 && code < 400 ? c.getInputStream() : c.getErrorStream();
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            if (responseStream != null) {
                try (InputStream stream = responseStream) {
                    byte[] buffer = new byte[2048];
                    int n;
                    while ((n = stream.read(buffer)) > 0) bytes.write(buffer, 0, n);
                }
            }
            if (code == 401) throw new AgentServiceException(code);
            if (code < 200 || code >= 300) throw new java.io.IOException("Agent service returned " + code);
            return new JSONObject(bytes.toString("UTF-8"));
        } finally {
            c.disconnect();
        }
    }

    private static boolean reportPostureEvent(Context ctx, JSONObject posture, JSONArray findings, String token) throws Exception {
        SharedPreferences prefs = ctx.getSharedPreferences("agent_event_state", Context.MODE_PRIVATE);
        if (findings.length() == 0) {
            prefs.edit().remove("last_signature").remove("last_sent_at")
                    .remove("pending_signature").remove("pending_event_id").apply();
            return true;
        }

        String signature = sha256(findings.toString());
        long now = System.currentTimeMillis();
        String lastSignature = prefs.getString("last_signature", "");
        long lastSentAt = prefs.getLong("last_sent_at", 0L);
        if (signature.equals(lastSignature) && now - lastSentAt < 24L * 60L * 60L * 1000L) return true;

        String pendingSignature = prefs.getString("pending_signature", "");
        String eventId = prefs.getString("pending_event_id", "");
        if (!signature.equals(pendingSignature) || eventId.isEmpty()) {
            eventId = UUID.randomUUID().toString();
            prefs.edit().putString("pending_signature", signature)
                    .putString("pending_event_id", eventId).apply();
        }

        JSONObject details = new JSONObject()
                .put("finding_count", findings.length())
                .put("findings", findings)
                .put("android_release", posture.optString("android_release", "unknown"))
                .put("security_patch", posture.optString("security_patch", "unknown"))
                .put("security_patch_age_days", posture.optInt("security_patch_age_days", -1))
                .put("checked_at", posture.optLong("checked_at", now));
        JSONObject body = new JSONObject()
                .put("event_type", "android.os_integrity")
                .put("event_id", eventId)
                .put("source", "CyberDefence Android device posture agent")
                .put("details", details);
        JSONObject response = post("ingest-security-event", body, token);
        if (!response.optBoolean("accepted", false)) return false;

        prefs.edit().putString("last_signature", signature).putLong("last_sent_at", now)
                .remove("pending_signature").remove("pending_event_id").apply();
        return true;
    }

    // App review signals are reported separately from operating-system integrity findings.
    // They are review indicators only and must never be described as malware detections.
    private static boolean reportAppReviewEvent(Context ctx, JSONObject posture, JSONArray findings, String token) throws Exception {
        SharedPreferences prefs = ctx.getSharedPreferences("agent_event_state", Context.MODE_PRIVATE);
        String lastKey = "app_review_last_signature";
        String sentKey = "app_review_last_sent_at";
        String pendingKey = "app_review_pending_signature";
        String eventKey = "app_review_pending_event_id";
        if (findings.length() == 0) {
            prefs.edit().remove(lastKey).remove(sentKey).remove(pendingKey).remove(eventKey).apply();
            return true;
        }
        String signature = sha256(findings.toString());
        long now = System.currentTimeMillis();
        if (signature.equals(prefs.getString(lastKey, "")) && now - prefs.getLong(sentKey, 0L) < 24L * 60L * 60L * 1000L) return true;
        String pendingSignature = prefs.getString(pendingKey, "");
        String eventId = prefs.getString(eventKey, "");
        if (!signature.equals(pendingSignature) || eventId.isEmpty()) {
            eventId = UUID.randomUUID().toString();
            prefs.edit().putString(pendingKey, signature).putString(eventKey, eventId).apply();
        }
        JSONArray boundedFindings = new JSONArray();
        for (int i = 0; i < findings.length(); i++) boundedFindings.put(findings.optJSONObject(i));
        JSONObject details = new JSONObject()
                .put("finding_count", boundedFindings.length())
                .put("findings", boundedFindings)
                .put("installed_launcher_app_count", posture.optInt("installed_launcher_app_count", 0))
                .put("checked_at", posture.optLong("checked_at", now))
                .put("assessment_type", "app_review_indicators_not_malware_detection");
        while (details.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 12000
                && boundedFindings.length() > 0) {
            boundedFindings.remove(boundedFindings.length() - 1);
            details.put("finding_count", boundedFindings.length());
            details.put("findings_truncated", true);
        }
        JSONObject body = new JSONObject()
                .put("event_type", "android.app_risk")
                .put("event_id", eventId)
                .put("source", "CyberDefence Android app review")
                .put("details", details);
        JSONObject response = post("ingest-security-event", body, token);
        if (!response.optBoolean("accepted", false)) return false;
        prefs.edit().putString(lastKey, signature).putLong(sentKey, now)
                .remove(pendingKey).remove(eventKey).apply();
        return true;
    }

    private static String sha256(String value) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format(java.util.Locale.ROOT, "%02x", b));
        return out.toString();
    }

    private static JSONObject collectPosture(Context ctx) throws Exception {
        KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
        boolean adb = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1;
        boolean dev = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1;
        String patch = Build.VERSION.SECURITY_PATCH;
        // Unknown or unparsable patch dates must not be treated as ancient patches.
        long patchAge = -1;
        try {
            if (patch != null && !patch.trim().isEmpty() && !"unknown".equalsIgnoreCase(patch)) {
                patchAge = Math.max(0, ChronoUnit.DAYS.between(LocalDate.parse(patch), LocalDate.now()));
            }
        } catch (Exception ignored) { }
        DevicePolicyManager dpm = (DevicePolicyManager) ctx.getSystemService(Context.DEVICE_POLICY_SERVICE);
        int encryption = dpm == null ? DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED : dpm.getStorageEncryptionStatus();
        boolean encrypted = encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
                encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER;
        boolean vpnActive = false;
        ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            Network active = cm.getActiveNetwork();
            NetworkCapabilities caps = active == null ? null : cm.getNetworkCapabilities(active);
            vpnActive = caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        }
        boolean suBinary = new File("/system/bin/su").exists() || new File("/system/xbin/su").exists() ||
                new File("/sbin/su").exists() || new File("/system/bin/.ext/.su").exists();
        JSONArray appInventory = collectLauncherApps(ctx);
        return new JSONObject().put("installed_launcher_app_count", appInventory.length())
                .put("installed_launcher_apps", appInventory)
                .put("android_sdk", Build.VERSION.SDK_INT).put("android_release", Build.VERSION.RELEASE)
                .put("security_patch", patch == null ? "unknown" : patch).put("security_patch_age_days", patchAge)
                .put("device_secure_lock", km != null && km.isDeviceSecure()).put("adb_enabled", adb)
                .put("developer_options_enabled", dev).put("build_tags_test_keys", Build.TAGS != null && Build.TAGS.contains("test-keys"))
                .put("su_binary_present", suBinary).put("storage_encrypted", encrypted)
                .put("storage_encryption_status", encryption).put("vpn_transport_active", vpnActive)
                .put("manufacturer", Build.MANUFACTURER).put("model", Build.MODEL).put("checked_at", System.currentTimeMillis());
    }

    // Inventory only apps exposed through Android's launcher visibility rules.
    // This deliberately avoids QUERY_ALL_PACKAGES and does not label apps malicious.
    private static JSONArray collectLauncherApps(Context ctx) throws Exception {
        JSONArray apps = new JSONArray();
        Intent intent = new Intent(Intent.ACTION_MAIN);
        intent.addCategory(Intent.CATEGORY_LAUNCHER);
        PackageManager pm = ctx.getPackageManager();
        java.util.List<ResolveInfo> launchers = pm.queryIntentActivities(intent, 0);
        java.util.TreeMap<String, JSONObject> unique = new java.util.TreeMap<>();
        for (ResolveInfo ri : launchers) {
            if (ri.activityInfo == null || ri.activityInfo.packageName == null) continue;
            String packageName = ri.activityInfo.packageName;
            if (unique.containsKey(packageName)) continue;
            try {
                ApplicationInfo ai = pm.getApplicationInfo(packageName, 0);
                PackageInfo pi = getInventoryPackageInfo(pm, packageName);
                JSONObject item = new JSONObject()
                        .put("package_name", packageName)
                        .put("app_name", String.valueOf(pm.getApplicationLabel(ai)))
                        .put("version_name", pi.versionName == null ? "unknown" : pi.versionName)
                        .put("signer_sha256", signingCertificateSha256(pi))
                        .put("installer_package", installerPackage(pm, packageName))
                        .put("system_app", (ai.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0)
                        // A debuggable build is a review signal, not proof of compromise.
                        .put("debuggable", (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0)
                        // Permission transparency only: a requested permission is not proof
                        // that the app is malicious or that the permission is currently granted.
                        .put("sensitive_permissions", collectSensitivePermissions(pi))
                        .put("granted_sensitive_permissions", collectGrantedSensitivePermissions(pi));
                unique.put(packageName, item);
            } catch (PackageManager.NameNotFoundException ignored) { }
            if (unique.size() >= 40) break;
        }
        for (JSONObject item : unique.values()) apps.put(item);
        return apps;
    }



    // PackageManager omits requestedPermissions unless GET_PERMISSIONS is requested.
    // Use the typed flags API on Android 13+ and the legacy integer flags before that.
    private static PackageInfo getInventoryPackageInfo(PackageManager pm, String packageName)
            throws PackageManager.NameNotFoundException {
        long flags = PackageManager.GET_PERMISSIONS;
        if (Build.VERSION.SDK_INT >= 33) {
            return pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags));
        }
        return pm.getPackageInfo(packageName, (int) flags);
    }

    // Report a small allowlist of high-impact permissions declared by each app.
    // This is a review aid, never a malware verdict or proof of runtime access.
    private static JSONArray collectSensitivePermissions(PackageInfo pi) throws Exception {
        JSONArray reported = new JSONArray();
        String[] requested = pi.requestedPermissions;
        if (requested == null) return reported;
        java.util.Set<String> sensitive = new java.util.TreeSet<>(java.util.Arrays.asList(
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION",
                "android.permission.ACCESS_BACKGROUND_LOCATION",
                "android.permission.READ_CONTACTS",
                "android.permission.WRITE_CONTACTS",
                "android.permission.READ_CALENDAR",
                "android.permission.WRITE_CALENDAR",
                "android.permission.READ_CALL_LOG",
                "android.permission.WRITE_CALL_LOG",
                "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS",
                "android.permission.SEND_SMS",
                "android.permission.READ_PHONE_STATE",
                "android.permission.CALL_PHONE",
                "android.permission.READ_MEDIA_IMAGES",
                "android.permission.READ_MEDIA_VIDEO",
                "android.permission.READ_MEDIA_AUDIO",
                "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.WRITE_EXTERNAL_STORAGE",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.SYSTEM_ALERT_WINDOW"
        ));
        java.util.TreeSet<String> matches = new java.util.TreeSet<>();
        for (String permission : requested) {
            if (permission != null && sensitive.contains(permission)) matches.add(permission);
        }
        for (String permission : matches) reported.put(permission);
        return reported;
    }



    // Runtime-granted state is separate from manifest declarations.
    // This is permission transparency, not evidence of misuse or compromise.
    private static JSONArray collectGrantedSensitivePermissions(PackageInfo pi) {
        JSONArray granted = new JSONArray();
        String[] requested = pi.requestedPermissions;
        int[] flags = pi.requestedPermissionsFlags;
        if (requested == null || flags == null) return granted;
        java.util.Set<String> sensitive = new java.util.TreeSet<>(java.util.Arrays.asList(
                "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
                "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION",
                "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.READ_CONTACTS",
                "android.permission.WRITE_CONTACTS", "android.permission.READ_CALENDAR",
                "android.permission.WRITE_CALENDAR", "android.permission.READ_CALL_LOG",
                "android.permission.WRITE_CALL_LOG", "android.permission.READ_SMS",
                "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
                "android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE",
                "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO",
                "android.permission.READ_MEDIA_AUDIO", "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.SYSTEM_ALERT_WINDOW"));
        java.util.TreeSet<String> matches = new java.util.TreeSet<>();
        for (int i = 0; i < requested.length && i < flags.length; i++) {
            if (requested[i] != null && sensitive.contains(requested[i]) &&
                    (flags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) matches.add(requested[i]);
        }
        for (String permission : matches) granted.put(permission);
        return granted;
    }

    // Certificate fingerprint helps identify repackaged apps; it is not itself a malware verdict.
    // For multiple current signers, hash the sorted set so every signer contributes deterministically.
    private static String signingCertificateSha256(PackageInfo pi) {
        try {
            android.content.pm.Signature[] signatures;
            if (Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                // Use the certificate(s) currently signing the installed APK.
                // Historical signing certificates are intentionally excluded from the inventory.
                signatures = pi.signingInfo.getApkContentsSigners();
            } else {
                signatures = pi.signatures;
            }
            if (signatures == null || signatures.length == 0) return "unknown";
            java.util.ArrayList<String> fingerprints = new java.util.ArrayList<>();
            for (android.content.pm.Signature signature : signatures) {
                if (signature == null) continue;
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(signature.toByteArray());
                fingerprints.add(toHex(digest));
            }
            if (fingerprints.isEmpty()) return "unknown";
            java.util.Collections.sort(fingerprints);
            if (fingerprints.size() == 1) return fingerprints.get(0);
            MessageDigest aggregate = MessageDigest.getInstance("SHA-256");
            for (String fingerprint : fingerprints) {
                aggregate.update(fingerprint.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                aggregate.update((byte) 0);
            }
            return toHex(aggregate.digest());
        } catch (Exception ignored) { return "unknown"; }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b));
        return out.toString();
    }

    private static String installerPackage(PackageManager pm, String packageName) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                String installer = pm.getInstallSourceInfo(packageName).getInstallingPackageName();
                return installer == null ? "unknown" : installer;
            }
            String installer = pm.getInstallerPackageName(packageName);
            return installer == null ? "unknown" : installer;
        } catch (Exception ignored) { return "unknown"; }
    }

    private static JSONArray buildFindings(JSONObject p) throws Exception {
        JSONArray a = new JSONArray();
        if (!p.optBoolean("device_secure_lock", false)) a.put(finding("high","DEVICE_LOCK_MISSING","Device screen lock is not enabled","Enable a PIN, password or biometric-backed screen lock."));
        // Only report a confirmed inactive state. UNSUPPORTED/unknown is not proof of an unencrypted device.
        if (p.optInt("storage_encryption_status", -1) == DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE)
            a.put(finding("medium","DEVICE_STORAGE_ENCRYPTION","Android reports storage encryption is inactive","Review the device's security settings and enable storage encryption if available."));
        if (p.optBoolean("adb_enabled", false)) a.put(finding("medium","ANDROID_ADB_ENABLED","USB debugging is enabled","Disable USB debugging when it is not needed."));
        if (p.optBoolean("developer_options_enabled", false)) a.put(finding("low","ANDROID_DEVELOPER_OPTIONS","Developer options are enabled","Review developer settings and disable them if not required."));
        if (p.optBoolean("build_tags_test_keys", false)) a.put(finding("medium","ANDROID_TEST_KEYS","Build uses test signing keys","Use a manufacturer-signed production Android build."));
        if (p.optBoolean("su_binary_present", false)) a.put(finding("medium","ANDROID_ROOT_INDICATOR","A known root-management binary path exists","Review whether this device has been intentionally rooted. This indicator alone does not prove compromise."));
        if (p.optInt("security_patch_age_days",0) > 90) a.put(finding("medium","ANDROID_SECURITY_PATCH_OLD","Android security patch is older than 90 days","Install the latest security update available for this device."));
        return a;
    }
    private static JSONObject finding(String severity,String code,String title,String description) throws Exception {
        return new JSONObject().put("severity",severity).put("code",code).put("title",title).put("description",description);
    }
}
