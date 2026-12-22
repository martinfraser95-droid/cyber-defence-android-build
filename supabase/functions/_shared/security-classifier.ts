export function classify(type: string, details: Record<string, unknown>) {
  let severity: "info" | "low" | "medium" | "high" | "critical" = "low";
  let confidence = 0.55;
  let explanation = "A security event was recorded and requires contextual review.";

  switch (type) {
    case "endpoint.ransomware_signal":
      severity = "critical"; confidence = 0.96;
      explanation = "An endpoint reported behaviour associated with ransomware. Verify the endpoint alert and isolate only through an approved response workflow.";
      break;
    case "endpoint.malware_detected":
      severity = "high"; confidence = 0.92;
      explanation = "An endpoint security sensor reported malware. Validate the sensor result and investigate the affected asset.";
      break;
    case "network.c2_indicator":
      severity = "high"; confidence = 0.84;
      explanation = "A network sensor reported a possible command-and-control indicator. Confirm the indicator against trusted threat intelligence.";
      break;
    case "cloud.privilege_escalation":
      severity = "high"; confidence = 0.82;
      explanation = "A cloud identity or permission change may have increased privileges unexpectedly. Verify the actor and change request.";
      break;
    case "cloud.unusual_data_export":
      severity = "medium"; confidence = 0.68;
      explanation = "An unusual data export was reported. Compare it with the account's normal activity and approved business operations.";
      break;
    case "auth.failed_login": {
      // Accept only a server-derived numeric count. Coercing strings such as
      // "100" would let malformed or caller-controlled input inflate severity.
      const rawCount = details.failure_count;
      const count = typeof rawCount === "number" && Number.isSafeInteger(rawCount) && rawCount >= 0
        ? rawCount
        : 1;
      if (count >= 10) {
        severity = "high"; confidence = 0.88;
        explanation = "A burst of failed sign-in attempts may indicate password guessing. Check source, account, and legitimate authentication activity.";
      } else if (count >= 5) {
        severity = "medium"; confidence = 0.72;
        explanation = "Repeated failed sign-ins were reported. Check whether the activity is expected.";
      } else {
        severity = "low"; confidence = 0.52;
        explanation = "A failed sign-in was reported. A single failure is not enough to conclude an attack.";
      }
      break;
    }
    case "auth.mfa_disabled":
      severity = "medium"; confidence = 0.75;
      explanation = "Multi-factor authentication was disabled. Confirm this was an authorised account change.";
      break;
    case "endpoint.suspicious_execution":
    case "endpoint.process_started":
      severity = "medium"; confidence = 0.62;
      explanation = "Endpoint execution telemetry was reported. Correlate process lineage, signer, prevalence and user context before classifying it as malicious.";
      break;
    case "endpoint.file_changed":
      severity = "low"; confidence = 0.55;
      explanation = "A monitored file change was reported. Check path, signer, parent process and whether the change was expected.";
      break;
    case "android.app_risk":
    case "android.os_integrity": {
      // Derive Android severity from a strict server-side allowlist of finding codes.
      // Never trust the sensor's submitted severity, title, or recommended action.
      const rawFindings = Array.isArray(details.findings) ? details.findings : [];
      const known: Record<string, { severity: "low" | "medium" | "high"; explanation: string }> = {
        DEVICE_LOCK_MISSING: { severity: "high", explanation: "The device has no secure screen lock." },
        DEVICE_STORAGE_ENCRYPTION: { severity: "medium", explanation: "Android reports storage encryption is inactive." },
        ANDROID_ADB_ENABLED: { severity: "medium", explanation: "USB debugging is enabled." },
        ANDROID_DEVELOPER_OPTIONS: { severity: "low", explanation: "Developer options are enabled." },
        ANDROID_TEST_KEYS: { severity: "medium", explanation: "The Android build uses test signing keys." },
        ANDROID_ROOT_INDICATOR: { severity: "medium", explanation: "A known root-management binary path exists; this alone does not prove compromise." },
        ANDROID_SECURITY_PATCH_OLD: { severity: "medium", explanation: "The Android security patch is older than the supported freshness window." },
      };
      const mapped = rawFindings
        .filter((item): item is Record<string, unknown> => !!item && typeof item === "object" && !Array.isArray(item))
        .map(item => typeof item.code === "string" ? known[item.code] : undefined)
        .filter((item): item is { severity: "low" | "medium" | "high"; explanation: string } => !!item);
      const rank = { low: 1, medium: 2, high: 3 };
      const strongest = mapped.reduce((best, item) => rank[item.severity] > rank[best] ? item.severity : best, "low" as "low" | "medium" | "high");
      severity = mapped.length ? strongest : "low";
      confidence = mapped.length ? 0.85 : 0.35;
      explanation = mapped.length
        ? mapped.map(item => item.explanation).join(" ")
        : "The Android agent sent no recognised posture finding. No device compromise is inferred.";
      break;
    }
    case "network.dns_query":
    case "network.connection":
      severity = "low"; confidence = 0.5;
      explanation = "Network activity was recorded for behavioural analysis. A single DNS query or connection is not evidence of compromise.";
      break;
    case "network.intrusion_signal":
      severity = "high"; confidence = 0.78;
      explanation = "A network sensor reported a possible intrusion pattern. Correlate source, destination, protocol and adjacent events before containment.";
      break;
    case "network.port_scan":
      severity = "medium"; confidence = 0.65;
      explanation = "A network sensor reported scanning-like traffic. Distinguish authorised security testing from unauthorised reconnaissance.";
      break;
    case "auth.account_locked":
    case "security.policy_changed":
      severity = "low"; confidence = 0.6;
      explanation = "A security-relevant account or policy change was reported and should be checked against authorised activity.";
      break;
  }
  return { severity, confidence, explanation };
}
