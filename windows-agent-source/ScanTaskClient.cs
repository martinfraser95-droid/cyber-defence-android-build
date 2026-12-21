using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace CyberDefence.WindowsAgent;

public static class ScanTaskClient
{
    private const string Endpoint = "https://tkronsciequupvzcezue.supabase.co/functions/v1/scan-agent-tasks";
    private const string PublishableKey = "sb_publishable_0cvl-IKb0ofFHdXU6mR9GA_xDwmhKJb";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    public static async Task ProcessOneAsync(AgentSettings config, ILogger logger, CancellationToken cancellationToken)
    {
        using var claimRequest = CreateRequest(config, new { operation = "claim" });
        using var claimResponse = await Http.SendAsync(claimRequest, cancellationToken);
        var claimBody = await claimResponse.Content.ReadAsStringAsync(cancellationToken);
        if (!claimResponse.IsSuccessStatusCode)
        {
            logger.LogWarning("Scan task claim returned HTTP {Code}", (int)claimResponse.StatusCode);
            return;
        }

        using var claimDocument = JsonDocument.Parse(claimBody);
        var root = claimDocument.RootElement;
        if (!root.TryGetProperty("claimed", out var claimed) ||
            claimed.ValueKind != JsonValueKind.True ||
            !root.TryGetProperty("job", out var job) ||
            job.ValueKind != JsonValueKind.Object) return;

        var jobId = job.TryGetProperty("id", out var idElement) ? idElement.GetString() : null;
        var scanType = job.TryGetProperty("scan_type", out var typeElement) ? typeElement.GetString() : null;
        if (string.IsNullOrWhiteSpace(jobId) || string.IsNullOrWhiteSpace(scanType))
        {
            logger.LogWarning("Claimed scan task did not contain a valid job ID and scan type.");
            return;
        }

        if (!string.Equals(scanType, "quick", StringComparison.OrdinalIgnoreCase))
        {
            await CompleteAsync(config, jobId, "failed",
                "This Windows agent checks device security settings only. File and malware scans are not implemented.",
                new { scan_scope = "unsupported_scan_type" }, cancellationToken);
            logger.LogWarning("Marked unsupported {ScanType} scan request as failed.", scanType);
            return;
        }

        var timer = Stopwatch.StartNew();
        var posture = await WindowsPosture.CollectAsync(cancellationToken);
        timer.Stop();
        var findings = BuildFindings(posture);
        var summary = new
        {
            files_checked = 0,
            processes_checked = 0,
            threats_found = 0,
            items_flagged = findings.Count,
            duration_seconds = Math.Max(0, (int)Math.Ceiling(timer.Elapsed.TotalSeconds)),
            engine_version = "windows-posture-0.1.2",
            scan_scope = "device_posture_only",
            findings
        };
        await CompleteAsync(config, jobId, "completed", null, summary, cancellationToken);
        logger.LogInformation("Completed Windows device-posture check {JobId} with {FindingCount} settings to review.", jobId, findings.Count);
    }

    private static HttpRequestMessage CreateRequest(AgentSettings config, object body)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, Endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.SensorKey);
        request.Headers.TryAddWithoutValidation("apikey", PublishableKey);
        request.Content = JsonContent.Create(body);
        return request;
    }

    private static async Task CompleteAsync(AgentSettings config, string jobId, string outcome,
        string? failureReason, object resultSummary, CancellationToken cancellationToken)
    {
        using var request = CreateRequest(config, new
        {
            operation = "complete", job_id = jobId, outcome,
            failure_reason = failureReason, result_summary = resultSummary
        });
        using var response = await Http.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException($"Scan task completion returned HTTP {(int)response.StatusCode}.", null, response.StatusCode);
        using var document = JsonDocument.Parse(body);
        if (!document.RootElement.TryGetProperty("saved", out var saved) || saved.ValueKind != JsonValueKind.True)
            throw new InvalidOperationException("Scan task completion was not confirmed by the server.");
    }

    private static List<object> BuildFindings(IReadOnlyDictionary<string, object?> posture)
    {
        var findings = new List<object>();
        if (IsFalse(posture, "defender_service_running"))
            findings.Add(Finding("high", "WINDOWS_DEFENDER_SERVICE_STOPPED",
                "Microsoft Defender service is not running",
                "Windows reports that the Microsoft Defender service is not running. This is a security-setting warning, not evidence that malware was found."));
        AddFirewallFinding(findings, posture, "firewall_domain_profile_enabled", "domain");
        AddFirewallFinding(findings, posture, "firewall_private_profile_enabled", "private");
        AddFirewallFinding(findings, posture, "firewall_public_profile_enabled", "public");
        if (IsFalse(posture, "uac_enabled"))
            findings.Add(Finding("medium", "WINDOWS_UAC_DISABLED", "User Account Control is disabled",
                "Windows reports that User Account Control is disabled. Enable it to add a confirmation barrier to system-level changes."));
        if (IsFalse(posture, "remote_desktop_disabled"))
            findings.Add(Finding("medium", "WINDOWS_REMOTE_DESKTOP_ENABLED", "Remote Desktop is enabled",
                "Windows reports that Remote Desktop connections are allowed. Disable Remote Desktop if you do not need remote access."));
        if (posture.TryGetValue("secure_boot_status", out var secureBoot) &&
            secureBoot is string secureBootText &&
            string.Equals(secureBootText, "disabled", StringComparison.OrdinalIgnoreCase))
            findings.Add(Finding("low", "WINDOWS_SECURE_BOOT_DISABLED", "Secure Boot is disabled",
                "Windows reports that Secure Boot is disabled. Availability depends on device firmware and configuration."));
        return findings;
    }

    private static void AddFirewallFinding(List<object> findings, IReadOnlyDictionary<string, object?> posture, string key, string profile)
    {
        if (IsFalse(posture, key))
            findings.Add(Finding("high", "WINDOWS_FIREWALL_" + profile.ToUpperInvariant() + "_OFF",
                "Windows Firewall is off for the " + profile + " profile",
                "Windows reports that the " + profile + " firewall profile is disabled. Enable the firewall for networks using this profile."));
    }

    private static bool IsFalse(IReadOnlyDictionary<string, object?> posture, string key) =>
        posture.TryGetValue(key, out var value) && value is bool enabled && !enabled;

    private static object Finding(string severity, string code, string title, string description) =>
        new { severity, code, title, description };
}
