using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace CyberDefence.WindowsAgent;

public sealed record DefenderQuickScanResult(
    bool AntivirusEnabled,
    bool RealTimeProtectionEnabled,
    bool ScanExecuted,
    string SignatureVersion,
    DateTimeOffset? SignatureLastUpdated,
    int DetectionsReported,
    string ScanStartedAt,
    string ScanCompletedAt);

public static class ScanTaskClient
{
    private const string Endpoint = "https://tkronsciequupvzcezue.supabase.co/functions/v1/scan-agent-tasks";
    private const string PublishableKey = "sb_publishable_0cvl-IKb0ofFHdXU6mR9GA_xDwmhKJb";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(13) };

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
        // The backend returns { job: null } when no work is queued and { job: {...} }
        // when a task is claimed. It does not return a separate "claimed" boolean.
        if (!root.TryGetProperty("job", out var job) ||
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
                "This Windows preview supports a Microsoft Defender quick scan only. Other scan types are not implemented.",
                new { scan_scope = "unsupported_scan_type", agent_platform = "windows" }, cancellationToken);
            logger.LogWarning("Marked unsupported {ScanType} scan request as failed.", scanType);
            return;
        }

        var timer = Stopwatch.StartNew();
        try
        {
            var posture = await WindowsPosture.CollectAsync(cancellationToken);
            var defender = await RunDefenderQuickScanAsync(cancellationToken);
            if (!defender.AntivirusEnabled || !defender.ScanExecuted)
                throw new InvalidOperationException("Microsoft Defender Antivirus is disabled; the requested quick scan was not run and cannot be reported as completed.");
            var detectionEventSubmitted = defender.DetectionsReported > 0
                ? await ReportDefenderDetectionAsync(config, jobId, defender, logger, cancellationToken)
                : false;
            timer.Stop();
            var findings = BuildFindings(posture);
            if (!defender.RealTimeProtectionEnabled)
                findings.Add(Finding("medium", "WINDOWS_DEFENDER_REALTIME_PROTECTION_OFF",
                    "Microsoft Defender real-time protection is off",
                    "Microsoft Defender reports that real-time protection is disabled. A manual scan may still run, but continuous protection is not active."));
            var summary = new
            {
                threats_found = defender.DetectionsReported,
                items_flagged = findings.Count,
                duration_seconds = Math.Max(0, (int)Math.Ceiling(timer.Elapsed.TotalSeconds)),
                engine_version = "microsoft-defender-native-quick-scan",
                scan_scope = "microsoft_defender_quick_scan",
                antivirus_enabled = defender.AntivirusEnabled,
                real_time_protection_enabled = defender.RealTimeProtectionEnabled,
                signature_version = defender.SignatureVersion,
                signature_last_updated = defender.SignatureLastUpdated?.ToString("o") ?? "unknown",
                scan_started_at = defender.ScanStartedAt,
                scan_completed_at = defender.ScanCompletedAt,
                detection_count_is_provider_reported = true,
                detection_event_submitted = detectionEventSubmitted,
                findings
            };
            await CompleteAsync(config, jobId, "completed", null, summary, cancellationToken);
            logger.LogInformation("Completed Microsoft Defender quick scan {JobId}; provider reported {DetectionCount} detections and {FindingCount} posture findings.",
                jobId, defender.DetectionsReported, findings.Count);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            timer.Stop();
            logger.LogError(error, "Microsoft Defender quick scan failed for task {JobId}.", jobId);
            await CompleteAsync(config, jobId, "failed",
                "Microsoft Defender quick scan could not be completed. Check that Microsoft Defender Antivirus is available and enabled on this Windows computer.",
                new
                {
                    scan_scope = "microsoft_defender_quick_scan",
                    scan_started = true,
                    scan_completed = false,
                    error_category = error is TimeoutException ? "timeout" : "defender_unavailable_or_error",
                    duration_seconds = Math.Max(0, (int)Math.Ceiling(timer.Elapsed.TotalSeconds))
                }, cancellationToken);
        }
    }

    public static async Task<DefenderQuickScanResult> RunDefenderQuickScanAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Microsoft Defender quick scan is supported on Windows only.");

        const string script = @"
$ErrorActionPreference = 'Stop'
Import-Module Defender -ErrorAction Stop
$status = Get-MpComputerStatus -ErrorAction Stop
$started = [DateTimeOffset]::UtcNow
$scanExecuted = [bool]$status.AntivirusEnabled
$detections = @()
if ($scanExecuted) {
  Start-MpScan -ScanType QuickScan -ErrorAction Stop
  # Start-MpScan can return before the provider has finished. Wait for Defender's
  # own QuickScanStartTime/QuickScanEndTime telemetry before reporting completion.
  $deadline = [DateTimeOffset]::UtcNow.AddMinutes(10)
  $scanCompletedAt = $null
  do {
    Start-Sleep -Seconds 2
    $status = Get-MpComputerStatus -ErrorAction Stop
    $reportedStart = $status.QuickScanStartTime
    $reportedEnd = $status.QuickScanEndTime
    if ($reportedStart -and $reportedEnd) {
      $reportedStartUtc = ([DateTimeOffset]$reportedStart).ToUniversalTime()
      $reportedEndUtc = ([DateTimeOffset]$reportedEnd).ToUniversalTime()
      if ($reportedStartUtc -ge $started -and $reportedEndUtc -ge $reportedStartUtc) {
        $scanCompletedAt = $reportedEndUtc
        break
      }
    }
  } while ([DateTimeOffset]::UtcNow -lt $deadline)
  if ($null -eq $scanCompletedAt) {
    throw 'Microsoft Defender did not confirm Quick Scan completion within 10 minutes.'
  }
  $detections = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $started -or $_.LastThreatStatusChangeTime -ge $started })
}
$result = [ordered]@{
  antivirus_enabled = [bool]$status.AntivirusEnabled
  real_time_protection_enabled = [bool]$status.RealTimeProtectionEnabled
  scan_executed = $scanExecuted
  signature_version = [string]$status.AntivirusSignatureVersion
  signature_last_updated = if ($status.AntivirusSignatureLastUpdated) { ([DateTimeOffset]$status.AntivirusSignatureLastUpdated).ToUniversalTime().ToString('o') } else { $null }
  detections_reported = [int]$detections.Count
  scan_started_at = $started.ToString('o')
  scan_completed_at = $scanCompletedAt.ToString('o')
}
$result | ConvertTo-Json -Compress
";
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var start = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var process = new Process { StartInfo = start };
        if (!process.Start()) throw new InvalidOperationException("Could not start the Windows Defender scan process.");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(12));
        var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            try { process.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException("Microsoft Defender quick scan exceeded the 12-minute execution limit.");
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (process.ExitCode != 0)
            throw new InvalidOperationException("Microsoft Defender quick scan failed: " + TrimError(stderr));

        var jsonLine = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Select(line => line.Trim())
            .LastOrDefault(line => line.StartsWith("{", StringComparison.Ordinal));
        if (jsonLine is null)
            throw new InvalidOperationException("Microsoft Defender did not return a valid scan result.");

        using var document = JsonDocument.Parse(jsonLine);
        var result = document.RootElement;
        var signatureUpdated = result.TryGetProperty("signature_last_updated", out var updated) &&
            updated.ValueKind == JsonValueKind.String &&
            DateTimeOffset.TryParse(updated.GetString(), out var parsedUpdated)
                ? parsedUpdated : (DateTimeOffset?)null;

        return new DefenderQuickScanResult(
            result.GetProperty("antivirus_enabled").GetBoolean(),
            result.GetProperty("real_time_protection_enabled").GetBoolean(),
            result.GetProperty("scan_executed").GetBoolean(),
            result.GetProperty("signature_version").GetString() ?? "unknown",
            signatureUpdated,
            result.GetProperty("detections_reported").GetInt32(),
            result.GetProperty("scan_started_at").GetString() ?? "",
            result.GetProperty("scan_completed_at").GetString() ?? "");
    }

    private static async Task<bool> ReportDefenderDetectionAsync(
        AgentSettings config, string jobId, DefenderQuickScanResult result, ILogger logger, CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post,
                "https://tkronsciequupvzcezue.supabase.co/functions/v1/ingest-security-event");
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.SensorKey);
            request.Headers.TryAddWithoutValidation("apikey", PublishableKey);
            request.Content = JsonContent.Create(new
            {
                event_type = "endpoint.malware_detected",
                event_id = jobId,
                source = "Microsoft Defender Antivirus Quick Scan",
                details = new
                {
                    provider = "Microsoft Defender Antivirus",
                    detection_count = result.DetectionsReported,
                    signature_version = result.SignatureVersion,
                    signature_last_updated = result.SignatureLastUpdated,
                    scan_started_at = result.ScanStartedAt,
                    scan_completed_at = result.ScanCompletedAt,
                    provider_reported = true
                }
            });
            using var response = await Http.SendAsync(request, cancellationToken);
            var body = await response.Content.ReadAsStringAsync(cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                logger.LogWarning("Defender detection event ingestion returned HTTP {Code}.", (int)response.StatusCode);
                return false;
            }
            using var document = JsonDocument.Parse(body);
            var accepted = document.RootElement.TryGetProperty("accepted", out var value) &&
                value.ValueKind == JsonValueKind.True;
            if (!accepted) logger.LogWarning("Defender detection event was not accepted by the security event service.");
            return accepted;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            logger.LogError(error, "Could not submit the Microsoft Defender detection event.");
            return false;
        }
    }

    private static string TrimError(string error)
    {
        var safe = new string((error ?? "").Where(ch => !char.IsControl(ch) || ch is '\r' or '\n' or '\t').ToArray());
        return safe.Length <= 1200 ? safe : safe[..1200];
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
