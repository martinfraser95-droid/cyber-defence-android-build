using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace CyberDefence.WindowsAgent;

public sealed record DefenderProtectionStatus(
    bool Available,
    bool AntivirusEnabled,
    bool RealTimeProtectionEnabled,
    string SignatureVersion,
    string SignatureLastUpdated,
    string ErrorCategory);

public static class WindowsDefenderStatus
{
    public static async Task<DefenderProtectionStatus> CollectAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
            return new(false, false, false, "unknown", "unknown", "unsupported_platform");

        const string script = @"
$ErrorActionPreference = 'Stop'
Import-Module Defender -ErrorAction Stop
$s = Get-MpComputerStatus -ErrorAction Stop
[ordered]@{
  antivirus_enabled = [bool]$s.AntivirusEnabled
  real_time_protection_enabled = [bool]$s.RealTimeProtectionEnabled
  signature_version = [string]$s.AntivirusSignatureVersion
  signature_last_updated = if ($s.AntivirusSignatureLastUpdated) { ([DateTimeOffset]$s.AntivirusSignatureLastUpdated).ToUniversalTime().ToString('o') } else { 'unknown' }
} | ConvertTo-Json -Compress
";
        try
        {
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
            if (!process.Start())
                return new(false, false, false, "unknown", "unknown", "process_start_failed");

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            var stdoutTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var stderrTask = process.StandardError.ReadToEndAsync(timeout.Token);
            try
            {
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return new(false, false, false, "unknown", "unknown", "status_query_timeout");
            }

            var stdout = await stdoutTask;
            _ = await stderrTask;
            if (process.ExitCode != 0)
                return new(false, false, false, "unknown", "unknown", "defender_status_unavailable");

            var jsonLine = stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Trim())
                .LastOrDefault(line => line.StartsWith("{", StringComparison.Ordinal));
            if (jsonLine is null)
                return new(false, false, false, "unknown", "unknown", "invalid_status_response");

            using var document = JsonDocument.Parse(jsonLine);
            var root = document.RootElement;
            return new(
                true,
                root.GetProperty("antivirus_enabled").GetBoolean(),
                root.GetProperty("real_time_protection_enabled").GetBoolean(),
                root.GetProperty("signature_version").GetString() ?? "unknown",
                root.GetProperty("signature_last_updated").GetString() ?? "unknown",
                "none");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            return new(false, false, false, "unknown", "unknown", error.GetType().Name);
        }
    }
}
