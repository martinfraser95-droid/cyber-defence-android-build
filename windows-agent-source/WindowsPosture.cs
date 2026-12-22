using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;
using System.Text.RegularExpressions;

namespace CyberDefence.WindowsAgent;

public static class WindowsPosture
{
    public static async Task<Dictionary<string, object?>> CollectAsync(CancellationToken ct)
    {
        var defender = await RunAsync("sc.exe", "query WinDefend", ct);
        var firewall = await RunAsync("netsh.exe", "advfirewall show allprofiles", ct);
        var secureBoot = await RunAsync("powershell.exe", "-NoProfile -NonInteractive -Command \"try { if (Confirm-SecureBootUEFI) {'enabled'} else {'disabled'} } catch {'unknown'}\"", ct);

        return new()
        {
            ["windows_version"] = Environment.OSVersion.Version.ToString(),
            ["windows_build"] = ReadRegistry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber"),
            ["windows_ubr"] = ReadRegistry(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR"),
            ["defender_service_running"] = ParseServiceRunning(defender),
            ["firewall_domain_profile_enabled"] = ProfileEnabled(firewall, "Domain Profile"),
            ["firewall_private_profile_enabled"] = ProfileEnabled(firewall, "Private Profile"),
            ["firewall_public_profile_enabled"] = ProfileEnabled(firewall, "Public Profile"),
            ["uac_enabled"] = ReadRegistry(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA") == 1,
            ["remote_desktop_disabled"] = ReadRegistry(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") == 1,
            ["secure_boot_status"] = secureBoot.Trim(),
            ["administrator_context"] = IsAdministrator(),
            ["checked_at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        };
    }

    // Deterministic regression checks for parser behavior, including unknown command output.
    public static void ValidateParserBehavior()
    {
        if (ParseServiceRunning("STATE              : 4  RUNNING") != true)
            throw new InvalidOperationException("Defender RUNNING state was not recognised.");
        if (ParseServiceRunning("STATE              : 1  STOPPED") != false)
            throw new InvalidOperationException("Defender STOPPED state was not recognised.");
        if (ParseServiceRunning("service query failed") is not null)
            throw new InvalidOperationException("Unknown Defender state must remain unknown.");

        const string profiles = "Domain Profile Settings:\r\nState ON\r\nPrivate Profile Settings:\r\nState OFF\r\nPublic Profile Settings:\r\nState ON";
        var domain = ProfileEnabled(profiles, "Domain Profile");
        var privateProfile = ProfileEnabled(profiles, "Private Profile");
        var publicProfile = ProfileEnabled(profiles, "Public Profile");
        if (domain != true || privateProfile != false || publicProfile != true)
            throw new InvalidOperationException($"Windows Firewall profile states were not parsed correctly: domain={domain?.ToString() ?? "unknown"}, private={privateProfile?.ToString() ?? "unknown"}, public={publicProfile?.ToString() ?? "unknown"}.");
        if (ProfileEnabled("firewall query failed", "Public Profile") is not null)
            throw new InvalidOperationException("Unknown firewall state must remain unknown.");
    }

    // Return null when Windows did not provide a trustworthy state. Treating
    // command failures or unfamiliar output as "off" creates false alarms.
    private static bool? ParseServiceRunning(string output)
    {
        var match = Regex.Match(output, @"(?im)^\s*STATE\s*:\s*\d+\s+(RUNNING|STOPPED)\s*$");
        if (!match.Success) return null;
        return string.Equals(match.Groups[1].Value, "RUNNING", StringComparison.OrdinalIgnoreCase);
    }

    private static bool? ProfileEnabled(string output, string profile)
    {
        var lines = Regex.Split(output, @"\r?\n");
        for (var i = 0; i < lines.Length; i++)
        {
            if (!lines[i].Trim().StartsWith(profile, StringComparison.OrdinalIgnoreCase)) continue;
            for (var j = i + 1; j < lines.Length; j++)
            {
                var line = lines[j].Trim();
                if (line.EndsWith("Profile Settings:", StringComparison.OrdinalIgnoreCase)) break;
                if (!line.StartsWith("State", StringComparison.OrdinalIgnoreCase)) continue;
                var value = line["State".Length..].Trim();
                if (string.Equals(value, "ON", StringComparison.OrdinalIgnoreCase)) return true;
                if (string.Equals(value, "OFF", StringComparison.OrdinalIgnoreCase)) return false;
                return null;
            }
            return null;
        }
        return null;
    }

    private static int? ReadRegistry(string key, string name)
    {
        try
        {
            using var registry = Registry.LocalMachine.OpenSubKey(key);
            var value = registry?.GetValue(name);
            if (value is int number) return number;
            if (value is string text && int.TryParse(text, out var parsed)) return parsed;
        }
        catch { }
        return null;
    }

    private static bool IsAdministrator()
    {
        try
        {
            return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static async Task<string> RunAsync(string file, string arguments, CancellationToken cancellationToken)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo(file, arguments)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (process is null) return "unavailable";

            var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            try
            {
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                try { if (!process.HasExited) process.Kill(true); } catch { }
                if (cancellationToken.IsCancellationRequested) throw;
                return "timeout";
            }

            await Task.WhenAll(stdout, stderr);
            return process.ExitCode == 0 ? stdout.Result : "unavailable";
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return "unavailable";
        }
    }
}
