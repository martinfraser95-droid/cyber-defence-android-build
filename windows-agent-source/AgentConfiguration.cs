using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CyberDefence.WindowsAgent;

public sealed record AgentSettings(string Endpoint, string SensorKey);

public static class AgentConfiguration
{
    public const string HeartbeatEndpoint = "https://tkronsciequupvzcezue.supabase.co/functions/v1/agent-heartbeat";
    private static readonly string PathName = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "CyberDefenceAI", "agent.bin");
    private static readonly Regex SensorKeyPattern = new("^cdef_[a-f0-9]{64}$", RegexOptions.CultureInvariant);

    public static void Save(string endpoint, string key)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.AbsoluteUri, HeartbeatEndpoint, StringComparison.Ordinal))
            throw new ArgumentException("Only the approved Cyber Defence HTTPS heartbeat endpoint is permitted.");

        if (string.IsNullOrWhiteSpace(key) || !SensorKeyPattern.IsMatch(key))
            throw new ArgumentException("The one-time device connection returned an invalid sensor credential.");

        Directory.CreateDirectory(Path.GetDirectoryName(PathName)!);
        var raw = JsonSerializer.SerializeToUtf8Bytes(new AgentSettings(HeartbeatEndpoint, key));
        try
        {
            var protectedBytes = ProtectedData.Protect(raw, null, DataProtectionScope.LocalMachine);
            try { File.WriteAllBytes(PathName, protectedBytes); }
            finally { CryptographicOperations.ZeroMemory(protectedBytes); }
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }

    public static AgentSettings? Load()
    {
        if (!File.Exists(PathName)) return null;
        byte[]? raw = null;
        try
        {
            var encrypted = File.ReadAllBytes(PathName);
            raw = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.LocalMachine);
            var config = JsonSerializer.Deserialize<AgentSettings>(raw);
            if (config is null ||
                !string.Equals(config.Endpoint, HeartbeatEndpoint, StringComparison.Ordinal) ||
                string.IsNullOrWhiteSpace(config.SensorKey) ||
                !SensorKeyPattern.IsMatch(config.SensorKey))
                return null;
            return config;
        }
        catch { return null; }
        finally { if (raw is not null) CryptographicOperations.ZeroMemory(raw); }
    }
}
