using System.Security.Cryptography;
using System.Text.Json;

namespace CyberDefence.WindowsAgent;

public sealed record AgentSettings(string Endpoint, string SensorKey);

public static class AgentConfiguration
{
    public const string HeartbeatEndpoint = "https://tkronsciequupvzcezue.supabase.co/functions/v1/agent-heartbeat";
    private static readonly string PathName = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "CyberDefenceAI", "agent.bin");

    public static void Save(string endpoint, string key)
    {
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.AbsoluteUri, HeartbeatEndpoint, StringComparison.Ordinal))
            throw new ArgumentException("Only the approved Cyber Defence HTTPS heartbeat endpoint is permitted.");

        if (string.IsNullOrWhiteSpace(key) ||
            !key.StartsWith("cdef_", StringComparison.Ordinal) ||
            key.Length < 60 || key.Length > 512)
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
                !config.SensorKey.StartsWith("cdef_", StringComparison.Ordinal) ||
                config.SensorKey.Length < 60 || config.SensorKey.Length > 512)
                return null;
            return config;
        }
        catch { return null; }
        finally { if (raw is not null) CryptographicOperations.ZeroMemory(raw); }
    }
}
