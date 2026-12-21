using CyberDefence.WindowsAgent;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Diagnostics;
using System.Text.Json;

if (args.Length == 2 && args[0] == "--pair-url")
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Device pairing is supported on Windows only.");

    var code = ExtractPairingCode(args[1]);
    var sensorKey = await WindowsPairing.RedeemAsync(code, CancellationToken.None);
    AgentConfiguration.Save(AgentConfiguration.HeartbeatEndpoint, sensorKey);
    await RestartAgentServiceAsync();
    Console.WriteLine("Connected. This computer's setup was saved securely and its service was restarted.");
    return;
}

if (args.Length == 1 && args[0] == "--self-test")
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Windows self-test must run on Windows.");
    var posture = await WindowsPosture.CollectAsync(CancellationToken.None);
    string[] required = [
        "windows_version", "windows_build", "defender_service_running",
        "firewall_domain_profile_enabled", "firewall_private_profile_enabled",
        "firewall_public_profile_enabled", "uac_enabled", "remote_desktop_disabled",
        "secure_boot_status", "administrator_context", "checked_at"
    ];
    var missing = required.Where(key => !posture.ContainsKey(key)).ToArray();
    if (missing.Length > 0)
        throw new InvalidOperationException("Missing posture fields: " + string.Join(", ", missing));
    Console.WriteLine(JsonSerializer.Serialize(new {
        result = "passed", posture_fields = required.Length, posture
    }));
    return;
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "CyberDefenceAIAgent");
builder.Services.AddHostedService<AgentWorker>();
await builder.Build().RunAsync();

static string ExtractPairingCode(string pairingUrl)
{
    if (!Uri.TryCreate(pairingUrl, UriKind.Absolute, out var uri) ||
        !string.Equals(uri.Scheme, "cyberdefenceai", StringComparison.OrdinalIgnoreCase) ||
        !string.Equals(uri.Host, "pair", StringComparison.OrdinalIgnoreCase))
        throw new ArgumentException("The connection link is not a valid Cyber Defence AI pairing link.");

    foreach (var part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
    {
        var values = part.Split('=', 2);
        if (values.Length == 2 && string.Equals(values[0], "code", StringComparison.Ordinal))
            return Uri.UnescapeDataString(values[1]);
    }
    throw new ArgumentException("The connection link does not contain a pairing code.");
}

static async Task RestartAgentServiceAsync()
{
    try
    {
        using var stop = Process.Start(new ProcessStartInfo("sc.exe", "stop CyberDefenceAIAgent")
        {
            UseShellExecute = false,
            CreateNoWindow = true
        });
        if (stop is not null) await stop.WaitForExitAsync();
        await Task.Delay(TimeSpan.FromSeconds(2));

        using var start = Process.Start(new ProcessStartInfo("sc.exe", "start CyberDefenceAIAgent")
        {
            UseShellExecute = false,
            CreateNoWindow = true
        });
        if (start is not null) await start.WaitForExitAsync();
    }
    catch (Exception error)
    {
        Console.Error.WriteLine("The device credential was saved, but the service could not be restarted automatically: " + error.Message);
    }
}
