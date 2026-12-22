using CyberDefence.WindowsAgent;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Text.Json;

if (args.Length == 1 && args[0] == "--pairing-endpoint-smoke-test")
{
    try
    {
        await WindowsPairing.RedeemAsync("pair_" + new string('0', 64), CancellationToken.None);
        throw new InvalidOperationException("The pairing endpoint unexpectedly accepted an unknown setup code.");
    }
    catch (InvalidOperationException error) when (
        error.Message.Contains("expired or has already been used", StringComparison.OrdinalIgnoreCase))
    {
        Console.WriteLine("Pairing endpoint reachable; unknown one-use code was rejected.");
        return;
    }
}

if (args.Length == 2 && args[0] == "--pair-url")
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Device pairing is supported on Windows only.");

    var code = ExtractPairingCode(args[1]);
    var sensorKey = await WindowsPairing.RedeemAsync(code, CancellationToken.None);
    AgentConfiguration.Save(AgentConfiguration.HeartbeatEndpoint, sensorKey);
    Console.WriteLine("Connected. This computer's setup was saved securely.");
    return;
}

if (args.Length == 1 && args[0] == "--defender-scan-self-test")
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Microsoft Defender scan self-test must run on Windows.");
    var result = await ScanTaskClient.RunDefenderQuickScanAsync(CancellationToken.None);
    Console.WriteLine(JsonSerializer.Serialize(new {
        result = "passed",
        engine = "Microsoft Defender",
        scan_scope = "quick",
        scan_result = result,
        note = result.ScanExecuted
            ? "Microsoft Defender Quick Scan completed. Protection state is reported separately."
            : "Microsoft Defender Antivirus is disabled on this runner; scan was correctly skipped and no protection state is claimed."
    }));
    return;
}

if (args.Length == 1 && args[0] == "--self-test")
{
    if (!OperatingSystem.IsWindows())
        throw new PlatformNotSupportedException("Windows self-test must run on Windows.");
    WindowsPosture.ValidateParserBehavior();
    var posture = await WindowsPosture.CollectAsync(CancellationToken.None);
    var defenderStatus = await WindowsDefenderStatus.CollectAsync(CancellationToken.None);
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
        result = "passed",
        posture_fields = required.Length,
        posture,
        defender_status = defenderStatus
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
