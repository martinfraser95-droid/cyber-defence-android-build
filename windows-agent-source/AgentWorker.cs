using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace CyberDefence.WindowsAgent;

public sealed class AgentWorker : BackgroundService
{
    private readonly ILogger<AgentWorker> log;
    private readonly HttpClient http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly TimeSpan HeartbeatInterval = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan ScanPollInterval = TimeSpan.FromMinutes(1);

    public AgentWorker(ILogger<AgentWorker> logger) => log = logger;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var nextHeartbeat = DateTimeOffset.MinValue;
        var nextConfigurationWarning = DateTimeOffset.MinValue;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var config = AgentConfiguration.Load();
                var now = DateTimeOffset.UtcNow;
                if (config is null)
                {
                    if (now >= nextConfigurationWarning)
                    {
                        log.LogWarning("Agent is installed but not connected. Add this computer in the dashboard and open its one-use connection link.");
                        nextConfigurationWarning = now.Add(HeartbeatInterval);
                    }
                }
                else
                {
                    if (now >= nextHeartbeat)
                    {
                        try
                        {
                            await SendHeartbeatAsync(config, ct);
                            nextHeartbeat = DateTimeOffset.UtcNow.Add(HeartbeatInterval);
                        }
                        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                        catch (Exception error)
                        {
                            log.LogError(error, "Windows security heartbeat failed.");
                            nextHeartbeat = DateTimeOffset.UtcNow.AddMinutes(1);
                        }
                    }
                    try { await ScanTaskClient.ProcessOneAsync(config, log, ct); }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                    catch (Exception error) { log.LogError(error, "Windows device-check request failed."); }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception error) { log.LogError(error, "Windows agent cycle failed."); }

            try { await Task.Delay(ScanPollInterval, ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
        }
    }

    private async Task SendHeartbeatAsync(AgentSettings config, CancellationToken ct)
    {
        var posture = await WindowsPosture.CollectAsync(ct);
        var defenderStatus = await WindowsDefenderStatus.CollectAsync(ct);
        var posturePayload = posture.ToDictionary(entry => entry.Key, entry => entry.Value);
        posturePayload["defender_status_available"] = defenderStatus.Available;
        posturePayload["defender_antivirus_enabled"] = defenderStatus.AntivirusEnabled;
        posturePayload["defender_real_time_protection_enabled"] = defenderStatus.RealTimeProtectionEnabled;
        posturePayload["defender_signature_version"] = defenderStatus.SignatureVersion;
        posturePayload["defender_signature_last_updated"] = defenderStatus.SignatureLastUpdated;
        var signatureFresh = DateTimeOffset.TryParse(defenderStatus.SignatureLastUpdated, out var signatureUpdated) &&
            signatureUpdated <= DateTimeOffset.UtcNow.AddMinutes(5) &&
            DateTimeOffset.UtcNow - signatureUpdated <= TimeSpan.FromDays(7);
        posturePayload["defender_signature_fresh"] = signatureFresh;
        var healthy =
            defenderStatus.Available &&
            defenderStatus.AntivirusEnabled &&
            defenderStatus.RealTimeProtectionEnabled &&
            signatureFresh &&
            posture.GetValueOrDefault("defender_service_running") is true &&
            posture.GetValueOrDefault("firewall_domain_profile_enabled") is true &&
            posture.GetValueOrDefault("firewall_private_profile_enabled") is true &&
            posture.GetValueOrDefault("firewall_public_profile_enabled") is true &&
            posture.GetValueOrDefault("uac_enabled") is true &&
            posture.GetValueOrDefault("remote_desktop_disabled") is true;
        var payload = new
        {
            agent_platform = "windows",
            agent_version = "0.1.5-preview",
            health = healthy ? "healthy" : "degraded",
            posture = posturePayload
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, config.Endpoint);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.SensorKey);
        request.Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
        {
            log.LogWarning("Heartbeat returned HTTP {Code}", (int)response.StatusCode);
            response.EnsureSuccessStatusCode();
        }
        log.LogInformation("Windows heartbeat accepted at {Time}", DateTimeOffset.UtcNow);
    }

    public override void Dispose()
    {
        http.Dispose();
        base.Dispose();
    }
}
