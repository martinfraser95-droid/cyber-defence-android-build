using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CyberDefence.WindowsAgent;

public static class WindowsPairing
{
    private const string SupabaseUrl = "https://tkronsciequupvzcezue.supabase.co";
    private const string PublishableKey = "sb_publishable_0cvl-IKb0ofFHdXU6mR9GA_xDwmhKJb";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private static readonly Regex PairingCodePattern = new("^pair_[a-f0-9]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex SensorKeyPattern = new("^cdef_[a-f0-9]{64}$", RegexOptions.CultureInvariant);

    public static async Task<string> RedeemAsync(string code, CancellationToken cancellationToken)
    {
        if (!PairingCodePattern.IsMatch(code ?? string.Empty))
            throw new ArgumentException("The secure setup link is invalid or incomplete.");

        using var request = new HttpRequestMessage(
            HttpMethod.Post, SupabaseUrl + "/functions/v1/redeem-device-pairing");
        request.Headers.TryAddWithoutValidation("apikey", PublishableKey);
        request.Content = new StringContent(
            JsonSerializer.Serialize(new { code }), Encoding.UTF8, "application/json");

        using var response = await Http.SendAsync(request, cancellationToken);
        var body = await response.Content.ReadAsStringAsync(cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            if (response.StatusCode == HttpStatusCode.Unauthorized &&
                body.Contains("This setup link has expired or has already been used", StringComparison.Ordinal))
                throw new InvalidOperationException("The secure setup link has expired or has already been used.");
            throw new HttpRequestException(
                $"The pairing service returned HTTP {(int)response.StatusCode}.", null, response.StatusCode);
        }

        using var document = JsonDocument.Parse(body);
        var root = document.RootElement;
        if (!root.TryGetProperty("connected", out var connected) ||
            connected.ValueKind != JsonValueKind.True ||
            !root.TryGetProperty("sensor_key", out var sensorKeyElement) ||
            sensorKeyElement.ValueKind != JsonValueKind.String)
            throw new InvalidOperationException("The secure setup response was incomplete.");

        var sensorKey = sensorKeyElement.GetString();
        if (string.IsNullOrWhiteSpace(sensorKey) || !SensorKeyPattern.IsMatch(sensorKey))
            throw new InvalidOperationException("The secure setup response contained an invalid device credential.");

        return sensorKey;
    }
}
