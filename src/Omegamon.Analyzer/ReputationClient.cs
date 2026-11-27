using System.Net;
using System.Text.Json;

namespace Omegamon.Analyzer;

public sealed record Reputation(int Score, int Reports, string? Isp, string? UsageType, bool? IsTor, string? Domain, DateTime CheckedAt);

public sealed class ReputationClient(HttpClient http)
{
    private const int DailyBudget = 900;
    private readonly object _gate = new();
    private DateOnly _day = DateOnly.FromDateTime(DateTime.UtcNow);
    private int _used;

    public string? ApiKey { get; set; }

    public bool CanQuery
    {
        get
        {
            lock (_gate)
            {
                var today = DateOnly.FromDateTime(DateTime.UtcNow);
                if (today != _day)
                {
                    _day = today;
                    _used = 0;
                }
                return !string.IsNullOrWhiteSpace(ApiKey) && _used < DailyBudget;
            }
        }
    }

    public async Task<Reputation?> CheckAsync(IPAddress ip, CancellationToken ct)
    {
        if (!CanQuery) return null;
        lock (_gate) _used++;
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip.ToString())}&maxAgeInDays=90");
        req.Headers.Add("Key", ApiKey);
        req.Headers.Add("Accept", "application/json");
        using var resp = await http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        if (!doc.RootElement.TryGetProperty("data", out var d)) return null;
        return new Reputation(
            d.TryGetProperty("abuseConfidenceScore", out var s) && s.ValueKind == JsonValueKind.Number ? s.GetInt32() : 0,
            d.TryGetProperty("totalReports", out var r) && r.ValueKind == JsonValueKind.Number ? r.GetInt32() : 0,
            Str(d, "isp"),
            Str(d, "usageType"),
            d.TryGetProperty("isTor", out var t) && t.ValueKind is JsonValueKind.True or JsonValueKind.False ? t.GetBoolean() : null,
            Str(d, "domain"),
            DateTime.Now);
    }

    private static string? Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}
