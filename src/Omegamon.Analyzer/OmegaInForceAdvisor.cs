using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Anthropic;
using Anthropic.Exceptions;
using Anthropic.Models.Beta.Messages;
using Omegamon.Core;

namespace Omegamon.Analyzer;

public sealed record AiConfig(AiProvider Provider, string Model, string? BaseUrl, string? ApiKey);

public sealed class OmegaInForceAdvisor : IDisposable
{
    private static readonly string[] FallbackModels = ["claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"];
    private static readonly string[] EffortModels = ["claude-fable-5", "claude-mythos-5", "claude-opus-5", "claude-sonnet-5", "claude-haiku-5", "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8", "claude-sonnet-4-6"];

    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(90) };
    private AnthropicClient? _anthropic;
    private string? _anthropicKey;

    private static string SystemPrompt(string language) => $"""
        You help the user of a Windows host firewall decide whether to allow or block one network connection.
        You receive a JSON description of it: the process that opened it (file, publisher, signature, parent, Windows services), the destination (DNS names, owner/ASN, country, reputation), flags raised by the firewall's own heuristics, and, when available, a decoded summary of the first packets. TLS traffic is encrypted, so only metadata such as the SNI is visible. User names, command-line arguments, local addresses and the machine name were removed for privacy; do not treat their absence as suspicious.
        Recommend "block" when the evidence points to malware, command-and-control, data exfiltration, a process that has no reason to reach this destination, or telemetry the user is unlikely to want. Recommend "allow" when the publisher, destination and behaviour fit a legitimate, expected use. Recommend "investigate" when the evidence is mixed or too thin, and say what to check. Corporate security and connectivity agents (EDR, VPN, proxy, device management) are expected on managed machines.
        Base the confidence on the evidence actually present. Write "summary", "reasons" and "check" in {language}: one or two sentences for the summary, at most four short reasons, one short sentence for what to check.
        """;

    private static readonly Dictionary<string, JsonElement> Schema = new()
    {
        ["type"] = JsonSerializer.SerializeToElement("object"),
        ["properties"] = JsonSerializer.SerializeToElement(new
        {
            verdict = new { type = "string", @enum = new[] { "block", "allow", "investigate" } },
            confidence = new { type = "string", @enum = new[] { "low", "medium", "high" } },
            summary = new { type = "string" },
            reasons = new { type = "array", items = new { type = "string" } },
            check = new { type = "string" }
        }),
        ["required"] = JsonSerializer.SerializeToElement(new[] { "verdict", "confidence", "summary", "reasons", "check" }),
        ["additionalProperties"] = JsonSerializer.SerializeToElement(false)
    };

    public async Task<AiAdvice> AnalyzeAsync(AiConfig config, string key, string contextJson, string language, CancellationToken ct)
    {
        var advice = new AiAdvice { Key = key, Provider = config.Provider, Model = config.Model, SentJson = contextJson };
        var lang = language.StartsWith("pt", StringComparison.OrdinalIgnoreCase) ? "Brazilian Portuguese" : "English";
        try
        {
            var text = config.Provider == AiProvider.Anthropic
                ? await AskAnthropicAsync(config, contextJson, lang, ct)
                : await AskOpenAiCompatibleAsync(config, contextJson, lang, ct);
            Parse(text, advice);
        }
        catch (AnthropicUnauthorizedException) { advice.Error = "unauthorized"; }
        catch (AnthropicForbiddenException) { advice.Error = "forbidden"; }
        catch (AnthropicNotFoundException) { advice.Error = "model-not-found"; }
        catch (AnthropicRateLimitException) { advice.Error = "rate-limited"; }
        catch (AnthropicBadRequestException ex) { advice.Error = "bad-request: " + Short(ex.Message); }
        catch (Anthropic5xxException) { advice.Error = "provider-unavailable"; }
        catch (AnthropicIOException) { advice.Error = "network"; }
        catch (AnthropicApiException ex) { advice.Error = Short(ex.Message); }
        catch (OmegaInForceException ex) { advice.Error = ex.Message; }
        catch (HttpRequestException ex) { advice.Error = ex.StatusCode is { } code ? $"http-{(int)code}" : "network"; }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { advice.Error = "timeout"; }
        catch (JsonException) { advice.Error = "invalid-response"; }
        advice.At = DateTime.Now;
        return advice;
    }

    private async Task<string> AskAnthropicAsync(AiConfig config, string contextJson, string language, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(config.ApiKey)) throw new OmegaInForceException("no-key");
        if (_anthropic == null || _anthropicKey != config.ApiKey)
        {
            _anthropic = new AnthropicClient { ApiKey = config.ApiKey };
            _anthropicKey = config.ApiKey;
        }
        var model = config.Model;
        var parameters = new MessageCreateParams
        {
            Model = model,
            MaxTokens = 16000,
            System = SystemPrompt(language),
            Messages = [new BetaUserMessageParam { Content = contextJson }],
            OutputConfig = new BetaOutputConfig
            {
                Effort = EffortModels.Any(m => model.StartsWith(m, StringComparison.Ordinal)) ? Effort.Medium : null,
                Format = new BetaJsonOutputFormat { Schema = Schema }
            }
        };
        if (FallbackModels.Contains(model))
        {
            parameters = parameters with
            {
                Betas = ["server-side-fallback-2026-07-01"],
                Fallbacks = new Default()
            };
        }
        var response = await _anthropic.Beta.Messages.Create(parameters, ct);
        if (response.StopReason == "refusal") throw new OmegaInForceException("refused");
        if (response.StopReason == "max_tokens") throw new OmegaInForceException("truncated");
        var text = new StringBuilder();
        foreach (var block in response.Content)
            if (block.TryPickText(out var t)) text.Append(t.Text);
        return text.ToString();
    }

    private async Task<string> AskOpenAiCompatibleAsync(AiConfig config, string contextJson, string language, CancellationToken ct)
    {
        var baseUrl = NormalizeBaseUrl(config.BaseUrl ?? AiDefaults.OpenAiBaseUrl);
        var body = new JsonObject
        {
            ["model"] = config.Model,
            ["messages"] = new JsonArray(
                new JsonObject { ["role"] = "system", ["content"] = SystemPrompt(language) + "\nReply with a single JSON object with the keys verdict, confidence, summary, reasons (array of strings) and check." },
                new JsonObject { ["role"] = "user", ["content"] = contextJson }),
            ["response_format"] = new JsonObject { ["type"] = "json_object" }
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, baseUrl + "/chat/completions")
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrWhiteSpace(config.ApiKey))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.ApiKey);
            if (request.RequestUri!.Host.EndsWith(".azure.com", StringComparison.OrdinalIgnoreCase)) request.Headers.Add("api-key", config.ApiKey);
        }
        using var response = await _http.SendAsync(request, ct);
        var raw = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode)
            throw new OmegaInForceException(response.StatusCode switch
            {
                System.Net.HttpStatusCode.Unauthorized => "unauthorized",
                System.Net.HttpStatusCode.Forbidden => "forbidden",
                System.Net.HttpStatusCode.NotFound => "model-not-found",
                System.Net.HttpStatusCode.TooManyRequests => "rate-limited",
                _ => $"http-{(int)response.StatusCode}"
            });
        var doc = JsonNode.Parse(raw);
        return doc?["choices"]?[0]?["message"]?["content"]?.GetValue<string>() ?? throw new OmegaInForceException("invalid-response");
    }

    public static string NormalizeBaseUrl(string url)
    {
        var u = url.Trim().TrimEnd('/');
        foreach (var suffix in new[] { "/chat/completions", "/responses", "/completions" })
            if (u.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return u[..^suffix.Length];
        return u;
    }

    public static void Parse(string text, AiAdvice advice)
    {
        var json = text.Trim();
        var start = json.IndexOf('{');
        var end = json.LastIndexOf('}');
        if (start < 0 || end <= start) throw new OmegaInForceException("invalid-response");
        var node = JsonNode.Parse(json[start..(end + 1)]) ?? throw new OmegaInForceException("invalid-response");
        advice.Verdict = (node["verdict"]?.GetValue<string>() ?? "").ToLowerInvariant() switch
        {
            "block" => AiVerdict.Block,
            "allow" => AiVerdict.Allow,
            _ => AiVerdict.Investigate
        };
        var confidence = (node["confidence"]?.GetValue<string>() ?? "low").ToLowerInvariant();
        advice.Confidence = confidence is "high" or "medium" ? confidence : "low";
        advice.Summary = Short(node["summary"]?.GetValue<string>() ?? "", 600);
        advice.Reasons = node["reasons"] is JsonArray arr ? arr.Select(r => Short(r?.GetValue<string>() ?? "", 240)).Where(r => r.Length > 0).Take(4).ToList() : [];
        var check = node["check"]?.GetValue<string>();
        advice.Check = string.IsNullOrWhiteSpace(check) ? null : Short(check, 300);
    }

    private static string Short(string s, int max = 200) => s.Length > max ? s[..max] + "…" : s;

    public void Dispose() => _http.Dispose();
}

public sealed class OmegaInForceException(string message) : Exception(message);
