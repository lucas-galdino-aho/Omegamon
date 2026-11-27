using System.Text.Json.Nodes;
using Omegamon.Analyzer;
using Omegamon.Core;

namespace Omegamon.Tests;

public class AiTests
{
    private static readonly IpIntel PublicIntel = new() { Address = "203.0.113.9", Category = AddressCategory.Public, CountryCode = "NL", Asn = 64500, AsnOrg = "Example Hosting" };

    [Fact]
    public void Flags_lolbin_temp_path_and_bad_port()
    {
        var proc = new ProcessInfo { Name = "powershell.exe", Path = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", Signature = SignatureState.Valid };
        var reasons = Suspicion.Evaluate(Direction.Outbound, proc.Path, proc.Name, proc, PublicIntel, 4444, null);
        Assert.NotNull(reasons);
        Assert.Contains("lolbin", reasons);
        Assert.Contains("bad-port", reasons);
        Assert.Contains("raw-ip", reasons);

        var dropper = new ProcessInfo { Name = "update.exe", Path = @"C:\Users\someone\AppData\Local\Temp\x\update.exe", Signature = SignatureState.NotEmbedded };
        var r2 = Suspicion.Evaluate(Direction.Outbound, dropper.Path, dropper.Name, dropper, PublicIntel, 443, "cdn.example.com");
        Assert.Contains("user-writable", r2!);
        Assert.Contains("unsigned", r2!);
        Assert.DoesNotContain("raw-ip", r2!);
    }

    [Fact]
    public void Normal_signed_browser_traffic_is_not_suspicious()
    {
        var chrome = new ProcessInfo { Name = "chrome.exe", Path = @"C:\Program Files\Google\Chrome\Application\chrome.exe", Signature = SignatureState.Valid };
        Assert.Null(Suspicion.Evaluate(Direction.Outbound, chrome.Path, chrome.Name, chrome, PublicIntel, 443, "www.google.com"));
        var lan = new IpIntel { Category = AddressCategory.Private };
        var ps = new ProcessInfo { Name = "powershell.exe", Signature = SignatureState.Valid };
        Assert.Null(Suspicion.Evaluate(Direction.Outbound, null, ps.Name, ps, lan, 4444, null));
        Assert.Contains("abuse", Suspicion.Evaluate(Direction.Outbound, chrome.Path, chrome.Name, chrome, new IpIntel { Category = AddressCategory.Public, AbuseScore = 80 }, 443, "x.example")!);
    }

    [Fact]
    public void Context_redacts_user_arguments_local_addresses_and_raw_payload()
    {
        var proc = new ProcessInfo
        {
            Name = "tool.exe", Path = @"C:\Users\jdoe.secret\AppData\Roaming\tool\tool.exe", Signature = SignatureState.Valid, Company = "ACME",
            CommandLine = "\"C:\\Users\\jdoe.secret\\AppData\\Roaming\\tool\\tool.exe\" --token=abc123 --user jdoe.secret", ParentName = "explorer.exe"
        };
        var packets = new List<PayloadPacket>
        {
            new() { Outbound = true, Kind = "http-request", Length = 120, Fields = new() { ["method"] = "GET", ["path"] = "/api/v1/items?session=SECRET", ["text"] = "Authorization: Bearer SECRET", ["hex"] = "deadbeef" } },
            new() { Outbound = true, Kind = "tls-client-hello", Length = 517, Fields = new() { ["sni"] = "api.acme.example" } }
        };
        var json = OmegaInForceContext.Build(Direction.Outbound, Transport.Tcp, proc.Path, proc.Name, proc, "192.168.0.20", 443, 51515, "api.acme.example",
            new IpIntel { Category = AddressCategory.Private, Names = ["api.acme.example"] }, ["unsigned"], 3, false, packets);
        Assert.DoesNotContain("jdoe.secret", json);
        Assert.DoesNotContain("abc123", json);
        Assert.DoesNotContain("SECRET", json);
        Assert.DoesNotContain("deadbeef", json);
        Assert.DoesNotContain("192.168.0.20", json);
        Assert.DoesNotContain("51515", json);
        Assert.Contains("%USERPROFILE%", json);
        Assert.Contains("arguments omitted", json);
        Assert.Contains("api.acme.example", json);
        Assert.Contains("/api/v1/items?…", json);
        var node = JsonNode.Parse(json)!;
        Assert.Equal("private", node["destination"]!["address_kind"]!.GetValue<string>());
        Assert.Null(node["destination"]!["address"]);
    }

    [Fact]
    public void Context_keeps_public_address_and_inbound_service_port()
    {
        var json = OmegaInForceContext.Build(Direction.Inbound, Transport.Tcp, null, "svc.exe", null, "203.0.113.9", 50123, 3389, null, PublicIntel, ["inbound-public"], 1, true, null);
        var node = JsonNode.Parse(json)!;
        Assert.Equal("203.0.113.9", node["destination"]!["address"]!.GetValue<string>());
        Assert.Equal(3389, node["destination"]!["local_service_port"]!.GetValue<int>());
    }

    [Theory]
    [InlineData("{\"verdict\":\"block\",\"confidence\":\"high\",\"summary\":\"s\",\"reasons\":[\"a\",\"b\"],\"check\":\"c\"}", AiVerdict.Block, "high")]
    [InlineData("```json\n{\"verdict\":\"ALLOW\",\"confidence\":\"Medium\",\"summary\":\"s\",\"reasons\":[],\"check\":\"\"}\n```", AiVerdict.Allow, "medium")]
    [InlineData("Here: {\"verdict\":\"maybe\",\"confidence\":\"sure\",\"summary\":\"s\",\"reasons\":[\"x\"]}", AiVerdict.Investigate, "low")]
    public void Parses_model_answers_defensively(string text, AiVerdict verdict, string confidence)
    {
        var advice = new AiAdvice();
        OmegaInForceAdvisor.Parse(text, advice);
        Assert.Equal(verdict, advice.Verdict);
        Assert.Equal(confidence, advice.Confidence);
        Assert.Equal("s", advice.Summary);
    }

    [Fact]
    public void Garbage_answer_is_reported_not_thrown_as_crash()
    {
        Assert.Throws<OmegaInForceException>(() => OmegaInForceAdvisor.Parse("no json here", new AiAdvice()));
    }

    [Theory]
    [InlineData("https://x.services.ai.azure.com/openai/v1/responses", "https://x.services.ai.azure.com/openai/v1")]
    [InlineData("https://api.openai.com/v1/chat/completions/", "https://api.openai.com/v1")]
    [InlineData(" http://localhost:11434/v1/ ", "http://localhost:11434/v1")]
    public void Endpoint_pasted_as_base_url_is_trimmed(string input, string expected)
    {
        Assert.Equal(expected, OmegaInForceAdvisor.NormalizeBaseUrl(input));
    }
}
