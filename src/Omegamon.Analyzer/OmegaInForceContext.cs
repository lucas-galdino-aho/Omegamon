using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Omegamon.Core;

namespace Omegamon.Analyzer;

public static partial class OmegaInForceContext
{
    private static readonly HashSet<string> PayloadFields = ["sni", "alpn", "method", "path", "status", "name", "type", "answers", "banner", "tls13"];
    private const int MaxValue = 160;
    private const int MaxPackets = 12;

    [GeneratedRegex(@"(?i)\b[a-z]:\\users\\[^\\/:*?""<>|\r\n]+", RegexOptions.CultureInvariant)]
    private static partial Regex UserProfile();

    [GeneratedRegex(@"(?i)\\\\users\\\\[^\\]+", RegexOptions.CultureInvariant)]
    private static partial Regex EscapedProfile();

    public static string Redact(string? value)
    {
        if (string.IsNullOrEmpty(value)) return value ?? "";
        var s = UserProfile().Replace(value, "%USERPROFILE%");
        s = EscapedProfile().Replace(s, @"\\users\\<user>");
        var machine = Environment.MachineName;
        if (machine.Length > 2) s = s.Replace(machine, "<host>", StringComparison.OrdinalIgnoreCase);
        foreach (var user in KnownUsers())
            if (user.Length > 2) s = Regex.Replace(s, $@"(?i)(?<![a-z0-9]){Regex.Escape(user)}(?![a-z0-9])", "<user>");
        return s.Length > MaxValue * 2 ? s[..(MaxValue * 2)] + "…" : s;
    }

    private static IEnumerable<string> KnownUsers()
    {
        var name = Environment.UserName;
        if (!name.EndsWith('$') && !name.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)) yield return name;
        var profiles = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows)[..3], "Users");
        string[] dirs;
        try { dirs = Directory.GetDirectories(profiles); }
        catch { yield break; }
        foreach (var d in dirs)
        {
            var n = Path.GetFileName(d);
            if (n is "Public" or "Default" or "Default User" or "All Users") continue;
            yield return n;
        }
    }

    private static string? Clip(string? v)
    {
        if (string.IsNullOrWhiteSpace(v)) return null;
        var s = Redact(v.Trim());
        return s.Length > MaxValue ? s[..MaxValue] + "…" : s;
    }

    private static string? StripQuery(string? path)
    {
        if (path == null) return null;
        var cut = path.IndexOfAny(['?', '#']);
        return cut < 0 ? path : path[..cut] + "?…";
    }

    public static string Build(Direction direction, Transport transport, string? appPath, string appName, ProcessInfo? process, string remoteAddress,
        int remotePort, int localPort, string? fqdn, IpIntel? intel, IReadOnlyCollection<string>? suspicion, long hits, bool blocked, IEnumerable<PayloadPacket>? payload)
    {
        var category = intel?.Category ?? AddressCategory.Unknown;
        var publicRemote = category == AddressCategory.Public;
        var root = new JsonObject
        {
            ["direction"] = direction == Direction.Outbound ? "outbound" : "inbound",
            ["transport"] = transport.ToString().ToLowerInvariant()
        };
        var app = new JsonObject
        {
            ["file"] = Clip(process?.Name ?? appName),
            ["path"] = Clip(appPath ?? process?.Path),
            ["description"] = Clip(process?.Description),
            ["company"] = Clip(process?.Company),
            ["product"] = Clip(process?.Product),
            ["version"] = Clip(process?.Version),
            ["signature"] = process?.Signature.ToString(),
            ["signer"] = Clip(process?.Signer),
            ["parent"] = Clip(process?.ParentName),
            ["known_role"] = Clip(process?.Role)
        };
        if (process?.Services is { Length: > 0 } services) app["windows_services"] = new JsonArray(services.Take(8).Select(s => (JsonNode?)Clip(s)).ToArray());
        if (process?.CommandLine is { Length: > 0 } cmd) app["command_line"] = $"{Path.GetFileName(FirstToken(cmd))} ({CountArgs(cmd)} arguments omitted for privacy)";
        root["process"] = Prune(app);
        var dest = new JsonObject
        {
            ["address"] = publicRemote ? remoteAddress : null,
            ["address_kind"] = category.ToString().ToLowerInvariant(),
            ["remote_port"] = remotePort,
            ["local_service_port"] = direction == Direction.Inbound ? localPort : null,
            ["dns_name"] = Clip(fqdn),
            ["reverse_dns"] = Clip(intel?.ReverseDns),
            ["country"] = intel?.CountryCode is { } cc ? $"{cc} {intel.Country}".Trim() : null,
            ["owner"] = intel?.AsnOrg is { } org ? $"{org}{(intel.Asn is { } a ? $" (AS{a})" : "")}" : intel?.Asn is { } asn ? $"AS{asn}" : null,
            ["abuse_score_percent"] = intel?.AbuseScore,
            ["abuse_reports"] = intel?.AbuseReports
        };
        if (intel?.Names is { Length: > 0 } names) dest["other_dns_names"] = new JsonArray(names.Where(n => !string.Equals(n, fqdn, StringComparison.OrdinalIgnoreCase)).Take(6).Select(n => (JsonNode?)Clip(n)).ToArray());
        root["destination"] = Prune(dest);
        root["attempts"] = hits;
        root["currently_blocked"] = blocked;
        if (suspicion is { Count: > 0 }) root["firewall_flags"] = new JsonArray(suspicion.Select(s => (JsonNode?)$"{s}: {Suspicion.Describe(s)}").ToArray());
        var packets = new JsonArray();
        foreach (var p in (payload ?? []).Take(MaxPackets))
        {
            var node = new JsonObject { ["dir"] = p.Outbound ? "sent" : "received", ["kind"] = p.Kind, ["bytes"] = p.Length };
            foreach (var (k, v) in p.Fields)
                if (PayloadFields.Contains(k)) node[k] = Clip(k == "path" ? StripQuery(v) : v);
            packets.Add(node);
        }
        if (packets.Count > 0) root["first_packets"] = packets;
        return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }

    private static JsonObject Prune(JsonObject o)
    {
        foreach (var k in o.Where(kv => kv.Value == null).Select(kv => kv.Key).ToList()) o.Remove(k);
        return o;
    }

    private static string FirstToken(string cmd)
    {
        cmd = cmd.Trim();
        if (cmd.StartsWith('"'))
        {
            var end = cmd.IndexOf('"', 1);
            return end > 0 ? cmd[1..end] : cmd.Trim('"');
        }
        var space = cmd.IndexOf(' ');
        return space < 0 ? cmd : cmd[..space];
    }

    private static int CountArgs(string cmd)
    {
        var rest = cmd.Trim();
        rest = rest.StartsWith('"') && rest.IndexOf('"', 1) is > 0 and var e ? rest[(e + 1)..] : rest.IndexOf(' ') is > 0 and var sp ? rest[sp..] : "";
        return rest.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
    }
}
