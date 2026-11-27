using System.Net;
using System.Net.Sockets;

namespace Omegamon.Core.Crests;

public static class HostPattern
{
    public const string Loopback = "@loopback";
    public const string Internet = "@internet";

    private static readonly IPNetwork[] NotInternetV4 =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("224.0.0.0/3")
    ];

    public static IReadOnlyList<IPNetwork> InternetNetworks { get; } = BuildInternetNetworks();

    public static bool IsSpecial(string? pattern) => pattern is Loopback or Internet;

    public static bool IsAddressPattern(string pattern) => TryParseNetwork(pattern, out _);

    public static bool TryParseAsn(string? pattern, out long asn)
    {
        asn = 0;
        if (string.IsNullOrWhiteSpace(pattern)) return false;
        var p = pattern.Trim();
        return p.Length > 2 && p.StartsWith("AS", StringComparison.OrdinalIgnoreCase) && long.TryParse(p[2..], out asn) && asn > 0;
    }

    public static bool IsNamePattern(string? pattern) =>
        !string.IsNullOrWhiteSpace(pattern) && !IsSpecial(pattern) && !IsAddressPattern(pattern) && !TryParseAsn(pattern, out _);

    public static bool TryParseNetwork(string pattern, out IPNetwork network)
    {
        network = default;
        if (string.IsNullOrWhiteSpace(pattern) || IsSpecial(pattern)) return false;
        if (pattern.Contains('/')) return IPNetwork.TryParse(pattern, out network);
        if (!IPAddress.TryParse(pattern, out var ip)) return false;
        network = new IPNetwork(ip, ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
        return true;
    }

    public static bool Matches(string pattern, IPAddress address, IReadOnlyCollection<string> names, long? asn = null)
    {
        if (pattern == Loopback) return IPAddress.IsLoopback(Normalize(address));
        if (pattern == Internet) return IsInternet(address);
        if (TryParseAsn(pattern, out var wanted)) return asn == wanted;
        if (TryParseNetwork(pattern, out var net)) return net.Contains(Normalize(address));
        foreach (var n in names)
            if (MatchesName(pattern, n)) return true;
        return false;
    }

    public static bool MatchesName(string pattern, string name)
    {
        name = name.TrimEnd('.');
        pattern = pattern.Trim().TrimEnd('.');
        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            var root = pattern[2..];
            return name.Equals(root, StringComparison.OrdinalIgnoreCase)
                || name.EndsWith("." + root, StringComparison.OrdinalIgnoreCase);
        }
        return name.Equals(pattern, StringComparison.OrdinalIgnoreCase);
    }

    public static IPAddress Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    public static bool IsInternet(IPAddress address)
    {
        var ip = Normalize(address);
        foreach (var n in InternetNetworks)
            if (n.Contains(ip)) return true;
        return false;
    }

    private static List<IPNetwork> BuildInternetNetworks()
    {
        var result = new List<IPNetwork>();
        ulong next = 0;
        foreach (var hole in NotInternetV4.OrderBy(n => ToUInt(n.BaseAddress)))
        {
            var start = ToUInt(hole.BaseAddress);
            if (start > next) AddRange(result, next, start - 1);
            next = Math.Max(next, start + (1UL << (32 - hole.PrefixLength)));
        }
        if (next <= uint.MaxValue) AddRange(result, next, uint.MaxValue);
        result.Add(IPNetwork.Parse("2000::/3"));
        return result;
    }

    private static void AddRange(List<IPNetwork> result, ulong first, ulong last)
    {
        while (first <= last)
        {
            var size = 32;
            while (size > 0)
            {
                var block = 1UL << (33 - size);
                if (first % block != 0 || first + block - 1 > last) break;
                size--;
            }
            var bytes = BitConverter.GetBytes((uint)first);
            Array.Reverse(bytes);
            result.Add(new IPNetwork(new IPAddress(bytes), size));
            first += 1UL << (32 - size);
        }
    }

    private static ulong ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (ulong)b[0] << 24 | (ulong)b[1] << 16 | (ulong)b[2] << 8 | b[3];
    }

    public static string SuggestWildcard(string fqdn)
    {
        var parts = fqdn.TrimEnd('.').Split('.');
        if (parts.Length < 2) return fqdn;
        var tail = parts[^2].Length <= 3 && parts[^1].Length == 2 ? 3 : 2;
        if (parts.Length < tail) return fqdn;
        return "*." + string.Join('.', parts[^tail..]);
    }
}
