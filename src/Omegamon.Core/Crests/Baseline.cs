namespace Omegamon.Core.Crests;

public static class Baseline
{
    public static readonly Guid LoopbackOut = new("6f6d6567-0001-4000-8000-000000000001");
    public static readonly Guid LoopbackIn = new("6f6d6567-0001-4000-8000-000000000002");
    public static readonly Guid DnsUdp = new("6f6d6567-0001-4000-8000-000000000003");
    public static readonly Guid DnsTcp = new("6f6d6567-0001-4000-8000-000000000004");
    public static readonly Guid DhcpOut = new("6f6d6567-0001-4000-8000-000000000005");
    public static readonly Guid DhcpIn = new("6f6d6567-0001-4000-8000-000000000006");
    public static readonly Guid Dhcp6Out = new("6f6d6567-0001-4000-8000-000000000007");
    public static readonly Guid Dhcp6In = new("6f6d6567-0001-4000-8000-000000000008");
    public static readonly Guid Ntp = new("6f6d6567-0001-4000-8000-000000000009");
    public static readonly Guid Self = new("6f6d6567-0001-4000-8000-00000000000a");
    public static readonly Guid NetBiosInternet = new("6f6d6567-0001-4000-8000-00000000000b");

    public static List<Crest> Create(string? selfPath)
    {
        var list = new List<Crest>
        {
            Make(LoopbackOut, "Loopback", Direction.Outbound, Transport.Any, host: HostPattern.Loopback),
            Make(LoopbackIn, "Loopback", Direction.Inbound, Transport.Any, host: HostPattern.Loopback),
            Make(DnsUdp, "DNS", Direction.Outbound, Transport.Udp, port: 53),
            Make(DnsTcp, "DNS", Direction.Outbound, Transport.Tcp, port: 53),
            Make(DhcpOut, "DHCP", Direction.Outbound, Transport.Udp, port: 67, localPort: 68),
            Make(DhcpIn, "DHCP", Direction.Inbound, Transport.Udp, port: 67, localPort: 68),
            Make(Dhcp6Out, "DHCPv6", Direction.Outbound, Transport.Udp, port: 547, localPort: 546),
            Make(Dhcp6In, "DHCPv6", Direction.Inbound, Transport.Udp, port: 547, localPort: 546),
            Make(Ntp, "NTP", Direction.Outbound, Transport.Udp, port: 123),
            Make(NetBiosInternet, "NetBIOS → Internet", Direction.Outbound, Transport.Udp, host: HostPattern.Internet, port: 137, action: Verdict.Deny)
        };
        if (!string.IsNullOrEmpty(selfPath))
            list.Add(Make(Self, "Omegamon", Direction.Outbound, Transport.Any, app: selfPath));
        return list;
    }

    private static Crest Make(Guid id, string name, Direction dir, Transport t, string? host = null, int? port = null, int? localPort = null, string? app = null, Verdict action = Verdict.Allow) => new()
    {
        Id = id,
        Name = name,
        Action = action,
        Direction = dir,
        Transport = t,
        Host = host,
        Port = port,
        LocalPort = localPort,
        AppPath = app,
        IsBaseline = true,
        CreatedAt = DateTime.MinValue
    };
}
