using System.Net;
using System.Net.Sockets;
using Omegamon.Core;

namespace Omegamon.Analyzer;

public static class AddressClassifier
{
    private static readonly IPNetwork[] Private =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("fc00::/7")
    ];

    private static readonly IPNetwork Cgnat = IPNetwork.Parse("100.64.0.0/10");
    private static readonly IPNetwork LinkLocalV4 = IPNetwork.Parse("169.254.0.0/16");
    private static readonly IPNetwork MulticastV4 = IPNetwork.Parse("224.0.0.0/4");

    public static AddressCategory Classify(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return AddressCategory.Unspecified;
        if (IPAddress.IsLoopback(ip)) return AddressCategory.Loopback;
        if (LocalAddresses.IsOwn(ip)) return AddressCategory.Self;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (ip.Equals(IPAddress.Broadcast)) return AddressCategory.Broadcast;
            if (MulticastV4.Contains(ip)) return AddressCategory.Multicast;
            if (LinkLocalV4.Contains(ip)) return AddressCategory.LinkLocal;
            if (Cgnat.Contains(ip)) return AddressCategory.Cgnat;
        }
        else
        {
            if (ip.IsIPv6Multicast) return AddressCategory.Multicast;
            if (ip.IsIPv6LinkLocal) return AddressCategory.LinkLocal;
        }
        foreach (var n in Private)
            if (n.Contains(ip)) return AddressCategory.Private;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && LocalAddresses.IsOnLink(ip)) return AddressCategory.Private;
        return AddressCategory.Public;
    }
}
