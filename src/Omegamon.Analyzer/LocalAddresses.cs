using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Omegamon.Core.Crests;

namespace Omegamon.Analyzer;

public static class LocalAddresses
{
    private static readonly object Gate = new();
    private static HashSet<IPAddress> _own = [];
    private static List<IPNetwork> _onLink = [];
    private static DateTime _loadedAt;
    private static bool _subscribed;

    public static bool IsOwn(IPAddress ip)
    {
        Refresh();
        lock (Gate) return _own.Contains(HostPattern.Normalize(ip));
    }

    public static bool IsOnLink(IPAddress ip)
    {
        Refresh();
        var n = HostPattern.Normalize(ip);
        lock (Gate) return _onLink.Any(net => net.Contains(n));
    }

    private static bool _pinned;

    public static void Pin(IEnumerable<(IPAddress Address, int PrefixLength)> addresses) => Load(addresses, true);

    private static void Load(IEnumerable<(IPAddress Address, int PrefixLength)> addresses, bool pin)
    {
        var own = new HashSet<IPAddress>();
        var onLink = new List<IPNetwork>();
        foreach (var (address, prefixLength) in addresses)
        {
            var ip = HostPattern.Normalize(address);
            own.Add(ip);
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && !ip.IsIPv6LinkLocal)
            {
                var prefix = prefixLength is > 0 and < 128 ? prefixLength : 64;
                onLink.Add(new IPNetwork(Mask(ip, prefix), prefix));
            }
        }
        lock (Gate)
        {
            if (_pinned && !pin) return;
            _pinned |= pin;
            _own = own;
            _onLink = onLink.Distinct().ToList();
            _loadedAt = DateTime.UtcNow;
        }
    }

    private static void Refresh()
    {
        lock (Gate)
        {
            if (_pinned) return;
            if (!_subscribed)
            {
                _subscribed = true;
                NetworkChange.NetworkAddressChanged += (_, _) => { lock (Gate) _loadedAt = DateTime.MinValue; };
            }
            if (DateTime.UtcNow - _loadedAt < TimeSpan.FromSeconds(60)) return;
            _loadedAt = DateTime.UtcNow;
        }
        var list = new List<(IPAddress, int)>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var a in nic.GetIPProperties().UnicastAddresses)
                    list.Add((a.Address, a.PrefixLength));
            }
        }
        catch
        {
            return;
        }
        Load(list, false);
    }

    private static IPAddress Mask(IPAddress ip, int prefix)
    {
        var bytes = ip.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var bits = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - bits));
        }
        return new IPAddress(bytes);
    }
}
