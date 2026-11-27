using System.Net;
using Omegamon.Core;

namespace Omegamon.MetalGarurumon;

public sealed class RawFlow
{
    public DateTime Timestamp { get; init; } = DateTime.Now;
    public Direction Direction { get; init; }
    public Transport Transport { get; init; }
    public IPAddress Local { get; init; } = IPAddress.None;
    public int LocalPort { get; init; }
    public IPAddress Remote { get; init; } = IPAddress.None;
    public int RemotePort { get; init; }
    public int? Pid { get; init; }
    public string? AppPath { get; init; }
    public EventSource Source { get; init; }
    public bool Dropped { get; init; }
    public ulong? FilterId { get; init; }

    public static Transport ToTransport(int protocol) => protocol switch
    {
        1 => Transport.Icmp,
        6 => Transport.Tcp,
        17 => Transport.Udp,
        58 => Transport.IcmpV6,
        _ => Transport.Other
    };
}
