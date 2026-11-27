using System.Net;
using Omegamon.Core;
using Omegamon.Core.Crests;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace Omegamon.MetalGarurumon;

public sealed class PacketProbe
{
    public const int MaxPackets = 40;
    private readonly SemaphoreSlim _busy = new(1, 1);

    public static string NpcapError(Exception ex)
    {
        var root = ex.GetBaseException();
        return "npcap: " + (ReferenceEquals(root, ex) ? ex.Message : $"{root.GetType().Name}: {root.Message}");
    }

    public static string BuildFilter(PayloadRequest r)
    {
        var proto = r.Transport switch { Transport.Tcp => "tcp", Transport.Udp => "udp", _ => "" };
        var host = IPAddress.TryParse(r.RemoteAddress, out var ip) ? $"host {HostPattern.Normalize(ip)}" : "";
        var parts = new List<string>();
        if (host.Length > 0) parts.Add(r.RemotePort > 0 ? $"({host} and port {r.RemotePort})" : $"({host})");
        if (r.LocalPort > 1023) parts.Add($"(port {r.LocalPort})");
        var core = parts.Count == 0 ? "" : string.Join(" or ", parts);
        if (proto.Length == 0) return core;
        return core.Length == 0 ? proto : $"{proto} and ({core})";
    }

    public async Task<PayloadResult> CaptureAsync(PayloadRequest request, Action<PayloadResult>? progress, CancellationToken ct)
    {
        var result = new PayloadResult { RequestId = request.RequestId, Filter = BuildFilter(request) };
        if (string.IsNullOrEmpty(result.Filter))
        {
            result.Error = "no-filter";
            return result;
        }
        if (!await _busy.WaitAsync(0, ct))
        {
            result.Error = "busy";
            return result;
        }
        var opened = new List<LibPcapLiveDevice>();
        var gate = new object();
        var done = new TaskCompletionSource();
        var localPort = request.LocalPort;
        IPAddress.TryParse(request.RemoteAddress, out var remote);
        remote = remote == null ? null : HostPattern.Normalize(remote);
        try
        {
            LibPcapLiveDeviceList devices;
            try { devices = LibPcapLiveDeviceList.Instance; }
            catch (Exception ex)
            {
                result.Error = NpcapError(ex);
                return result;
            }
            foreach (var device in devices)
            {
                try
                {
                    device.Open(new DeviceConfiguration { Mode = DeviceModes.None, ReadTimeout = 250, Snaplen = 2048 });
                    device.Filter = result.Filter;
                    device.OnPacketArrival += (_, e) =>
                    {
                        var packet = Describe(e, remote, localPort);
                        if (packet == null) return;
                        lock (gate)
                        {
                            if (result.Packets.Count >= MaxPackets) return;
                            result.Packets.Add(packet);
                            if (result.Packets.Count >= MaxPackets) done.TrySetResult();
                        }
                    };
                    device.StartCapture();
                    opened.Add(device);
                }
                catch
                {
                    try { device.Close(); } catch { }
                }
            }
            result.Devices = opened.Count;
            if (opened.Count == 0)
            {
                result.Error = "no-devices";
                return result;
            }
            var seconds = Math.Clamp(request.Seconds, 3, 60);
            var until = DateTime.UtcNow.AddSeconds(seconds);
            while (DateTime.UtcNow < until && !done.Task.IsCompleted && !ct.IsCancellationRequested)
            {
                await Task.WhenAny(done.Task, Task.Delay(1000, ct)).ContinueWith(_ => { });
                if (progress != null)
                {
                    PayloadResult partial;
                    lock (gate) partial = new PayloadResult { RequestId = result.RequestId, Running = true, Devices = result.Devices, Filter = result.Filter, Packets = [.. result.Packets] };
                    progress(partial);
                }
            }
            return result;
        }
        finally
        {
            foreach (var device in opened)
            {
                try { device.StopCapture(); } catch { }
                try { device.Close(); } catch { }
            }
            lock (gate) result.Packets.Sort((a, b) => a.Time.CompareTo(b.Time));
            _busy.Release();
        }
    }

    private static PayloadPacket? Describe(PacketCapture e, IPAddress? remote, int localPort)
    {
        try
        {
            var raw = e.GetPacket();
            var packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip = packet.Extract<IPPacket>();
            if (ip == null) return null;
            var tcp = packet.Extract<TcpPacket>();
            var udp = packet.Extract<UdpPacket>();
            int sport, dport;
            byte[] data;
            PayloadPacket described;
            if (tcp != null)
            {
                sport = tcp.SourcePort;
                dport = tcp.DestinationPort;
                data = tcp.PayloadData ?? [];
                described = PayloadDecoder.Describe(Transport.Tcp, sport, dport, tcp.Synchronize, tcp.Acknowledgment, tcp.Finished, tcp.Reset, data);
            }
            else if (udp != null)
            {
                sport = udp.SourcePort;
                dport = udp.DestinationPort;
                data = udp.PayloadData ?? [];
                described = PayloadDecoder.Describe(Transport.Udp, sport, dport, false, false, false, false, data);
            }
            else return null;
            described.Time = raw.Timeval.Date.ToLocalTime();
            described.Outbound = localPort > 0 ? sport == localPort || (dport != localPort && !Equals(HostPattern.Normalize(ip.SourceAddress), remote))
                                               : !Equals(HostPattern.Normalize(ip.SourceAddress), remote);
            return described;
        }
        catch
        {
            return null;
        }
    }
}
