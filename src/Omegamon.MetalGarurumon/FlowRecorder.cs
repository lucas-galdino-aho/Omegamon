using System.Net;
using Omegamon.Core;
using Omegamon.Core.Crests;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace Omegamon.MetalGarurumon;

public sealed class FlowRecorder : IDisposable
{
    public const int PacketsPerFlow = 8;
    public const int BytesPerFlow = 6000;
    public const int MaxFlows = 4000;
    public const int MaxPacketsPerSecond = 5000;
    private const int Snaplen = 400;
    private static readonly TimeSpan Retention = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan MatchWindow = TimeSpan.FromMinutes(3);

    private readonly object _gate = new();
    private readonly Dictionary<FlowKey, Flow> _flows = [];
    private readonly Dictionary<(Transport, int), List<Flow>> _byPort = [];
    private readonly List<LibPcapLiveDevice> _devices = [];
    private Timer? _janitor;
    private long _second;
    private int _inSecond;

    public bool Running { get; private set; }
    public string? Error { get; private set; }
    public int Devices { get; private set; }
    public long Dropped { get; private set; }

    private readonly record struct FlowKey(Transport Transport, IPAddress A, int PortA, IPAddress B, int PortB)
    {
        public static FlowKey Of(Transport t, IPAddress src, int sport, IPAddress dst, int dport)
        {
            var first = Compare(src, sport, dst, dport) <= 0;
            return first ? new FlowKey(t, src, sport, dst, dport) : new FlowKey(t, dst, dport, src, sport);
        }

        private static int Compare(IPAddress a, int pa, IPAddress b, int pb)
        {
            var c = string.CompareOrdinal(a.ToString(), b.ToString());
            return c != 0 ? c : pa.CompareTo(pb);
        }
    }

    private sealed class Flow(FlowKey key, DateTime first)
    {
        public FlowKey Key { get; } = key;
        public DateTime First { get; } = first;
        public DateTime Last { get; set; } = first;
        public List<(PayloadPacket Packet, IPAddress Source, int SourcePort)> Packets { get; } = [];
        public int Bytes { get; set; }
    }

    public void Start()
    {
        if (Running) return;
        try
        {
            foreach (var device in LibPcapLiveDeviceList.Instance)
            {
                try
                {
                    device.Open(new DeviceConfiguration { Mode = DeviceModes.None, ReadTimeout = 500, Snaplen = Snaplen, BufferSize = 8 * 1024 * 1024 });
                    device.Filter = "tcp or udp";
                    device.OnPacketArrival += OnPacket;
                    device.StartCapture();
                    _devices.Add(device);
                }
                catch
                {
                    try { device.Close(); } catch { }
                }
            }
            Devices = _devices.Count;
            Running = _devices.Count > 0;
            Error = Running ? null : "no-devices";
            _janitor = new Timer(_ => Prune(DateTime.Now), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
        }
        catch (Exception ex)
        {
            Error = PacketProbe.NpcapError(ex);
            Running = false;
        }
    }

    public void Stop()
    {
        _janitor?.Dispose();
        _janitor = null;
        foreach (var d in _devices)
        {
            try { d.StopCapture(); } catch { }
            try { d.Close(); } catch { }
        }
        _devices.Clear();
        Running = false;
        lock (_gate)
        {
            _flows.Clear();
            _byPort.Clear();
        }
    }

    private void OnPacket(object sender, PacketCapture e)
    {
        var now = DateTime.UtcNow.Ticks / TimeSpan.TicksPerSecond;
        if (Interlocked.Exchange(ref _second, now) != now) Interlocked.Exchange(ref _inSecond, 0);
        if (Interlocked.Increment(ref _inSecond) > MaxPacketsPerSecond)
        {
            Dropped++;
            return;
        }
        try
        {
            var raw = e.GetPacket();
            var packet = Packet.ParsePacket(raw.LinkLayerType, raw.Data);
            var ip = packet.Extract<IPPacket>();
            if (ip == null) return;
            var tcp = packet.Extract<TcpPacket>();
            var udp = packet.Extract<UdpPacket>();
            Transport transport;
            int sport, dport;
            byte[] data;
            bool syn = false, ack = false, fin = false, rst = false;
            if (tcp != null)
            {
                transport = Transport.Tcp;
                sport = tcp.SourcePort;
                dport = tcp.DestinationPort;
                data = tcp.PayloadData ?? [];
                syn = tcp.Synchronize;
                ack = tcp.Acknowledgment;
                fin = tcp.Finished;
                rst = tcp.Reset;
                if (data.Length == 0 && !syn && !fin && !rst) return;
            }
            else if (udp != null)
            {
                transport = Transport.Udp;
                sport = udp.SourcePort;
                dport = udp.DestinationPort;
                data = udp.PayloadData ?? [];
                if (data.Length == 0) return;
            }
            else return;
            var src = HostPattern.Normalize(ip.SourceAddress);
            var dst = HostPattern.Normalize(ip.DestinationAddress);
            Record(transport, src, sport, dst, dport, syn, ack, fin, rst, data, raw.Timeval.Date.ToLocalTime());
        }
        catch
        {
        }
    }

    public void Record(Transport transport, IPAddress src, int sport, IPAddress dst, int dport, bool syn, bool ack, bool fin, bool rst, byte[] data, DateTime time)
    {
        var key = FlowKey.Of(transport, src, sport, dst, dport);
        lock (_gate)
        {
            if (!_flows.TryGetValue(key, out var flow))
            {
                if (_flows.Count >= MaxFlows) EvictOldest();
                flow = new Flow(key, time);
                _flows[key] = flow;
                Index(transport, key.PortA, flow);
                Index(transport, key.PortB, flow);
            }
            flow.Last = time;
            if (flow.Packets.Count >= PacketsPerFlow || flow.Bytes >= BytesPerFlow) return;
            var described = PayloadDecoder.Describe(transport, sport, dport, syn, ack, fin, rst, data);
            described.Time = time;
            flow.Packets.Add((described, src, sport));
            flow.Bytes += data.Length;
        }
    }

    public PayloadResult Lookup(PayloadRequest request, DateTime around)
    {
        var result = new PayloadResult { RequestId = request.RequestId, Recorded = true, Devices = Devices };
        if (!Running && Count == 0)
        {
            result.Error = Error ?? "recorder-off";
            return result;
        }
        IPAddress.TryParse(request.RemoteAddress, out var remote);
        remote = remote == null ? null : HostPattern.Normalize(remote);
        var transport = request.Transport is Transport.Tcp or Transport.Udp ? request.Transport : Transport.Tcp;
        lock (_gate)
        {
            var candidates = new HashSet<Flow>();
            if (request.LocalPort > 0 && _byPort.TryGetValue((transport, request.LocalPort), out var byLocal))
                foreach (var f in byLocal) candidates.Add(f);
            if (remote != null && request.RemotePort > 0 && _byPort.TryGetValue((transport, request.RemotePort), out var byRemote))
                foreach (var f in byRemote)
                    if (f.Key.A.Equals(remote) || f.Key.B.Equals(remote)) candidates.Add(f);
            var near = candidates.Where(f => f.Last >= around - MatchWindow && f.First <= around + MatchWindow).ToList();
            foreach (var f in near)
                foreach (var (packet, source, sourcePort) in f.Packets)
                {
                    var outbound = request.LocalPort > 0 ? sourcePort == request.LocalPort : remote != null && !source.Equals(remote);
                    result.Packets.Add(new PayloadPacket { Time = packet.Time, Outbound = outbound, Length = packet.Length, Kind = packet.Kind, Fields = packet.Fields });
                }
            result.RecordedAt = near.Count == 0 ? null : near.Min(f => f.First);
        }
        result.Packets.Sort((a, b) => a.Time.CompareTo(b.Time));
        return result;
    }

    private void Index(Transport t, int port, Flow flow)
    {
        if (!_byPort.TryGetValue((t, port), out var list)) _byPort[(t, port)] = list = [];
        list.Add(flow);
    }

    private void Unindex(Flow flow)
    {
        foreach (var port in new[] { flow.Key.PortA, flow.Key.PortB })
            if (_byPort.TryGetValue((flow.Key.Transport, port), out var list))
            {
                list.Remove(flow);
                if (list.Count == 0) _byPort.Remove((flow.Key.Transport, port));
            }
    }

    private void EvictOldest()
    {
        var oldest = _flows.Values.MinBy(f => f.Last);
        if (oldest == null) return;
        _flows.Remove(oldest.Key);
        Unindex(oldest);
    }

    public void Prune(DateTime now)
    {
        lock (_gate)
        {
            foreach (var f in _flows.Values.Where(f => now - f.Last > Retention).ToList())
            {
                _flows.Remove(f.Key);
                Unindex(f);
            }
        }
    }

    public int Count
    {
        get { lock (_gate) return _flows.Count; }
    }

    public void Dispose() => Stop();
}
