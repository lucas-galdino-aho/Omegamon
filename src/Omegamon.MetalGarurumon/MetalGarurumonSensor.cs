using Omegamon.Core;
using Omegamon.WarGreymon;

namespace Omegamon.MetalGarurumon;

public sealed class MetalGarurumonSensor : IDisposable
{
    private readonly NetworkSensor _network = new();
    private readonly DnsSensor _dns;
    private WarGreymonEngine? _attached;

    public DnsMap Dns { get; } = new();

    public event Action<RawFlow>? Flow;

    public MetalGarurumonSensor()
    {
        _dns = new DnsSensor(Dns);
        _network.Flow += f => Flow?.Invoke(f);
    }

    public bool NetworkRunning => _network.Running;
    public string? NetworkError => _network.Error;
    public bool DnsRunning => _dns.Running;
    public string? DnsError => _dns.Error;

    public void Start()
    {
        _dns.Start();
        _network.Start();
    }

    public void Attach(WarGreymonEngine engine)
    {
        if (_attached == engine) return;
        _attached = engine;
        engine.Dropped += OnDrop;
    }

    private void OnDrop(DropEvent e)
    {
        if (e.Layer == null) return;
        var dir = e.Layer is WfpLayer.ConnectV4 or WfpLayer.ConnectV6 ? Direction.Outbound : Direction.Inbound;
        Flow?.Invoke(new RawFlow
        {
            Timestamp = e.Timestamp,
            Direction = dir,
            Transport = RawFlow.ToTransport(e.Protocol),
            Local = e.Local,
            LocalPort = e.LocalPort,
            Remote = e.Remote,
            RemotePort = e.RemotePort,
            AppPath = e.AppId == null ? null : DevicePathResolver.ToDosPath(e.AppId),
            Source = EventSource.Wfp,
            Dropped = true,
            FilterId = e.FilterId
        });
    }

    public void Dispose()
    {
        if (_attached != null) _attached.Dropped -= OnDrop;
        _network.Dispose();
        _dns.Dispose();
    }
}
