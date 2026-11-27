using System.Net;
using System.Net.Sockets;
using Omegamon.Cocytus;
using Omegamon.Core;
using Omegamon.Core.Crests;

namespace Omegamon.WarGreymon;

public sealed class WarGreymonEngine : IDisposable
{
    private const byte WeightDefaultBlock = 0;
    private const byte WeightAllow = 10;
    private const byte WeightDeny = 12;
    private const byte WeightBaseline = 15;

    private readonly object _gate = new();
    private readonly WfpEngine _engine = new();
    private readonly Dictionary<Guid, List<ulong>> _crestFilters = [];
    private readonly Dictionary<ulong, Guid> _filterOwner = [];
    private readonly HashSet<string> _resolvedKeys = [];
    private readonly HashSet<ulong> _defaultBlocks = [];
    private readonly HashSet<ulong> _holdFilters = [];
    private static readonly Guid[] Callouts = [CocytusProtocol.CalloutConnectV4, CocytusProtocol.CalloutConnectV6];
    private readonly Dictionary<string, byte[]?> _appIds = new(StringComparer.OrdinalIgnoreCase);

    public bool Armed { get; private set; }
    public bool HoldArmed { get; private set; }
    public string? LastError { get; private set; }

    public event Action<DropEvent>? Dropped
    {
        add => _engine.Dropped += value;
        remove => _engine.Dropped -= value;
    }

    public void Open() => _engine.Open();

    public bool WatchingDrops => _engine.DropsSubscribed;

    public void WatchDrops()
    {
        lock (_gate) _engine.SubscribeDrops(enableCollection: false);
    }

    public bool HasLeftovers()
    {
        lock (_gate) return _engine.EnumerateOwnFilters().Count > 0;
    }

    public void Arm(IEnumerable<Crest> crests, Func<string, IReadOnlyCollection<IPAddress>> resolve, bool holdOutbound = false)
    {
        lock (_gate)
        {
            ClearState();
            _engine.InTransaction(() =>
            {
                _engine.DeleteOwnFilters();
                _engine.EnsureProviderAndSublayer();
                if (holdOutbound)
                {
                    _engine.EnsureCallout(CocytusProtocol.CalloutConnectV4, WfpLayer.ConnectV4, "Omegamon Cocytus v4");
                    _engine.EnsureCallout(CocytusProtocol.CalloutConnectV6, WfpLayer.ConnectV6, "Omegamon Cocytus v6");
                }
                foreach (var layer in Enum.GetValues<WfpLayer>())
                {
                    if (holdOutbound && layer is WfpLayer.ConnectV4 or WfpLayer.ConnectV6)
                    {
                        var key = layer == WfpLayer.ConnectV4 ? CocytusProtocol.CalloutConnectV4 : CocytusProtocol.CalloutConnectV6;
                        _holdFilters.Add(_engine.AddFilter(new FilterSpec { Name = "Omegamon Cocytus hold", Layer = layer, Weight = WeightDefaultBlock, Action = FilterAction.Callout, CalloutKey = key }));
                        continue;
                    }
                    _defaultBlocks.Add(_engine.AddFilter(new FilterSpec { Name = "Omegamon default deny", Layer = layer, Weight = WeightDefaultBlock, Action = FilterAction.Block }));
                }
                foreach (var c in crests) AddCrestFilters(c, resolve);
            });
            _engine.SubscribeDrops();
            Armed = true;
            HoldArmed = holdOutbound;
        }
    }

    public void Disarm()
    {
        lock (_gate)
        {
            _engine.UnsubscribeDrops();
            _engine.RemoveAll(Callouts);
            ClearState();
            Armed = false;
            HoldArmed = false;
        }
    }

    public void AddCrest(Crest crest, Func<string, IReadOnlyCollection<IPAddress>> resolve)
    {
        lock (_gate)
        {
            if (!Armed) return;
            _engine.InTransaction(() => AddCrestFilters(crest, resolve));
        }
    }

    public void RemoveCrest(Guid crestId)
    {
        lock (_gate)
        {
            if (!Armed || !_crestFilters.Remove(crestId, out var ids)) return;
            _engine.InTransaction(() =>
            {
                foreach (var id in ids)
                {
                    _engine.DeleteFilter(id);
                    _filterOwner.Remove(id);
                }
            });
            _resolvedKeys.RemoveWhere(k => k.StartsWith(crestId.ToString("N"), StringComparison.Ordinal));
        }
    }

    public void OnNameResolved(string name, IReadOnlyCollection<IPAddress> addresses, IEnumerable<Crest> crests)
    {
        lock (_gate)
        {
            if (!Armed) return;
            var targets = crests.Where(c => c.Enabled && HostPattern.IsNamePattern(c.Host) && HostPattern.MatchesName(c.Host!, name)).ToList();
            if (targets.Count == 0) return;
            _engine.InTransaction(() =>
            {
                foreach (var c in targets)
                    foreach (var ip in addresses)
                        AddResolvedFilters(c, HostPattern.Normalize(ip));
            });
        }
    }

    public void BindAddress(Crest crest, IPAddress address, int prefixLength)
    {
        lock (_gate)
        {
            if (!Armed || !crest.Enabled || crest.Action == Verdict.Unknown) return;
            _engine.InTransaction(() => AddBoundFilters(crest, HostPattern.Normalize(address), prefixLength));
        }
    }

    public bool IsDefaultBlock(ulong filterId)
    {
        lock (_gate) return _defaultBlocks.Contains(filterId);
    }

    public bool IsHoldFilter(ulong filterId)
    {
        lock (_gate) return _holdFilters.Contains(filterId);
    }

    public Guid? CrestOf(ulong filterId)
    {
        lock (_gate) return _filterOwner.TryGetValue(filterId, out var id) ? id : null;
    }

    public static void EmergencyReset()
    {
        using var engine = new WfpEngine();
        engine.Open();
        engine.RemoveAll(Callouts);
    }

    private void AddCrestFilters(Crest c, Func<string, IReadOnlyCollection<IPAddress>> resolve)
    {
        if (!c.Enabled || c.Action == Verdict.Unknown) return;
        if (c.Host == null || c.Host == HostPattern.Loopback)
        {
            foreach (var layer in LayersFor(c.Direction, null)) Add(c, layer, null);
            return;
        }
        if (c.Host == HostPattern.Internet)
        {
            foreach (var n in HostPattern.InternetNetworks)
                foreach (var layer in LayersFor(c.Direction, n.BaseAddress.AddressFamily)) Add(c, layer, n);
            return;
        }
        if (HostPattern.TryParseNetwork(c.Host, out var net))
        {
            foreach (var layer in LayersFor(c.Direction, net.BaseAddress.AddressFamily)) Add(c, layer, net);
            return;
        }
        if (HostPattern.TryParseAsn(c.Host, out _)) return;
        foreach (var ip in resolve(c.Host)) AddResolvedFilters(c, HostPattern.Normalize(ip));
    }

    private void AddResolvedFilters(Crest c, IPAddress ip) =>
        AddBoundFilters(c, ip, ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);

    private void AddBoundFilters(Crest c, IPAddress ip, int prefixLength)
    {
        var full = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = Math.Clamp(prefixLength, full == 32 ? 16 : 32, full);
        var net = new IPNetwork(Mask(ip, prefix), prefix);
        var key = c.Id.ToString("N") + "|" + net;
        if (!_resolvedKeys.Add(key)) return;
        foreach (var layer in LayersFor(c.Direction, ip.AddressFamily)) Add(c, layer, net);
    }

    public static IPAddress Mask(IPAddress ip, int prefix)
    {
        var bytes = ip.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var bits = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - bits));
        }
        return new IPAddress(bytes);
    }

    private void Add(Crest c, WfpLayer layer, IPNetwork? remote)
    {
        byte[]? appId = null;
        if (c.AppPath != null)
        {
            appId = AppIdFor(c.AppPath);
            if (appId == null)
            {
                LastError = $"AppId unavailable: {c.AppPath}";
                return;
            }
        }
        var spec = new FilterSpec
        {
            Name = "Omegamon crest " + (c.Name ?? c.Id.ToString("N")[..8]),
            Layer = layer,
            Weight = c.IsBaseline ? WeightBaseline : c.Action == Verdict.Deny ? WeightDeny : WeightAllow,
            Action = c.Action == Verdict.Deny ? FilterAction.Block : FilterAction.Permit,
            AppId = appId,
            Remote = remote,
            RemotePort = c.Port is { } p ? (ushort)p : null,
            LocalPort = c.LocalPort is { } lp ? (ushort)lp : null,
            Protocol = c.Transport == Transport.Any ? null : (byte)c.Transport,
            LoopbackOnly = c.Host == HostPattern.Loopback
        };
        var id = _engine.AddFilter(spec);
        if (!_crestFilters.TryGetValue(c.Id, out var list)) _crestFilters[c.Id] = list = [];
        list.Add(id);
        _filterOwner[id] = c.Id;
    }

    private byte[]? AppIdFor(string path)
    {
        if (!_appIds.TryGetValue(path, out var id))
            _appIds[path] = id = WfpEngine.GetAppId(path);
        return id;
    }

    private static IEnumerable<WfpLayer> LayersFor(Direction d, AddressFamily? family)
    {
        var v4 = family is null or AddressFamily.InterNetwork;
        var v6 = family is null or AddressFamily.InterNetworkV6;
        if (d == Direction.Outbound)
        {
            if (v4) yield return WfpLayer.ConnectV4;
            if (v6) yield return WfpLayer.ConnectV6;
        }
        else
        {
            if (v4) yield return WfpLayer.AcceptV4;
            if (v6) yield return WfpLayer.AcceptV6;
        }
    }

    private void ClearState()
    {
        _crestFilters.Clear();
        _filterOwner.Clear();
        _resolvedKeys.Clear();
        _defaultBlocks.Clear();
        _holdFilters.Clear();
    }

    public void Dispose() => _engine.Dispose();
}
