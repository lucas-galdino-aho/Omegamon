using Omegamon.Core;

namespace Omegamon.Service;

public sealed class InboundWatch
{
    public const int IpThreshold = 3;
    public const int OwnerThreshold = 5;
    public const int AbuseThreshold = 50;
    public const string ReasonIp = "ip";
    public const string ReasonOwner = "owner";
    public const string ReasonReputation = "reputation";
    private const int MaxAlerts = 50;
    private const int MaxContacted = 50000;
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan Snooze = TimeSpan.FromHours(24);
    private static readonly TimeSpan Expiry = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan ContactedWindow = TimeSpan.FromMinutes(5);
    private static readonly HashSet<int> ServerPorts = [20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5228, 5349];

    private readonly object _gate = new();
    private readonly Dictionary<string, List<HitRecord>> _hits = [];
    private readonly Dictionary<string, InboundAlert> _alerts = [];
    private readonly Dictionary<string, DateTime> _dismissed = [];
    private readonly Dictionary<string, DateTime> _contacted = [];
    private readonly HashSet<string> _trusted = [];

    private readonly record struct HitRecord(DateTime At, string Ip, int LocalPort, int RemotePort, string App);

    public static string IpKey(string ip) => "ip:" + ip;
    public static string OwnerKey(long asn) => "as:" + asn;

    public void SetTrusted(IEnumerable<string> keys)
    {
        lock (_gate)
        {
            _trusted.Clear();
            foreach (var k in keys) _trusted.Add(k);
            foreach (var k in _trusted) _alerts.Remove(k);
        }
    }

    public bool Record(ConnectionEvent e)
    {
        lock (_gate)
        {
            if (e.Direction == Direction.Outbound)
            {
                _contacted[e.RemoteAddress] = e.Timestamp;
                if (_contacted.Count > MaxContacted) PruneContacted(e.Timestamp);
                return false;
            }
            if (e.Verdict == Verdict.Allow) return false;
            if (e.Intel is not { Category: AddressCategory.Public } intel) return false;
            if (IsSolicited(e)) return false;
            var reputation = intel.AbuseScore >= AbuseThreshold;
            var changed = Hit(IpKey(e.RemoteAddress), false, e, intel, reputation ? 1 : IpThreshold, reputation ? ReasonReputation : ReasonIp);
            if (intel.Asn is { } asn) changed |= Hit(OwnerKey(asn), true, e, intel, OwnerThreshold, ReasonOwner);
            return changed;
        }
    }

    public bool IsSolicited(ConnectionEvent e)
    {
        if (ServerPorts.Contains(e.RemotePort)) return true;
        lock (_gate)
            return _contacted.TryGetValue(e.RemoteAddress, out var at) && e.Timestamp - at <= ContactedWindow;
    }

    public List<InboundAlert> Snapshot()
    {
        lock (_gate)
        {
            Expire(DateTime.Now);
            return _alerts.Values.OrderByDescending(a => a.LastSeen).ToList();
        }
    }

    public bool ExpireNow(DateTime now)
    {
        lock (_gate) return Expire(now);
    }

    public InboundAlert? Get(string key)
    {
        lock (_gate) return _alerts.GetValueOrDefault(key);
    }

    public bool Dismiss(string key)
    {
        lock (_gate)
        {
            _dismissed[key] = DateTime.Now + Snooze;
            _hits.Remove(key);
            return _alerts.Remove(key);
        }
    }

    public bool Trust(string key)
    {
        lock (_gate)
        {
            _trusted.Add(key);
            _hits.Remove(key);
            return _alerts.Remove(key);
        }
    }

    private bool Hit(string key, bool byOwner, ConnectionEvent e, IpIntel intel, int threshold, string reason)
    {
        if (_trusted.Contains(key)) return false;
        if (_dismissed.TryGetValue(key, out var until))
        {
            if (until > e.Timestamp) return false;
            _dismissed.Remove(key);
        }
        if (!_hits.TryGetValue(key, out var list)) _hits[key] = list = [];
        list.Add(new HitRecord(e.Timestamp, e.RemoteAddress, e.LocalPort, e.RemotePort, e.AppName));
        list.RemoveAll(h => e.Timestamp - h.At > Window);
        if (_hits.Count > 20000) PruneHits(e.Timestamp);
        if (list.Count < threshold) return false;

        if (!_alerts.TryGetValue(key, out var alert))
        {
            if (_alerts.Count >= MaxAlerts)
                _alerts.Remove(_alerts.Values.OrderBy(a => a.LastSeen).First().Key);
            _alerts[key] = alert = new InboundAlert { Key = key, ByOwner = byOwner, FirstSeen = list[0].At };
        }
        alert.Reason = reason;
        alert.RemoteAddress = e.RemoteAddress;
        alert.Addresses = list.Select(h => h.Ip).Distinct().Take(20).ToArray();
        alert.Ports = list.Select(h => h.LocalPort).Where(p => p > 0).Distinct().OrderBy(p => p).Take(10).ToArray();
        alert.RemotePorts = list.Select(h => h.RemotePort).Where(p => p > 0).Distinct().OrderBy(p => p).Take(10).ToArray();
        alert.Apps = list.Select(h => h.App).Where(a => !string.IsNullOrWhiteSpace(a)).Distinct(StringComparer.OrdinalIgnoreCase).Take(5).ToArray();
        alert.Attempts = list.Count;
        alert.LastSeen = e.Timestamp;
        alert.Asn = intel.Asn;
        alert.Org = intel.AsnOrg ?? alert.Org;
        alert.CountryCode = intel.CountryCode ?? alert.CountryCode;
        alert.AbuseScore = intel.AbuseScore ?? alert.AbuseScore;
        if (!byOwner)
        {
            alert.ReverseDns = intel.ReverseDns ?? alert.ReverseDns;
            if (intel.Names.Length > 0) alert.Names = intel.Names;
        }
        return true;
    }

    private bool Expire(DateTime now)
    {
        var old = _alerts.Values.Where(a => now - a.LastSeen > Expiry).Select(a => a.Key).ToList();
        foreach (var k in old) _alerts.Remove(k);
        return old.Count > 0;
    }

    private void PruneHits(DateTime now)
    {
        foreach (var k in _hits.Where(kv => kv.Value.Count == 0 || now - kv.Value[^1].At > Window).Select(kv => kv.Key).ToList())
            _hits.Remove(k);
    }

    private void PruneContacted(DateTime now)
    {
        foreach (var k in _contacted.Where(kv => now - kv.Value > ContactedWindow).Select(kv => kv.Key).ToList())
            _contacted.Remove(k);
    }
}
