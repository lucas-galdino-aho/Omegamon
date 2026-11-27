using Omegamon.Core;

namespace Omegamon.Service;

public sealed class StatsTracker
{
    private const int MaxKeys = 20000;
    private const int Minutes = 60;

    private readonly object _gate = new();
    private readonly Dictionary<string, CountItem> _apps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CountItem> _dests = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, CountItem> _countries = new(StringComparer.OrdinalIgnoreCase);
    private readonly TimeBucket[] _timeline = new TimeBucket[Minutes];
    private DateTime _since = DateTime.Now;
    private long _total, _allowed, _denied, _unknown, _inbound, _outbound;

    public void Record(ConnectionEvent e)
    {
        lock (_gate)
        {
            _total++;
            switch (e.Verdict)
            {
                case Verdict.Allow: _allowed++; break;
                case Verdict.Deny: _denied++; break;
                default: _unknown++; break;
            }
            if (e.Direction == Direction.Inbound) _inbound++; else _outbound++;
            var deny = e.Verdict == Verdict.Deny;
            Bump(_apps, e.AppPath ?? e.AppName, e.AppName, e.AppPath, deny);
            Bump(_dests, e.Fqdn ?? e.RemoteAddress, e.Fqdn ?? e.RemoteAddress, e.Intel?.AsnOrg, deny);
            if (e.Intel?.CountryCode is { } cc) Bump(_countries, cc, cc, e.Intel.Country, deny);
            var minute = new DateTime(e.Timestamp.Year, e.Timestamp.Month, e.Timestamp.Day, e.Timestamp.Hour, e.Timestamp.Minute, 0, e.Timestamp.Kind);
            var slot = (int)(minute.Ticks / TimeSpan.TicksPerMinute % Minutes);
            var b = _timeline[slot];
            if (b == null || b.Minute != minute) _timeline[slot] = b = new TimeBucket { Minute = minute };
            switch (e.Verdict)
            {
                case Verdict.Allow: b.Allowed++; break;
                case Verdict.Deny: b.Denied++; break;
                default: b.Unknown++; break;
            }
        }
    }

    public StatsSnapshot Snapshot(int pending, int activeCrests)
    {
        lock (_gate)
        {
            var now = DateTime.Now;
            var current = new DateTime(now.Year, now.Month, now.Day, now.Hour, now.Minute, 0, now.Kind);
            var timeline = new List<TimeBucket>(Minutes);
            for (var i = Minutes - 1; i >= 0; i--)
            {
                var m = current.AddMinutes(-i);
                var slot = (int)(m.Ticks / TimeSpan.TicksPerMinute % Minutes);
                var b = _timeline[slot];
                timeline.Add(b != null && b.Minute == m
                    ? new TimeBucket { Minute = m, Allowed = b.Allowed, Denied = b.Denied, Unknown = b.Unknown }
                    : new TimeBucket { Minute = m });
            }
            return new StatsSnapshot
            {
                Since = _since,
                Total = _total,
                Allowed = _allowed,
                Denied = _denied,
                Unknown = _unknown,
                Inbound = _inbound,
                Outbound = _outbound,
                UniqueApps = _apps.Count,
                UniqueDestinations = _dests.Count,
                PendingCount = pending,
                ActiveCrests = activeCrests,
                TopApps = Top(_apps),
                TopDestinations = Top(_dests),
                TopCountries = Top(_countries),
                Timeline = timeline
            };
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            _apps.Clear();
            _dests.Clear();
            _countries.Clear();
            Array.Clear(_timeline);
            _total = _allowed = _denied = _unknown = _inbound = _outbound = 0;
            _since = DateTime.Now;
        }
    }

    private static void Bump(Dictionary<string, CountItem> map, string key, string label, string? detail, bool deny)
    {
        if (!map.TryGetValue(key, out var item))
        {
            if (map.Count >= MaxKeys) return;
            map[key] = item = new CountItem { Label = label, Detail = detail };
        }
        item.Count++;
        if (deny) item.Denied++;
        if (item.Detail == null && detail != null) item.Detail = detail;
    }

    private static List<CountItem> Top(Dictionary<string, CountItem> map) =>
        map.Values.OrderByDescending(v => v.Count).Take(8)
            .Select(v => new CountItem { Label = v.Label, Detail = v.Detail, Count = v.Count, Denied = v.Denied }).ToList();
}
