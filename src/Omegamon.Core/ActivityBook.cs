namespace Omegamon.Core;

public sealed class ActivityBook(string? path, int retentionDays = 7, int maxEntries = 25000)
{
    private readonly object _gate = new();
    private readonly Dictionary<string, ActivityEntry> _entries = [];
    private bool _dirty;

    public int Count
    {
        get { lock (_gate) return _entries.Count; }
    }

    public void Load()
    {
        if (path == null) return;
        var loaded = JsonDefaults.ReadFile<List<ActivityEntry>>(path) ?? [];
        var cutoff = DateTime.Now.AddDays(-retentionDays);
        lock (_gate)
        {
            _entries.Clear();
            foreach (var e in loaded.Where(e => e.Last >= cutoff)) _entries[KeyOf(e)] = e;
        }
    }

    public void Save()
    {
        if (path == null) return;
        List<ActivityEntry> copy;
        lock (_gate)
        {
            if (!_dirty) return;
            _dirty = false;
            copy = [.. _entries.Values];
        }
        JsonDefaults.WriteFileAtomic(path, copy);
    }

    public static bool Wanted(ConnectionEvent e) => e.Verdict == Verdict.Deny || (e.CrestId != null && e.Verdict == Verdict.Allow);

    public void Add(ConnectionEvent e)
    {
        if (!Wanted(e)) return;
        var reason = e.BlockedExternally ? ActivityReason.External : e.CrestId != null ? ActivityReason.Crest : ActivityReason.DefaultDeny;
        Add(new ActivityEntry
        {
            CrestId = e.CrestId, CrestName = e.CrestName, Verdict = e.Verdict, Enforced = e.Enforced, Reason = reason, Direction = e.Direction, Transport = e.Transport,
            AppName = e.AppName, AppPath = e.AppPath, RemoteAddress = e.RemoteAddress, RemotePort = e.RemotePort, LocalPort = e.LocalPort, Fqdn = e.Fqdn,
            CountryCode = e.Intel?.CountryCode, Country = e.Intel?.Country, Asn = e.Intel?.Asn, AsnOrg = e.Intel?.AsnOrg, First = e.Timestamp, Last = e.Timestamp, Count = 1
        });
    }

    public void AddExpiredHold(PendingFlow p, DateTime at) => Add(new ActivityEntry
    {
        Verdict = Verdict.Deny, Enforced = true, Reason = ActivityReason.HoldExpired, Direction = p.Direction, Transport = p.Transport, AppName = p.AppName, AppPath = p.AppPath,
        RemoteAddress = p.RemoteAddress, RemotePort = p.RemotePort, LocalPort = p.LocalPort, Fqdn = p.Fqdn, CountryCode = p.Intel?.CountryCode, Country = p.Intel?.Country,
        Asn = p.Intel?.Asn, AsnOrg = p.Intel?.AsnOrg, First = at, Last = at, Count = 1
    });

    public void Add(ActivityEntry entry)
    {
        var key = KeyOf(entry);
        lock (_gate)
        {
            _dirty = true;
            if (_entries.TryGetValue(key, out var existing))
            {
                existing.Count += entry.Count;
                if (entry.Last > existing.Last) existing.Last = entry.Last;
                if (entry.First < existing.First) existing.First = entry.First;
                existing.Fqdn ??= entry.Fqdn;
                existing.CrestName = entry.CrestName ?? existing.CrestName;
                existing.CountryCode ??= entry.CountryCode;
                existing.Country ??= entry.Country;
                existing.Asn ??= entry.Asn;
                existing.AsnOrg ??= entry.AsnOrg;
                return;
            }
            _entries[key] = entry;
            if (_entries.Count > maxEntries)
                foreach (var old in _entries.Values.OrderBy(v => v.Last).Take(_entries.Count - maxEntries * 9 / 10).ToList())
                    _entries.Remove(KeyOf(old));
        }
    }

    public void Prune(DateTime now)
    {
        var cutoff = now.AddDays(-retentionDays);
        lock (_gate)
        {
            var old = _entries.Where(kv => kv.Value.Last < cutoff).Select(kv => kv.Key).ToList();
            foreach (var k in old) _entries.Remove(k);
            if (old.Count > 0) _dirty = true;
        }
    }

    public List<ActivityEntry> ForCrest(Guid id, int limit = 300)
    {
        lock (_gate) return _entries.Values.Where(e => e.CrestId == id).OrderByDescending(e => e.Last).Take(limit).ToList();
    }

    public List<ActivityEntry> Blocked(int limit = 3000)
    {
        lock (_gate) return _entries.Values.Where(e => e.Verdict == Verdict.Deny).OrderByDescending(e => e.Last).Take(limit).ToList();
    }

    public static string KeyOf(ActivityEntry e)
    {
        var port = e.Direction == Direction.Outbound ? e.RemotePort : e.LocalPort;
        return $"{e.CrestId}|{e.Verdict}|{e.Enforced}|{e.Reason}|{e.Direction}|{e.AppPath ?? e.AppName}|{e.RemoteAddress}|{port}|{e.Transport}".ToLowerInvariant();
    }
}
