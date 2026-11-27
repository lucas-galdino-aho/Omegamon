using System.Net;

namespace Omegamon.Core.Crests;

public sealed class CrestBook
{
    private readonly object _gate = new();
    private readonly string _path;
    private readonly List<Crest> _baseline;
    private List<Crest> _crests = [];
    private long _hitVersion;

    public long HitVersion => Interlocked.Read(ref _hitVersion);

    public event Action? Changed;

    public CrestBook(string path, string? selfPath)
    {
        _path = path;
        _baseline = Crests.Baseline.Create(selfPath);
    }

    public void Load()
    {
        var loaded = JsonDefaults.ReadFile<List<Crest>>(_path) ?? [];
        lock (_gate)
            _crests = loaded.Where(c => !c.IsBaseline && c.Duration == CrestDuration.Permanent).ToList();
    }

    public void Save()
    {
        List<Crest> copy;
        lock (_gate) copy = _crests.Where(c => c.Duration == CrestDuration.Permanent).ToList();
        JsonDefaults.WriteFileAtomic(_path, copy);
    }

    public IReadOnlyList<Crest> BaselineCrests => _baseline;

    public List<Crest> Snapshot()
    {
        lock (_gate) return [.. _baseline, .. _crests];
    }

    public List<Crest> UserCrests()
    {
        lock (_gate) return [.. _crests];
    }

    public Crest? Find(Guid id)
    {
        lock (_gate) return _crests.FirstOrDefault(c => c.Id == id) ?? _baseline.FirstOrDefault(c => c.Id == id);
    }

    public void Add(Crest crest)
    {
        crest.IsBaseline = false;
        crest.AppPath = NormalizeApp(crest.AppPath);
        crest.Host = string.IsNullOrWhiteSpace(crest.Host) ? null : crest.Host.Trim();
        lock (_gate) _crests.Add(crest);
        Persist();
    }

    public bool Remove(Guid id)
    {
        bool removed;
        lock (_gate) removed = _crests.RemoveAll(c => c.Id == id) > 0;
        if (removed) Persist();
        return removed;
    }

    public List<Guid> RemoveMany(IEnumerable<Guid> ids)
    {
        var wanted = ids.ToHashSet();
        List<Guid> removed;
        lock (_gate)
        {
            removed = _crests.Where(c => wanted.Contains(c.Id)).Select(c => c.Id).ToList();
            if (removed.Count > 0) _crests.RemoveAll(c => wanted.Contains(c.Id));
        }
        if (removed.Count > 0) Persist();
        return removed;
    }

    public Crest? SetEnabled(Guid id, bool enabled)
    {
        Crest? c;
        lock (_gate)
        {
            c = _crests.FirstOrDefault(x => x.Id == id);
            if (c != null) c.Enabled = enabled;
        }
        if (c != null) Persist();
        return c;
    }

    public List<Crest> PurgeExpired(DateTime now)
    {
        List<Crest> expired;
        lock (_gate)
        {
            expired = _crests.Where(c => c.IsExpired(now)).ToList();
            if (expired.Count > 0) _crests.RemoveAll(c => c.IsExpired(now));
        }
        if (expired.Count > 0) Persist();
        return expired;
    }

    public Crest? Match(Direction direction, Transport transport, string? appPath, IPAddress remote, int remotePort, int localPort, IReadOnlyCollection<string> names, long? asn = null)
    {
        var now = DateTime.Now;
        var app = NormalizeApp(appPath);
        lock (_gate)
        {
            var hit = _baseline.FirstOrDefault(c => IsMatch(c, now, direction, transport, app, remote, remotePort, localPort, names, asn))
                ?? _crests.FirstOrDefault(c => c.Action == Verdict.Deny && IsMatch(c, now, direction, transport, app, remote, remotePort, localPort, names, asn))
                ?? _crests.FirstOrDefault(c => c.Action == Verdict.Allow && IsMatch(c, now, direction, transport, app, remote, remotePort, localPort, names, asn));
            if (hit != null)
            {
                hit.Hits++;
                hit.LastHit = now;
                Interlocked.Increment(ref _hitVersion);
            }
            return hit;
        }
    }

    public void Touch(Guid id)
    {
        lock (_gate)
        {
            var hit = _crests.FirstOrDefault(c => c.Id == id) ?? _baseline.FirstOrDefault(c => c.Id == id);
            if (hit == null) return;
            hit.Hits++;
            hit.LastHit = DateTime.Now;
            Interlocked.Increment(ref _hitVersion);
        }
    }

    public static bool IsMatch(Crest c, DateTime now, Direction direction, Transport transport, string? app, IPAddress remote, int remotePort, int localPort, IReadOnlyCollection<string> names, long? asn = null)
    {
        if (!c.Enabled || c.IsExpired(now)) return false;
        if (c.Direction != direction) return false;
        if (c.Transport != Transport.Any && c.Transport != transport) return false;
        if (c.AppPath != null && !string.Equals(c.AppPath, app, StringComparison.OrdinalIgnoreCase)) return false;
        if (c.Port is { } p && p != remotePort) return false;
        if (c.LocalPort is { } lp && lp != localPort) return false;
        if (c.Host != null && !HostPattern.Matches(c.Host, remote, names, asn)) return false;
        return true;
    }

    public static string? NormalizeApp(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.Trim().Trim('"');
        if (p.Equals("System", StringComparison.OrdinalIgnoreCase)) return "System";
        try { return Path.GetFullPath(p); } catch { return p; }
    }

    private void Persist()
    {
        Save();
        Changed?.Invoke();
    }
}
