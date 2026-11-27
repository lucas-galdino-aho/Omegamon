using Omegamon.Core;

namespace Omegamon.Service;

public sealed class PendingBook
{
    private const int Max = 2000;
    private readonly object _gate = new();
    private readonly Dictionary<string, PendingFlow> _items = [];
    private readonly Dictionary<string, List<(ulong Id, DateTime Deadline)>> _held = [];

    public int Count
    {
        get { lock (_gate) return _items.Count; }
    }

    public static string KeyFor(ConnectionEvent e)
    {
        var dest = e.Fqdn ?? e.RemoteAddress;
        var port = e.Direction == Direction.Outbound ? e.RemotePort : e.LocalPort;
        return $"{e.Direction}|{e.AppPath ?? e.AppName}|{dest}|{port}|{e.Transport}".ToLowerInvariant();
    }

    public void Upsert(ConnectionEvent e)
    {
        var key = KeyFor(e);
        lock (_gate)
        {
            if (_items.TryGetValue(key, out var p))
            {
                p.Hits++;
                p.LastSeen = e.Timestamp;
                p.Blocked |= e.Verdict == Verdict.Deny;
                p.Intel = e.Intel ?? p.Intel;
                p.RemoteAddress = e.RemoteAddress;
                p.Suspicion = Suspicion.Evaluate(p);
                return;
            }
            if (_items.Count >= Max)
            {
                var oldest = _items.Values.Where(v => v.HeldCount == 0).OrderBy(v => v.LastSeen).FirstOrDefault();
                if (oldest != null) _items.Remove(oldest.Key);
            }
            _items[key] = new PendingFlow
            {
                Key = key,
                Direction = e.Direction,
                Transport = e.Transport,
                AppPath = e.AppPath,
                AppName = e.AppName,
                RemoteAddress = e.RemoteAddress,
                RemotePort = e.RemotePort,
                LocalPort = e.LocalPort,
                Fqdn = e.Fqdn,
                Hits = 1,
                FirstSeen = e.Timestamp,
                LastSeen = e.Timestamp,
                Blocked = e.Verdict == Verdict.Deny,
                Process = e.Process,
                Intel = e.Intel,
                Suspicion = e.Suspicion
            };
        }
    }

    public PendingFlow? Get(string key)
    {
        lock (_gate) return _items.GetValueOrDefault(key);
    }

    public bool Remove(string key, out List<ulong> held)
    {
        lock (_gate)
        {
            held = TakeHeldLocked(key);
            return _items.Remove(key);
        }
    }

    public List<(PendingFlow Flow, List<ulong> Held)> RemoveWhere(Func<PendingFlow, bool> predicate)
    {
        lock (_gate)
        {
            var hits = _items.Values.Where(predicate).ToList();
            var result = new List<(PendingFlow, List<ulong>)>(hits.Count);
            foreach (var p in hits)
            {
                result.Add((p, TakeHeldLocked(p.Key)));
                _items.Remove(p.Key);
            }
            return result;
        }
    }

    public void AddHeld(string key, ulong id, DateTime deadline)
    {
        lock (_gate)
        {
            if (!_items.TryGetValue(key, out var p)) return;
            if (!_held.TryGetValue(key, out var list)) _held[key] = list = [];
            list.Add((id, deadline));
            Refresh(p, list);
        }
    }

    public List<ulong> ExpireHeld(DateTime now) => ExpireHeld(now, null);

    public List<ulong> ExpireHeld(DateTime now, List<PendingFlow>? flows)
    {
        var expired = new List<ulong>();
        lock (_gate)
        {
            foreach (var key in _held.Keys.ToList())
            {
                var list = _held[key];
                var gone = list.Where(h => h.Deadline <= now).ToList();
                if (gone.Count == 0) continue;
                expired.AddRange(gone.Select(h => h.Id));
                list.RemoveAll(h => h.Deadline <= now);
                if (list.Count == 0) _held.Remove(key);
                if (_items.TryGetValue(key, out var p))
                {
                    p.Blocked = true;
                    Refresh(p, list);
                    flows?.Add(p);
                }
            }
        }
        return expired;
    }

    public List<ulong> TakeAllHeld()
    {
        lock (_gate)
        {
            var all = _held.Values.SelectMany(l => l.Select(h => h.Id)).ToList();
            _held.Clear();
            foreach (var p in _items.Values) Refresh(p, []);
            return all;
        }
    }

    private List<ulong> TakeHeldLocked(string key)
    {
        if (!_held.Remove(key, out var list)) return [];
        if (_items.TryGetValue(key, out var p)) Refresh(p, []);
        return list.Select(h => h.Id).ToList();
    }

    private static void Refresh(PendingFlow p, List<(ulong Id, DateTime Deadline)> list)
    {
        p.HeldCount = list.Count;
        p.HoldDeadline = list.Count == 0 ? null : list.Min(h => h.Deadline);
    }

    public bool UpdateIntel(string address, Func<IpIntel> intel)
    {
        lock (_gate)
        {
            var hits = _items.Values.Where(p => p.RemoteAddress == address).ToList();
            if (hits.Count == 0) return false;
            var value = intel();
            foreach (var p in hits)
            {
                p.Intel = value;
                p.Suspicion = Suspicion.Evaluate(p);
            }
            return true;
        }
    }

    public List<PendingFlow> Snapshot(int limit = 500)
    {
        lock (_gate) return _items.Values.OrderByDescending(p => p.LastSeen).Take(limit).ToList();
    }
}
