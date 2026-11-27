using System.Collections.Concurrent;
using System.Net;
using Omegamon.Core.Crests;

namespace Omegamon.MetalGarurumon;

public sealed class DnsMap
{
    private const int MaxNamesPerAddress = 6;
    private const int MaxEntries = 60000;

    private readonly ConcurrentDictionary<IPAddress, Entry> _byIp = new();
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<IPAddress, byte>> _byName = new(StringComparer.OrdinalIgnoreCase);

    public event Action<string, IReadOnlyCollection<IPAddress>>? Resolved;

    public int Count => _byIp.Count;

    public void Record(IReadOnlyList<string> names, IReadOnlyCollection<IPAddress> addresses)
    {
        if (names.Count == 0 || addresses.Count == 0) return;
        var now = DateTime.UtcNow;
        foreach (var raw in addresses)
        {
            var ip = HostPattern.Normalize(raw);
            var entry = _byIp.GetOrAdd(ip, _ => new Entry());
            lock (entry)
            {
                entry.LastSeen = now;
                foreach (var n in names)
                {
                    var name = n.TrimEnd('.').ToLowerInvariant();
                    entry.Names.Remove(name);
                    entry.Names.Insert(0, name);
                }
                if (entry.Names.Count > MaxNamesPerAddress) entry.Names.RemoveRange(MaxNamesPerAddress, entry.Names.Count - MaxNamesPerAddress);
            }
            foreach (var n in names)
                _byName.GetOrAdd(n.TrimEnd('.').ToLowerInvariant(), _ => new()).TryAdd(ip, 0);
        }
        if (_byIp.Count > MaxEntries) Prune();
        foreach (var n in names) Resolved?.Invoke(n.TrimEnd('.'), addresses);
    }

    public IReadOnlyCollection<string> NamesFor(IPAddress address)
    {
        if (!_byIp.TryGetValue(HostPattern.Normalize(address), out var e)) return [];
        lock (e) return e.Names.ToArray();
    }

    public IReadOnlyCollection<IPAddress> AddressesMatching(string pattern)
    {
        var result = new HashSet<IPAddress>();
        foreach (var kv in _byName)
            if (HostPattern.MatchesName(pattern, kv.Key))
                foreach (var ip in kv.Value.Keys) result.Add(ip);
        return result;
    }

    private void Prune()
    {
        var cutoff = _byIp.Values.Select(e => e.LastSeen).OrderBy(t => t).Skip(MaxEntries / 4).FirstOrDefault();
        foreach (var kv in _byIp)
        {
            if (kv.Value.LastSeen > cutoff) continue;
            _byIp.TryRemove(kv.Key, out _);
            string[] names;
            lock (kv.Value) names = kv.Value.Names.ToArray();
            foreach (var n in names)
                if (_byName.TryGetValue(n, out var set))
                {
                    set.TryRemove(kv.Key, out _);
                    if (set.IsEmpty) _byName.TryRemove(n, out _);
                }
        }
    }

    private sealed class Entry
    {
        public List<string> Names { get; } = [];
        public DateTime LastSeen { get; set; }
    }
}
