using System.Collections.Concurrent;
using System.Net;
using Omegamon.Core;

namespace Omegamon.Analyzer;

public sealed class AnalyzerService : IDisposable
{
    private static readonly TimeSpan ReputationTtl = TimeSpan.FromHours(24);

    private readonly Func<IPAddress, IReadOnlyCollection<string>> _names;
    private readonly HttpClient _http;
    private readonly ReputationClient _reputation;
    private readonly ConcurrentDictionary<IPAddress, string?> _rdns = new();
    private readonly ConcurrentDictionary<IPAddress, Reputation> _rep = new();
    private readonly ConcurrentDictionary<IPAddress, Task> _inflight = new();
    private readonly SemaphoreSlim _lookupSlots = new(8);

    public ProcessInspector Processes { get; } = new();
    public GeoDatabase Geo { get; }
    public bool ReverseDnsEnabled { get; set; } = true;
    public bool ReputationEnabled { get; set; }
    public bool Updating { get; private set; }
    public string? LastUpdateError { get; private set; }

    public event Action<IPAddress>? Enriched;

    public AnalyzerService(string intelDir, Func<IPAddress, IReadOnlyCollection<string>> names)
    {
        _names = names;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("Omegamon/0.1");
        _reputation = new ReputationClient(_http);
        Directory.CreateDirectory(intelDir);
        Geo = new GeoDatabase(intelDir);
    }

    public string? ApiKey
    {
        set => _reputation.ApiKey = value;
    }

    public IntelStatus Status => new()
    {
        GeoDb = Geo.HasCity,
        AsnDb = Geo.HasAsn,
        GeoDbDate = Geo.BuiltAt,
        Updating = Updating,
        LastUpdateError = LastUpdateError
    };

    public IpIntel Quick(IPAddress ip)
    {
        var intel = new IpIntel
        {
            Address = ip.ToString(),
            Category = AddressClassifier.Classify(ip),
            Names = _names(ip).ToArray()
        };
        if (intel.Category == AddressCategory.Public) Geo.Fill(intel, ip);
        if (_rdns.TryGetValue(ip, out var r)) intel.ReverseDns = r;
        if (_rep.TryGetValue(ip, out var rep)) Apply(intel, rep);
        if (NeedsEnrichment(intel.Category, ip)) Schedule(ip);
        return intel;
    }

    public (long? Asn, string? Org, int Prefix) Asn(IPAddress ip) =>
        AddressClassifier.Classify(ip) == AddressCategory.Public ? Geo.LookupAsn(ip) : (null, null, ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128);

    public async Task<IpIntel> FullAsync(IPAddress ip)
    {
        var quick = Quick(ip);
        if (_inflight.TryGetValue(ip, out var t))
        {
            try { await t.WaitAsync(TimeSpan.FromSeconds(8)); } catch { }
            return Quick(ip);
        }
        return quick;
    }

    public async Task UpdateGeoAsync(CancellationToken ct)
    {
        if (Updating) return;
        Updating = true;
        LastUpdateError = null;
        try { await Geo.UpdateFromDbIpAsync(_http, ct); }
        catch (Exception ex) { LastUpdateError = ex.Message; }
        finally { Updating = false; }
    }

    private bool NeedsEnrichment(AddressCategory category, IPAddress ip)
    {
        if (category != AddressCategory.Public && category != AddressCategory.Private) return false;
        var rdns = ReverseDnsEnabled && !_rdns.ContainsKey(ip);
        var rep = category == AddressCategory.Public && ReputationEnabled && _reputation.CanQuery
            && (!_rep.TryGetValue(ip, out var r) || DateTime.Now - r.CheckedAt > ReputationTtl);
        return rdns || rep;
    }

    private void Schedule(IPAddress ip)
    {
        _inflight.GetOrAdd(ip, key => Task.Run(async () =>
        {
            await _lookupSlots.WaitAsync();
            try { await Enrich(key); }
            finally
            {
                _lookupSlots.Release();
                _inflight.TryRemove(key, out _);
            }
        }));
    }

    private async Task Enrich(IPAddress ip)
    {
        var category = AddressClassifier.Classify(ip);
        if (ReverseDnsEnabled && !_rdns.ContainsKey(ip))
        {
            string? name = null;
            try
            {
                if (category == AddressCategory.Public)
                    name = await PtrLookup.QueryAsync(ip, TimeSpan.FromSeconds(3));
                else
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    var entry = await Dns.GetHostEntryAsync(ip.ToString(), cts.Token);
                    if (!string.IsNullOrEmpty(entry.HostName) && entry.HostName != ip.ToString()) name = entry.HostName;
                }
            }
            catch { }
            _rdns[ip] = name;
        }
        if (category == AddressCategory.Public && ReputationEnabled)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var rep = await _reputation.CheckAsync(ip, cts.Token);
                if (rep != null) _rep[ip] = rep;
            }
            catch { }
        }
        if (_rdns.Count > 50000) _rdns.Clear();
        Enriched?.Invoke(ip);
    }

    private static void Apply(IpIntel intel, Reputation rep)
    {
        intel.AbuseScore = rep.Score;
        intel.AbuseReports = rep.Reports;
        intel.Isp = rep.Isp;
        intel.UsageType = rep.UsageType;
        intel.IsTor = rep.IsTor;
        intel.ReputationCheckedAt = rep.CheckedAt;
    }

    public void Dispose()
    {
        Geo.Dispose();
        _http.Dispose();
    }
}
