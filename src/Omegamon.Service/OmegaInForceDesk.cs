using System.Collections.Concurrent;
using Omegamon.Analyzer;
using Omegamon.Core;
using Omegamon.MetalGarurumon;

namespace Omegamon.Service;

public sealed class OmegaInForceDesk(Func<OmegamonSettings> settings, FlowRecorder recorder, Action<AiAdvice> publish, ILogger log) : IDisposable
{
    private const int MaxCached = 500;
    private readonly OmegaInForceAdvisor _advisor = new();
    private readonly ConcurrentDictionary<string, AiAdvice> _advice = new();
    private readonly ConcurrentDictionary<string, byte> _attempted = new();
    private readonly SemaphoreSlim _gate = new(2);
    private readonly object _countGate = new();
    private DateOnly _day = DateOnly.FromDateTime(DateTime.Now);
    private int _used;

    public int UsedToday
    {
        get
        {
            lock (_countGate)
            {
                Roll();
                return _used;
            }
        }
    }

    public static bool Configured(OmegamonSettings s) => s.AiEnabled && (s.AiProvider == AiProvider.Anthropic
        ? !string.IsNullOrWhiteSpace(s.AiApiKey)
        : !string.IsNullOrWhiteSpace(s.AiBaseUrl) || !string.IsNullOrWhiteSpace(s.AiApiKey));

    public List<AiAdvice> Snapshot() => _advice.Values.OrderByDescending(a => a.At).Take(300).ToList();

    public AiAdvice? Find(string? key)
    {
        if (key == null || !_advice.TryGetValue(key, out var a) || a.Running || a.Error != null) return null;
        return new AiAdvice
        {
            Key = a.Key, Verdict = a.Verdict, Confidence = a.Confidence, Summary = a.Summary, Reasons = [.. a.Reasons], Check = a.Check,
            Model = a.Model, Provider = a.Provider, Auto = a.Auto, At = a.At
        };
    }

    public void AutoScan(IEnumerable<PendingFlow> pending)
    {
        var s = settings();
        if (!Configured(s) || !s.AiAuto) return;
        foreach (var p in pending)
        {
            if (!p.IsSuspicious || _attempted.ContainsKey(p.Key)) continue;
            lock (_countGate)
            {
                Roll();
                if (_used >= s.AiDailyLimit) return;
            }
            Request(p.Key, p, null, null, true);
        }
    }

    public void Request(string key, PendingFlow? pending, ConnectionEvent? ev, string? language, bool auto)
    {
        var s = settings();
        if (string.IsNullOrEmpty(key) || (pending == null && ev == null)) return;
        if (!Configured(s))
        {
            publish(new AiAdvice { Key = key, Error = s.AiEnabled ? "no-key" : "disabled", Provider = s.AiProvider });
            return;
        }
        if (!_attempted.TryAdd(key, 0) && auto) return;
        if (_advice.TryGetValue(key, out var existing) && existing.Running) return;
        lock (_countGate)
        {
            Roll();
            _used++;
        }
        var context = pending != null
            ? OmegaInForceContext.Build(pending.Direction, pending.Transport, pending.AppPath, pending.AppName, pending.Process, pending.RemoteAddress, pending.RemotePort, pending.LocalPort,
                pending.Fqdn, pending.Intel, pending.Suspicion, pending.Hits, pending.Blocked, Payload(pending.RemoteAddress, pending.RemotePort, pending.LocalPort, pending.Transport, pending.LastSeen))
            : OmegaInForceContext.Build(ev!.Direction, ev.Transport, ev.AppPath, ev.AppName, ev.Process, ev.RemoteAddress, ev.RemotePort, ev.LocalPort,
                ev.Fqdn, ev.Intel, ev.Suspicion, 1, ev.Verdict == Verdict.Deny, Payload(ev.RemoteAddress, ev.RemotePort, ev.LocalPort, ev.Transport, ev.Timestamp));
        var running = new AiAdvice { Key = key, Running = true, Auto = auto, Provider = s.AiProvider, Model = s.AiModel, SentJson = context };
        Store(running);
        var config = new AiConfig(s.AiProvider, s.AiModel, s.AiBaseUrl, s.AiApiKey);
        var lang = language ?? s.AiLanguage;
        _ = Task.Run(async () =>
        {
            await _gate.WaitAsync();
            try
            {
                var advice = await _advisor.AnalyzeAsync(config, key, context, lang, CancellationToken.None);
                advice.Auto = auto;
                if (advice.Error != null) log.LogWarning("AI analysis for {Key} failed: {Error}", key, advice.Error);
                Store(advice);
            }
            catch (Exception ex)
            {
                log.LogError(ex, "AI analysis crashed");
                Store(new AiAdvice { Key = key, Auto = auto, Provider = config.Provider, Model = config.Model, Error = "internal", SentJson = context });
            }
            finally
            {
                _gate.Release();
            }
        });
    }

    private List<PayloadPacket> Payload(string remote, int remotePort, int localPort, Transport transport, DateTime around)
    {
        try
        {
            return recorder.Lookup(new PayloadRequest { RemoteAddress = remote, RemotePort = remotePort, LocalPort = localPort, Transport = transport }, around).Packets;
        }
        catch
        {
            return [];
        }
    }

    private void Store(AiAdvice advice)
    {
        _advice[advice.Key] = advice;
        if (_advice.Count > MaxCached)
            foreach (var old in _advice.Values.Where(a => !a.Running).OrderBy(a => a.At).Take(_advice.Count - MaxCached).ToList())
                _advice.TryRemove(old.Key, out _);
        publish(advice);
    }

    private void Roll()
    {
        var today = DateOnly.FromDateTime(DateTime.Now);
        if (today == _day) return;
        _day = today;
        _used = 0;
    }

    public void Dispose()
    {
        _advisor.Dispose();
        _gate.Dispose();
    }
}
