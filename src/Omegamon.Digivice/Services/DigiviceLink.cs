using System.Windows;
using System.Windows.Threading;
using Omegamon.Core;
using Omegamon.Jogress;

namespace Omegamon.Digivice.Services;

public sealed class DigiviceLink : IAsyncDisposable
{
    private const int MaxQueuedEvents = 1500;
    private readonly JogressClient _client = new();
    private readonly object _gate = new();
    private readonly Dictionary<string, (long Seq, Action Apply)> _latest = [];
    private readonly List<ConnectionEvent> _events = [];
    private long _seq;
    private bool _scheduled;

    public event Action<bool>? ConnectionChanged;
    public event Action<Snapshot>? SnapshotReceived;
    public event Action<List<ConnectionEvent>>? EventsReceived;
    public event Action<List<PendingFlow>>? PendingReceived;
    public event Action<List<Crest>>? CrestsReceived;
    public event Action<StatsSnapshot>? StatsReceived;
    public event Action<ServiceStatus>? StatusReceived;
    public event Action<SettingsView>? SettingsReceived;
    public event Action<IpIntel>? IntelReceived;
    public event Action<string>? ErrorReceived;
    public event Action<List<InboundAlert>>? AlertsReceived;
    public event Action<AlterSState>? AlterSReceived;
    public event Action<PayloadResult>? PayloadReceived;
    public event Action<AiAdvice>? AdviceReceived;
    public event Action<CrestDetails>? CrestDetailsReceived;
    public event Action<List<ActivityEntry>>? BlockHistoryReceived;

    public bool IsConnected => _client.IsConnected;

    public DigiviceLink()
    {
        _client.ConnectionChanged += c => Ui(() => ConnectionChanged?.Invoke(c));
        _client.MessageReceived += OnMessage;
        _client.Dropped += App.Log;
    }

    public void Start() => _client.Start();

    public Task Send(string type, object? payload = null) => _client.SendAsync(type, payload);

    private void OnMessage(JogressMessage m)
    {
        switch (m.Type)
        {
            case JogressProtocol.Server.Snapshot:
                if (m.As<Snapshot>() is { } snap)
                {
                    lock (_gate)
                    {
                        _latest.Clear();
                        _events.Clear();
                    }
                    Latest(m.Type, snap, SnapshotReceived);
                }
                break;
            case JogressProtocol.Server.Events:
                if (m.As<List<ConnectionEvent>>() is { } batch)
                {
                    lock (_gate)
                    {
                        _events.AddRange(batch);
                        if (_events.Count > MaxQueuedEvents) _events.RemoveRange(0, _events.Count - MaxQueuedEvents);
                    }
                    Schedule();
                }
                break;
            case JogressProtocol.Server.Pending: Latest(m.Type, m.As<List<PendingFlow>>(), PendingReceived); break;
            case JogressProtocol.Server.Crests: Latest(m.Type, m.As<List<Crest>>(), CrestsReceived); break;
            case JogressProtocol.Server.Stats: Latest(m.Type, m.As<StatsSnapshot>(), StatsReceived); break;
            case JogressProtocol.Server.Status: Latest(m.Type, m.As<ServiceStatus>(), StatusReceived); break;
            case JogressProtocol.Server.Settings: Latest(m.Type, m.As<SettingsView>(), SettingsReceived); break;
            case JogressProtocol.Server.Intel: Latest(m.Type, m.As<IpIntel>(), IntelReceived); break;
            case JogressProtocol.Server.Error: Latest(m.Type + Interlocked.Increment(ref _seq), m.As<string>(), ErrorReceived); break;
            case JogressProtocol.Server.Alerts: Latest(m.Type, m.As<List<InboundAlert>>(), AlertsReceived); break;
            case JogressProtocol.Server.AlterS: Latest(m.Type, m.As<AlterSState>(), AlterSReceived); break;
            case JogressProtocol.Server.Payload: Latest(m.Type, m.As<PayloadResult>(), PayloadReceived); break;
            case JogressProtocol.Server.CrestDetails: Latest(m.Type, m.As<CrestDetails>(), CrestDetailsReceived); break;
            case JogressProtocol.Server.BlockHistory: Latest(m.Type, m.As<List<ActivityEntry>>(), BlockHistoryReceived); break;
            case JogressProtocol.Server.Advice:
                if (m.As<AiAdvice>() is { } advice) Latest(m.Type + ":" + advice.Key, advice, AdviceReceived);
                break;
        }
    }

    private void Latest<T>(string key, T? value, Action<T>? handler) where T : class
    {
        if (value == null || handler == null) return;
        lock (_gate) _latest[key] = (Interlocked.Increment(ref _seq), () => handler(value));
        Schedule();
    }

    private void Schedule()
    {
        lock (_gate)
        {
            if (_scheduled) return;
            _scheduled = true;
        }
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher == null) return;
        dispatcher.BeginInvoke(DispatcherPriority.Background, Drain);
    }

    private void Drain()
    {
        List<Action> actions;
        List<ConnectionEvent>? events = null;
        lock (_gate)
        {
            actions = _latest.Values.OrderBy(v => v.Seq).Select(v => v.Apply).ToList();
            _latest.Clear();
            if (_events.Count > 0)
            {
                events = [.. _events];
                _events.Clear();
            }
            _scheduled = false;
        }
        foreach (var a in actions) a();
        if (events != null) EventsReceived?.Invoke(events);
    }

    private static void Ui(Action a) => Application.Current?.Dispatcher.BeginInvoke(DispatcherPriority.Background, a);

    public ValueTask DisposeAsync() => _client.DisposeAsync();
}
