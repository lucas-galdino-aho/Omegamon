using System.Net;
using System.Reflection;
using System.Threading.Channels;
using Omegamon.Analyzer;
using Omegamon.Cocytus;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.Jogress;
using Omegamon.MetalGarurumon;
using Microsoft.Extensions.Hosting.WindowsServices;
using Omegamon.WarGreymon;
using Omegamon.AlterS;

namespace Omegamon.Service;

public sealed class OmegamonHost(ILogger<OmegamonHost> log, IHostApplicationLifetime lifetime) : BackgroundService
{
    private static readonly TimeSpan DropWindow = TimeSpan.FromSeconds(2);
    private const int MaxEventsPerFlush = 400;
    private const int PendingSentToUi = 200;
    private const int DriverGraceSeconds = 3;

    private readonly Channel<RawFlow> _flows = Channel.CreateBounded<RawFlow>(new BoundedChannelOptions(20000) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly Channel<CocytusEvent> _heldEvents = Channel.CreateBounded<CocytusEvent>(new BoundedChannelOptions(4096) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly object _outGate = new();
    private readonly List<ConnectionEvent> _outgoing = [];
    private readonly LinkedList<ConnectionEvent> _recent = new();
    private readonly Dictionary<string, DateTime> _dropSeen = [];
    private readonly StatsTracker _stats = new();
    private readonly PendingBook _pending = new();
    private readonly DigiEgg _digiEgg = new();
    private readonly WarGreymonEngine _war = new();
    private readonly MetalGarurumonSensor _sensor = new();
    private readonly JogressServer _jogress = new();
    private readonly CocytusClient _cocytus = new();
    private readonly InboundWatch _inbound = new();
    private readonly PacketProbe _probe = new();
    private readonly FlowRecorder _recorder = new();
    private readonly ActivityBook _activity = new(OmegamonPaths.ActivityFile);
    private readonly Dictionary<Guid, CrestOrigin> _removedOrigins = [];
    private readonly HttpClient _http = CreateHttp();
    private readonly DateTime _startedAt = DateTime.Now;
    private readonly string _version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.1.0";

    private OmegamonSettings _settings = new();
    private CrestBook _crests = null!;
    private AnalyzerService _analyzer = null!;
    private string[] _managedAgents = [];
    private bool _wfpReady;
    private string? _wfpError;
    private string? _lastRevert;
    private bool _holdAvailable;
    private string? _holdError;
    private volatile bool _pendingDirty;
    private volatile bool _crestsDirty;
    private volatile bool _statusDirty;
    private volatile bool _alertsDirty;
    private volatile bool _alterSDirty;
    private AlterSEngine _alterS = null!;
    private List<CorporateAgent> _corporate = [];
    private OmegaInForceDesk _ai = null!;

    private bool EnforceAllowed => _wfpReady && (_managedAgents.Length == 0 || _settings.AllowEnforceOnManagedDevice);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        OmegamonPaths.EnsureSecured();
        _settings = OmegamonSettings.Load();
        _ai = new OmegaInForceDesk(() => _settings, _recorder, a => _jogress.Broadcast(JogressProtocol.Server.Advice, a), log);
        _crests = new CrestBook(OmegamonPaths.CrestsFile, Environment.ProcessPath);
        _crests.Load();
        _crests.Changed += () => _crestsDirty = true;
        try { _activity.Load(); }
        catch (Exception ex) { log.LogWarning(ex, "Activity history could not be loaded"); }
        _analyzer = new AnalyzerService(OmegamonPaths.IntelDir, ip => _sensor.Dns.NamesFor(ip));
        ApplyAnalyzerSettings();
        _analyzer.Enriched += ip =>
        {
            if (_pending.UpdateIntel(ip.ToString(), () => _analyzer.Quick(ip))) _pendingDirty = true;
        };
        _managedAgents = ManagedDeviceGuard.Detect();
        if (_managedAgents.Length > 0) log.LogWarning("Managed device detected: {Agents}", string.Join(", ", _managedAgents));
        _holdAvailable = CocytusDriver.Installed();
        _corporate = ManagedDeviceGuard.Executables();
        _inbound.SetTrusted(_settings.TrustedAlerts.Keys);
        _alterS = new AlterSEngine(Path.Combine(OmegamonPaths.DataRoot, "alter-s"), _http)
        {
            ChangesAllowed = _managedAgents.Length == 0 || _settings.AllowAlterSOnManagedDevice,
            BlockedReason = "managed-device"
        };
        _alterS.Changed += () => _alterSDirty = true;
        _alterS.ConfigureVpn(_settings.VpnAutoRotate, _settings.VpnIntervalMinutes, _settings.ActiveVpnProfile);

        try
        {
            _war.Open();
            _wfpReady = true;
        }
        catch (Exception ex)
        {
            _wfpError = ex.Message;
            log.LogError(ex, "WFP unavailable");
        }

        _sensor.Flow += f => _flows.Writer.TryWrite(f);
        _sensor.Dns.Resolved += OnResolved;
        if (_wfpReady) _sensor.Attach(_war);
        _sensor.Start();
        if (!_sensor.NetworkRunning) log.LogError("Network sensor failed: {Error}", _sensor.NetworkError);
        _cocytus.Received += e => _heldEvents.Writer.TryWrite(e);

        ReconcileStartupMode();
        EnsureWatching();
        ApplyRecorder();

        _jogress.ClientConnected += SendSnapshot;
        _jogress.MessageReceived += Handle;
        _jogress.ClientCountChanged += _ => UpdateHoldConfig();
        _jogress.Start();
        _digiEgg.Tick += () => _statusDirty = true;

        var tasks = new[]
        {
            Task.Run(() => Consume(ct), ct),
            Task.Run(() => ConsumeHeld(ct), ct),
            Task.Run(() => Flush(ct), ct),
            Task.Run(() => Housekeeping(ct), ct),
            Task.Run(() => HoldKeeper(ct), ct)
        };
        try { await Task.WhenAll(tasks); }
        catch (OperationCanceledException) { }
        finally { SaveHistory(); }
    }

    private void SaveHistory()
    {
        try
        {
            _activity.Save();
            _crests.Save();
        }
        catch (Exception ex) { log.LogWarning(ex, "Failed to save activity history"); }
    }

    private List<Crest> CrestsForUi() => _crests.Snapshot().Select(c => c.Summary()).ToList();

    private void ReconcileStartupMode()
    {
        if (!_wfpReady) return;
        try
        {
            if (_settings.Mode == OperatingMode.Enforce)
            {
                if (EnforceAllowed)
                {
                    ArmWithHold();
                    log.LogInformation("Enforce mode restored (hold: {Hold})", _war.HoldArmed);
                    return;
                }
                _settings.Mode = OperatingMode.Monitor;
                _settings.Save();
                _lastRevert = "managed-device";
            }
            if (_war.HasLeftovers()) _war.Disarm();
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Startup reconcile failed, disarming");
            SafeDisarm();
            _settings.Mode = OperatingMode.Monitor;
            _settings.Save();
            _lastRevert = "startup-error";
        }
    }

    private void ArmWithHold()
    {
        var hold = StartCocytus();
        _war.Arm(_crests.Snapshot(), Resolve, hold);
        UpdateHoldConfig();
    }

    private bool StartCocytus()
    {
        _holdError = null;
        _holdAvailable = CocytusDriver.Installed();
        _corporate = ManagedDeviceGuard.Executables();
        _inbound.SetTrusted(_settings.TrustedAlerts.Keys);
        if (!_holdAvailable) return false;
        try
        {
            if (!CocytusDriver.EnsureStarted())
            {
                _holdError = "driver-not-started";
                return false;
            }
            if (!_cocytus.Start())
            {
                _holdError = _cocytus.LastError ?? "device-open-failed";
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            _holdError = ex.Message;
            log.LogError(ex, "Cocytus start failed");
            return false;
        }
    }

    private void UpdateHoldConfig()
    {
        if (!_cocytus.Connected) return;
        var enabled = _war.HoldArmed && _jogress.ClientCount > 0;
        _cocytus.Configure(enabled, (_settings.HoldTimeoutSeconds + DriverGraceSeconds) * 1000);
        _statusDirty = true;
    }

    private static HttpClient CreateHttp()
    {
        var http = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Omegamon/0.1");
        return http;
    }

    private void ApplyRecorder()
    {
        try
        {
            if (_settings.AutoPayload && !_recorder.Running) _recorder.Start();
            else if (!_settings.AutoPayload && _recorder.Running) _recorder.Stop();
        }
        catch (Exception ex) { log.LogWarning(ex, "Payload recorder unavailable"); }
        _statusDirty = true;
    }

    private void EnsureWatching()
    {
        if (!_wfpReady || _war.Armed) return;
        try { _war.WatchDrops(); }
        catch (Exception ex) { log.LogWarning(ex, "Drop watch unavailable"); }
        _statusDirty = true;
    }

    private void BindForAsn(IPAddress address, IEnumerable<Crest> crests)
    {
        var (asn, _, prefix) = _analyzer.Asn(address);
        if (asn == null) return;
        var full = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        foreach (var c in crests)
            if (c.Enabled && HostPattern.TryParseAsn(c.Host, out var wanted) && wanted == asn)
                _war.BindAddress(c, address, c.Action == Verdict.Deny ? prefix : full);
    }

    private void BindMatched(Crest crest, IPAddress remote, IReadOnlyCollection<string> names)
    {
        if (!_war.Armed) return;
        if (HostPattern.TryParseAsn(crest.Host, out _)) BindForAsn(remote, [crest]);
        else if (HostPattern.IsNamePattern(crest.Host) && names.Count > 0) _war.OnNameResolved(names.First(), [remote], [crest]);
    }

    private IReadOnlyCollection<IPAddress> Resolve(string pattern) => _sensor.Dns.AddressesMatching(pattern);

    private void OnResolved(string name, IReadOnlyCollection<IPAddress> addresses)
    {
        if (!_war.Armed) return;
        try
        {
            var crests = _crests.UserCrests();
            _war.OnNameResolved(name, addresses, crests);
            if (crests.Any(c => HostPattern.TryParseAsn(c.Host, out _)))
                foreach (var a in addresses) BindForAsn(HostPattern.Normalize(a), crests);
        }
        catch (Exception ex) { log.LogWarning(ex, "DNS-driven filter update failed for {Name}", name); }
    }

    private async Task Consume(CancellationToken ct)
    {
        await foreach (var f in _flows.Reader.ReadAllAsync(ct))
        {
            try { HandleFlow(f); }
            catch (Exception ex) { log.LogDebug(ex, "Flow processing failed"); }
        }
    }

    private async Task ConsumeHeld(CancellationToken ct)
    {
        await foreach (var e in _heldEvents.Reader.ReadAllAsync(ct))
        {
            try { HandleHeld(e); }
            catch (Exception ex)
            {
                log.LogWarning(ex, "Held event processing failed");
                if (e.Held) _cocytus.Verdict(e.Id, false);
            }
        }
    }

    private void HandleFlow(RawFlow f)
    {
        var remote = HostPattern.Normalize(f.Remote);
        if (!_settings.ShowLoopback && IPAddress.IsLoopback(remote)) return;
        if (f.Dropped && f.FilterId is { } fid && _war.IsHoldFilter(fid)) return;
        var proc = f.Pid is { } pid ? _analyzer.Processes.Inspect(pid) : _analyzer.Processes.InspectPath(f.AppPath);
        var appPath = proc.Path ?? f.AppPath;
        if (f.Dropped && !FirstDropInWindow(appPath, remote, f)) return;

        var names = _sensor.Dns.NamesFor(remote);
        var intel = _analyzer.Quick(remote);
        Crest? crest = null;
        Verdict verdict;
        var external = false;
        if (f.Dropped)
        {
            verdict = Verdict.Deny;
            var id = f.FilterId ?? 0;
            if (_war.CrestOf(id) is { } cid)
            {
                crest = _crests.Find(cid);
                _crests.Touch(cid);
            }
            else if (!_war.IsDefaultBlock(id)) external = true;
            if (external && intel.Category is AddressCategory.Multicast or AddressCategory.Broadcast) return;
            if (crest == null && !external && _crests.Match(f.Direction, f.Transport, appPath, remote, f.RemotePort, f.LocalPort, names, intel.Asn) is { Action: Verdict.Allow } late)
            {
                BindMatched(late, remote, names);
                crest = late;
            }
        }
        else
        {
            crest = _crests.Match(f.Direction, f.Transport, appPath, remote, f.RemotePort, f.LocalPort, names, intel.Asn);
            verdict = crest?.Action ?? Verdict.Unknown;
        }

        var ev = BuildEvent(f.Timestamp, f.Direction, f.Transport, f.Local, f.LocalPort, remote, f.RemotePort, appPath, proc, f.Pid ?? proc.Pid, names, verdict, crest, f.Source, intel);
        ev.Enforced = f.Source == EventSource.Wfp || _war.Armed;
        ev.BlockedExternally = external;
        Record(ev, crest == null && !external);
    }

    private void HandleHeld(CocytusEvent e)
    {
        var remote = HostPattern.Normalize(e.Remote);
        var transport = RawFlow.ToTransport(e.Protocol);
        var devicePath = e.AppDevicePath == null ? null : DevicePathResolver.ToDosPath(e.AppDevicePath);
        var proc = e.ProcessId > 0 ? _analyzer.Processes.Inspect(e.ProcessId) : _analyzer.Processes.InspectPath(devicePath);
        var appPath = proc.Path ?? devicePath;
        var names = _sensor.Dns.NamesFor(remote);
        var intel = _analyzer.Quick(remote);
        var crest = _crests.Match(Direction.Outbound, transport, appPath, remote, e.RemotePort, e.LocalPort, names, intel.Asn);

        if (crest != null)
        {
            if (e.Held) _cocytus.Verdict(e.Id, crest.Action == Verdict.Allow);
            BindMatched(crest, remote, names);
            var matched = BuildEvent(e.Timestamp, Direction.Outbound, transport, e.Local, e.LocalPort, remote, e.RemotePort, appPath, proc, e.ProcessId, names, crest.Action, crest, EventSource.Wfp, intel);
            matched.Enforced = true;
            Record(matched, false);
            return;
        }

        var ev = BuildEvent(e.Timestamp, Direction.Outbound, transport, e.Local, e.LocalPort, remote, e.RemotePort, appPath, proc, e.ProcessId, names,
            e.Held ? Verdict.Unknown : Verdict.Deny, null, EventSource.Wfp, intel);
        ev.Enforced = true;
        ev.Held = e.Held;
        Record(ev, true);
        if (e.Held) _pending.AddHeld(ev.FlowKey, e.Id, DateTime.Now.AddSeconds(_settings.HoldTimeoutSeconds));
    }

    private ConnectionEvent BuildEvent(DateTime timestamp, Direction direction, Transport transport, IPAddress local, int localPort, IPAddress remote, int remotePort,
        string? appPath, ProcessInfo proc, int? pid, IReadOnlyCollection<string> names, Verdict verdict, Crest? crest, EventSource source, IpIntel intel)
    {
        var ev = new ConnectionEvent
        {
            Timestamp = timestamp,
            Direction = direction,
            Transport = transport,
            LocalAddress = HostPattern.Normalize(local).ToString(),
            LocalPort = localPort,
            RemoteAddress = remote.ToString(),
            RemotePort = remotePort,
            AppPath = appPath,
            AppName = proc.Name,
            ProcessId = pid,
            Fqdn = names.FirstOrDefault(),
            Verdict = verdict,
            CrestId = crest?.Id,
            CrestName = crest?.Name,
            Source = source,
            Process = proc,
            Intel = intel
        };
        ev.FlowKey = PendingBook.KeyFor(ev);
        ev.Suspicion = Suspicion.Evaluate(ev);
        return ev;
    }

    private void Record(ConnectionEvent ev, bool toPending)
    {
        if (toPending)
        {
            _pending.Upsert(ev);
            _pendingDirty = true;
        }
        _stats.Record(ev);
        _activity.Add(ev);
        if (_inbound.Record(ev)) _alertsDirty = true;
        lock (_outGate)
        {
            _outgoing.Add(ev);
            _recent.AddLast(ev);
            while (_recent.Count > _settings.MaxRecentEvents) _recent.RemoveFirst();
        }
    }

    private bool FirstDropInWindow(string? app, IPAddress remote, RawFlow f)
    {
        var key = $"{app}|{remote}|{f.RemotePort}|{f.LocalPort}|{f.Transport}|{f.Direction}";
        var now = DateTime.UtcNow;
        lock (_dropSeen)
        {
            if (_dropSeen.TryGetValue(key, out var last) && now - last < DropWindow) return false;
            _dropSeen[key] = now;
            if (_dropSeen.Count > 20000)
                foreach (var k in _dropSeen.Where(kv => now - kv.Value > DropWindow).Select(kv => kv.Key).ToList())
                    _dropSeen.Remove(k);
            return true;
        }
    }

    private async Task Flush(CancellationToken ct)
    {
        var tick = 0;
        long sentHits = 0;
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(300, ct);
            tick++;
            List<ConnectionEvent>? batch = null;
            lock (_outGate)
            {
                if (_outgoing.Count > 0)
                {
                    batch = _outgoing.Count > MaxEventsPerFlush ? _outgoing.GetRange(_outgoing.Count - MaxEventsPerFlush, MaxEventsPerFlush) : [.. _outgoing];
                    _outgoing.Clear();
                }
            }
            if (batch != null) _jogress.Broadcast(JogressProtocol.Server.Events, batch);
            if (_pendingDirty && tick % 3 == 0)
            {
                _pendingDirty = false;
                var pendingNow = _pending.Snapshot(PendingSentToUi);
                _jogress.Broadcast(JogressProtocol.Server.Pending, pendingNow);
                _ai.AutoScan(pendingNow);
            }
            if (!_crestsDirty && tick % 10 == 0 && _crests.HitVersion != sentHits) _crestsDirty = true;
            if (_crestsDirty)
            {
                _crestsDirty = false;
                sentHits = _crests.HitVersion;
                _jogress.Broadcast(JogressProtocol.Server.Crests, CrestsForUi());
            }
            if (_statusDirty || (_digiEgg.Armed && tick % 3 == 0) || tick % 10 == 0)
            {
                _statusDirty = false;
                _jogress.Broadcast(JogressProtocol.Server.Status, BuildStatus());
            }
            if (tick % 7 == 0) _jogress.Broadcast(JogressProtocol.Server.Stats, BuildStats());
            if (_alertsDirty)
            {
                _alertsDirty = false;
                _jogress.Broadcast(JogressProtocol.Server.Alerts, _inbound.Snapshot());
            }
            if (_jogress.ClientCount > 0 && (_alterSDirty || tick % 30 == 0))
            {
                _alterSDirty = false;
                _jogress.Broadcast(JogressProtocol.Server.AlterS, _alterS.State());
            }
        }
    }

    private async Task Housekeeping(CancellationToken ct)
    {
        var tick = 0;
        var savedHits = _crests.HitVersion;
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(5000, ct);
            tick++;
            if (_inbound.ExpireNow(DateTime.Now)) _alertsDirty = true;
            foreach (var c in _crests.PurgeExpired(DateTime.Now))
            {
                try { _war.RemoveCrest(c.Id); }
                catch (Exception ex) { log.LogWarning(ex, "Failed to remove expired crest {Id}", c.Id); }
            }
            if (tick % 12 != 0) continue;
            _activity.Prune(DateTime.Now);
            try
            {
                _activity.Save();
                if (_crests.HitVersion != savedHits)
                {
                    savedHits = _crests.HitVersion;
                    _crests.Save();
                }
            }
            catch (Exception ex) { log.LogWarning(ex, "Failed to save activity history"); }
        }
    }

    private async Task HoldKeeper(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(250, ct);
            var flows = new List<PendingFlow>();
            var now = DateTime.Now;
            var expired = _pending.ExpireHeld(now, flows);
            if (expired.Count == 0) continue;
            foreach (var id in expired) _cocytus.Verdict(id, false);
            foreach (var f in flows) _activity.AddExpiredHold(f, now);
            _pendingDirty = true;
        }
    }

    private void Release(IEnumerable<ulong> held, bool permit)
    {
        foreach (var id in held) _cocytus.Verdict(id, permit);
    }

    private StatsSnapshot BuildStats() => _stats.Snapshot(_pending.Count, _crests.Snapshot().Count(c => c.Enabled));

    private ServiceStatus BuildStatus() => new()
    {
        Version = _version,
        StartedAt = _startedAt,
        Mode = _war.Armed ? OperatingMode.Enforce : OperatingMode.Monitor,
        EnforceArmed = _digiEgg.Armed,
        DigiEggSecondsLeft = _digiEgg.SecondsLeft,
        LastRevertReason = _lastRevert,
        ManagedDevice = _managedAgents.Length > 0,
        ManagedAgents = _managedAgents,
        CorporateExecutables = _corporate,
        EnforceAllowedOnThisDevice = EnforceAllowed,
        SensorRunning = _sensor.NetworkRunning,
        SensorError = _sensor.NetworkError,
        DnsSensorRunning = _sensor.DnsRunning,
        WfpReady = _wfpReady,
        WfpError = _wfpError ?? _war.LastError,
        WatchingDrops = _war.WatchingDrops,
        PayloadRecording = _recorder.Running,
        PayloadRecorderError = _settings.AutoPayload ? _recorder.Error : null,
        RecordedFlows = _recorder.Count,
        AiUsedToday = _ai?.UsedToday ?? 0,
        AiReady = OmegaInForceDesk.Configured(_settings),
        HoldAvailable = _holdAvailable,
        HoldActive = _war.HoldArmed && _cocytus.Connected && _jogress.ClientCount > 0,
        HoldError = _holdError ?? (_war.HoldArmed ? _cocytus.LastError : null),
        Intel = _analyzer.Status
    };

    private Task SendSnapshot(Func<string, object?, Task> reply)
    {
        List<ConnectionEvent> recent;
        lock (_outGate) recent = _recent.TakeLast(500).ToList();
        return reply(JogressProtocol.Server.Snapshot, new Snapshot
        {
            Status = BuildStatus(),
            Settings = _settings.ToView(),
            Crests = CrestsForUi(),
            Pending = _pending.Snapshot(PendingSentToUi),
            Recent = recent,
            Stats = BuildStats(),
            Alerts = _inbound.Snapshot(),
            AlterS = _alterS.State(),
            Advice = _ai.Snapshot()
        });
    }

    private async Task Handle(JogressMessage msg, Func<string, object?, Task> reply)
    {
        switch (msg.Type)
        {
            case JogressProtocol.Client.Decide:
                if (msg.As<DecideRequest>() is { } d) Decide(d);
                break;
            case JogressProtocol.Client.DismissPending:
                if (msg.As<string>() is { } key && _pending.Remove(key, out var held))
                {
                    Release(held, false);
                    _pendingDirty = true;
                }
                break;
            case JogressProtocol.Client.AddCrest:
                if (msg.As<Crest>() is { } c)
                {
                    if (c.Id == Guid.Empty || _crests.Find(c.Id) != null) c.Id = Guid.NewGuid();
                    c.CreatedAt = DateTime.Now;
                    c.Hits = 0;
                    c.LastHit = null;
                    c.ExpiresAt = c.Duration == CrestDuration.Once ? DateTime.Now.AddSeconds(_settings.OnceDurationSeconds) : null;
                    if (c.Origin != null) c.Origin.Advice ??= _ai.Find(c.Origin.FlowKey);
                    AddCrest(c);
                }
                break;
            case JogressProtocol.Client.RemoveCrest:
                if (msg.As<Guid>() is var rid && rid != Guid.Empty)
                {
                    var origin = _crests.Find(rid)?.Origin;
                    if (_crests.Remove(rid))
                    {
                        RememberOrigin(rid, origin);
                        _war.RemoveCrest(rid);
                    }
                }
                break;
            case JogressProtocol.Client.RemoveCrests:
                if (msg.As<List<Guid>>() is { Count: > 0 } rids)
                {
                    var origins = rids.Take(5000).Select(id => (id, _crests.Find(id)?.Origin)).ToList();
                    foreach (var id in _crests.RemoveMany(rids.Take(5000)))
                    {
                        RememberOrigin(id, origins.FirstOrDefault(o => o.id == id).Origin);
                        _war.RemoveCrest(id);
                    }
                }
                break;
            case JogressProtocol.Client.RestoreCrests:
                if (msg.As<List<Crest>>() is { Count: > 0 } restored)
                    foreach (var rc in restored.Take(5000))
                    {
                        if (rc.Id == Guid.Empty || rc.IsBaseline || _crests.Find(rc.Id) != null || rc.IsExpired(DateTime.Now)) continue;
                        lock (_removedOrigins)
                            if (rc.Origin == null && _removedOrigins.Remove(rc.Id, out var kept)) rc.Origin = kept;
                        AddCrest(rc);
                    }
                break;
            case JogressProtocol.Client.ToggleCrest:
                if (msg.As<CrestToggle>() is { } t && _crests.SetEnabled(t.Id, t.Enabled) is { } toggled)
                {
                    if (t.Enabled) _war.AddCrest(toggled, Resolve);
                    else _war.RemoveCrest(toggled.Id);
                }
                break;
            case JogressProtocol.Client.SetMode:
                if (msg.As<ModeRequest>() is { } m)
                {
                    var error = SetMode(m.Mode);
                    if (error != null) await reply(JogressProtocol.Server.Error, error);
                }
                break;
            case JogressProtocol.Client.ConfirmEnforce:
                if (_digiEgg.Confirm() && _war.Armed)
                {
                    _settings.Mode = OperatingMode.Enforce;
                    _settings.Save();
                    _lastRevert = null;
                }
                _statusDirty = true;
                break;
            case JogressProtocol.Client.SetSettings:
                if (msg.As<SettingsUpdate>() is { } u)
                {
                    _settings.Apply(u);
                    _settings.Save();
                    ApplyAnalyzerSettings();
                    _alterS.ChangesAllowed = _managedAgents.Length == 0 || _settings.AllowAlterSOnManagedDevice;
                    ApplyRecorder();
                    _alterSDirty = true;
                    _statusDirty = true;
                    UpdateHoldConfig();
                    _jogress.Broadcast(JogressProtocol.Server.Settings, _settings.ToView());
                }
                break;
            case JogressProtocol.Client.UpdateIntelDb:
                _ = Task.Run(async () =>
                {
                    _statusDirty = true;
                    await _analyzer.UpdateGeoAsync(CancellationToken.None);
                    _statusDirty = true;
                });
                break;
            case JogressProtocol.Client.LookupIntel:
                if (msg.As<string>() is { } ip && IPAddress.TryParse(ip, out var addr))
                    await reply(JogressProtocol.Server.Intel, await _analyzer.FullAsync(HostPattern.Normalize(addr)));
                break;
            case JogressProtocol.Client.TrustAlert:
                if (msg.As<string>() is { } trustKey)
                {
                    var trusted = _inbound.Get(trustKey);
                    _settings.TrustedAlerts[trustKey] = trusted == null ? trustKey : trusted.ByOwner ? $"{trusted.Org ?? "?"} (AS{trusted.Asn})" : $"{trusted.RemoteAddress}{(trusted.Org == null ? "" : " · " + trusted.Org)}";
                    _settings.Save();
                    _inbound.Trust(trustKey);
                    _alertsDirty = true;
                    _jogress.Broadcast(JogressProtocol.Server.Settings, _settings.ToView());
                }
                break;
            case JogressProtocol.Client.UntrustAlert:
                if (msg.As<string>() is { } untrustKey && _settings.TrustedAlerts.Remove(untrustKey))
                {
                    _settings.Save();
                    _inbound.SetTrusted(_settings.TrustedAlerts.Keys);
                    _jogress.Broadcast(JogressProtocol.Server.Settings, _settings.ToView());
                }
                break;
            case JogressProtocol.Client.AnalyzeAi:
                if (msg.As<AiAnalyzeRequest>() is { } ask)
                {
                    var flow = ask.PendingKey is { } pk ? _pending.Get(pk) : null;
                    _ai.Request(ask.Key, flow, flow == null ? ask.Event : null, ask.Language, false);
                }
                break;
            case JogressProtocol.Client.LookupPayload:
                if (msg.As<PayloadRequest>() is { } lookup)
                    await reply(JogressProtocol.Server.Payload, _recorder.Lookup(lookup, lookup.Around ?? DateTime.Now));
                break;
            case JogressProtocol.Client.CapturePayload:
                if (msg.As<PayloadRequest>() is { } payloadRequest)
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            var result = await _probe.CaptureAsync(payloadRequest, partial => reply(JogressProtocol.Server.Payload, partial), CancellationToken.None);
                            await reply(JogressProtocol.Server.Payload, result);
                        }
                        catch (Exception ex)
                        {
                            await reply(JogressProtocol.Server.Payload, new PayloadResult { RequestId = payloadRequest.RequestId, Error = ex.Message });
                        }
                    });
                break;
            case JogressProtocol.Client.CreateCorporateCrests:
                CreateCorporateCrests();
                break;
            case JogressProtocol.Client.DismissAlert:
                if (msg.As<string>() is { } alertKey && _inbound.Dismiss(alertKey)) _alertsDirty = true;
                break;
            case JogressProtocol.Client.BlockAlert:
                if (msg.As<AlertAction>() is { } action) BlockAlert(action);
                break;
            case JogressProtocol.Client.RotateIpv6:
                if (_alterS.RotateIpv6Now() is { } rotateError) await reply(JogressProtocol.Server.Error, "alter-s: " + rotateError);
                break;
            case JogressProtocol.Client.SetIpv6Lifetime:
                if (msg.As<AlterSLifetime>() is { } lifetimeReq && _alterS.SetPreferredLifetime(lifetimeReq.PreferredMinutes) is { } lifeError)
                    await reply(JogressProtocol.Server.Error, "alter-s: " + lifeError);
                break;
            case JogressProtocol.Client.RotateVpn:
                if (_alterS.RotateVpn() is { } vpnError) await reply(JogressProtocol.Server.Error, "alter-s: " + vpnError);
                else
                {
                    _settings.ActiveVpnProfile = _alterS.ActiveProfile;
                    _settings.Save();
                }
                break;
            case JogressProtocol.Client.SetVpnConfig:
                if (msg.As<AlterSVpnConfig>() is { } vpn)
                {
                    _settings.VpnAutoRotate = vpn.AutoRotate;
                    _settings.VpnIntervalMinutes = Math.Clamp(vpn.IntervalMinutes, 5, 24 * 60);
                    _settings.Save();
                    _alterS.ConfigureVpn(_settings.VpnAutoRotate, _settings.VpnIntervalMinutes, _alterS.ActiveProfile);
                }
                break;
            case JogressProtocol.Client.CheckPublicIp:
                _ = _alterS.CheckPublicIpAsync(CancellationToken.None);
                break;
            case JogressProtocol.Client.RefreshAlterS:
                _alterSDirty = true;
                break;
            case JogressProtocol.Client.GetCrestDetails:
                if (msg.As<Guid>() is var detailId && detailId != Guid.Empty)
                {
                    var found = _crests.Find(detailId);
                    await reply(JogressProtocol.Server.CrestDetails, new CrestDetails { CrestId = detailId, Found = found != null, Origin = found?.Origin, Activity = _activity.ForCrest(detailId) });
                }
                break;
            case JogressProtocol.Client.GetBlockHistory:
                await reply(JogressProtocol.Server.BlockHistory, _activity.Blocked());
                break;
            case JogressProtocol.Client.StopService:
                if (!WindowsServiceHelpers.IsWindowsService())
                {
                    log.LogInformation("Stop requested by Digivice");
                    lifetime.StopApplication();
                }
                break;
            case JogressProtocol.Client.ResetStats:
                _stats.Reset();
                _jogress.Broadcast(JogressProtocol.Server.Stats, BuildStats());
                break;
        }
    }

    private void Decide(DecideRequest d)
    {
        var p = _pending.Get(d.PendingKey);
        if (p == null || d.Action == Verdict.Unknown) return;
        var crest = CrestFactory.FromPending(p, d, _settings.OnceDurationSeconds);
        if (crest.Origin != null) crest.Origin.Advice = _ai.Find(p.Key);
        if (d.CrestId is { } wanted && wanted != Guid.Empty && _crests.Find(wanted) == null) crest.Id = wanted;
        AddCrest(crest);
        if (_pending.Remove(d.PendingKey, out var held)) Release(held, crest.Action == Verdict.Allow);
        _pendingDirty = true;
    }

    private void AddCrest(Crest c)
    {
        _crests.Add(c);
        try { _war.AddCrest(c, Resolve); }
        catch (Exception ex) { log.LogError(ex, "Failed to enforce crest {Id}", c.Id); }
        var now = DateTime.Now;
        var removed = _pending.RemoveWhere(p => IPAddress.TryParse(p.RemoteAddress, out var ip)
            && CrestBook.IsMatch(c, now, p.Direction, p.Transport, CrestBook.NormalizeApp(p.AppPath), ip, p.RemotePort, p.LocalPort, _sensor.Dns.NamesFor(ip), p.Intel?.Asn));
        foreach (var (_, held) in removed) Release(held, c.Action == Verdict.Allow);
        if (removed.Count > 0) _pendingDirty = true;
    }

    private void RememberOrigin(Guid id, CrestOrigin? origin)
    {
        if (origin == null) return;
        lock (_removedOrigins)
        {
            _removedOrigins[id] = origin;
            if (_removedOrigins.Count > 200) _removedOrigins.Remove(_removedOrigins.Keys.First());
        }
    }

    private void CreateCorporateCrests()
    {
        _corporate = ManagedDeviceGuard.Executables();
        var existing = _crests.UserCrests();
        foreach (var agent in _corporate)
        {
            if (agent.Executable == null) continue;
            var app = CrestBook.NormalizeApp(agent.Executable);
            foreach (var direction in new[] { Direction.Outbound, Direction.Inbound })
            {
                if (existing.Any(c => c.Action == Verdict.Allow && c.Direction == direction && c.Host == null && c.Port == null
                    && string.Equals(c.AppPath, app, StringComparison.OrdinalIgnoreCase))) continue;
                AddCrest(new Crest
                {
                    Name = "Corporate · " + agent.Label, Action = Verdict.Allow, Direction = direction, AppPath = app, Source = CrestSource.Corporate,
                    Origin = new CrestOrigin { AppName = Path.GetFileName(app), AppPath = app, Direction = direction, Note = $"{agent.Label} ({agent.Service})" }
                });
            }
        }
        _statusDirty = true;
    }

    private void BlockAlert(AlertAction action)
    {
        var alert = _inbound.Get(action.Key);
        if (alert == null) return;
        string[] targets = action.BlockOwner && alert.Asn is { } asn ? [$"AS{asn}"] : alert.ByOwner ? alert.Addresses : [alert.RemoteAddress];
        var label = alert.Org ?? alert.RemoteAddress;
        foreach (var host in targets)
            foreach (var direction in new[] { Direction.Inbound, Direction.Outbound })
            {
                var crest = new Crest
                {
                    Name = label, Action = Verdict.Deny, Direction = direction, Host = host, Source = CrestSource.Alert,
                    Origin = new CrestOrigin
                    {
                        Direction = Direction.Inbound, RemoteAddress = alert.RemoteAddress, LocalPort = alert.Ports.FirstOrDefault(), Attempts = alert.Attempts, Note = alert.Reason,
                        AppName = alert.Apps.FirstOrDefault(), Fqdn = alert.Names.FirstOrDefault() ?? alert.ReverseDns,
                        Intel = new IpIntel { Address = alert.RemoteAddress, Category = AddressCategory.Public, CountryCode = alert.CountryCode, Asn = alert.Asn, AsnOrg = alert.Org, AbuseScore = alert.AbuseScore, ReverseDns = alert.ReverseDns, Names = alert.Names }
                    }
                };
                AddCrest(crest);
                if (HostPattern.TryParseAsn(host, out _) && _war.Armed)
                    foreach (var a in alert.Addresses)
                        if (IPAddress.TryParse(a, out var ip)) BindForAsn(ip, [crest]);
            }
        _inbound.Dismiss(action.Key);
        _alertsDirty = true;
    }

    private string? SetMode(OperatingMode mode)
    {
        if (mode == OperatingMode.Enforce)
        {
            if (!_wfpReady) return "wfp-unavailable";
            if (!EnforceAllowed) return "managed-device";
            if (_war.Armed) return null;
            try
            {
                ArmWithHold();
                _digiEgg.Arm(_settings.DigiEggTimeoutSeconds, () => Revert("digiegg-timeout"));
                _lastRevert = null;
                _statusDirty = true;
                log.LogWarning("Enforce armed (hold: {Hold}), waiting confirmation for {Seconds}s", _war.HoldArmed, _settings.DigiEggTimeoutSeconds);
                return null;
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Arm failed");
                SafeDisarm();
                _statusDirty = true;
                return "arm-failed: " + ex.Message;
            }
        }
        _digiEgg.Confirm();
        SafeDisarm();
        _settings.Mode = OperatingMode.Monitor;
        _settings.Save();
        _statusDirty = true;
        return null;
    }

    private void Revert(string reason)
    {
        log.LogWarning("DigiEgg revert: {Reason}", reason);
        SafeDisarm();
        _settings.Mode = OperatingMode.Monitor;
        _settings.Save();
        _lastRevert = reason;
        _statusDirty = true;
    }

    private void SafeDisarm()
    {
        Release(_pending.TakeAllHeld(), true);
        _pendingDirty = true;
        try { _war.Disarm(); }
        catch (Exception ex)
        {
            log.LogError(ex, "Disarm failed, trying emergency reset");
            try { WarGreymonEngine.EmergencyReset(); } catch (Exception ex2) { log.LogCritical(ex2, "Emergency reset failed"); }
        }
        _cocytus.Stop();
        EnsureWatching();
    }

    private void ApplyAnalyzerSettings()
    {
        _analyzer.ReverseDnsEnabled = _settings.ReverseDnsEnabled;
        _analyzer.ReputationEnabled = _settings.ReputationEnabled;
        _analyzer.ApiKey = _settings.AbuseIpDbKey;
    }

    public override async Task StopAsync(CancellationToken ct)
    {
        var unconfirmed = _digiEgg.Armed;
        _digiEgg.Dispose();
        if (unconfirmed) Revert("service-stop");
        await _jogress.DisposeAsync();
        _sensor.Dispose();
        await base.StopAsync(ct);
        _cocytus.Dispose();
        _recorder.Dispose();
        _ai?.Dispose();
        _alterS?.Dispose();
        _war.Dispose();
        _http.Dispose();
        _analyzer?.Dispose();
    }
}
