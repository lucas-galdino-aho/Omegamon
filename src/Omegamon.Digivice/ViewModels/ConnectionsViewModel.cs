using System.ComponentModel;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed partial class ConnectionsViewModel : GroupedList
{
    private const int MaxRows = 3000;
    private const int ChunkSize = 8;
    private const int ResetThreshold = 240;
    private const double BaseInterval = 900;
    private readonly DigiviceLink _link;
    private readonly List<ConnectionEvent> _incoming = [];
    private readonly Func<int> _onceSeconds;
    private readonly Action<string, Func<Task>?> _toast;
    private readonly DispatcherTimer _flushTimer;
    private bool _flushing;
    private bool _viewActive;

    public BulkObservableCollection<ConnectionEvent> Rows { get; } = [];
    public override ICollectionView View { get; }
    public DecisionViewModel Decision { get; } = new();
    public PayloadViewModel Payload { get; }
    public AdviceViewModel? Advice { get; set; }

    public List<OptionItem<Verdict?>> VerdictOptions { get; } = Options.Build<Verdict?>(
        (null, "Filter.AllVerdicts"), (Verdict.Allow, "Verdict.Allow"), (Verdict.Deny, "Verdict.Deny"), (Verdict.Unknown, "Verdict.Unknown"));

    public List<OptionItem<Direction?>> DirectionOptions { get; } = Options.Build<Direction?>(
        (null, "Filter.AllDirections"), (Direction.Outbound, "Direction.Outbound"), (Direction.Inbound, "Direction.Inbound"));

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private OptionItem<Verdict?> _verdictFilter;
    [ObservableProperty] private OptionItem<Direction?> _directionFilter;
    [ObservableProperty] private bool _suspiciousOnly;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PauseLabel), nameof(IsHolding))]
    private bool _paused;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHolding))]
    private bool _scrolledAway;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHolding))]
    private bool _pointerOver;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    [NotifyCanExecuteChangedFor(nameof(AllowCommand), nameof(DenyCommand))]
    private ConnectionEvent? _selected;

    [ObservableProperty] private IpIntel? _selectedIntel;
    [ObservableProperty] private int _bufferedCount;

    public event Action? ScrollToTopRequested;

    public ConnectionsViewModel(DigiviceLink link, Func<int> onceSeconds, Action<string, Func<Task>?> toast, ConnectionGrouping grouping = ConnectionGrouping.None)
        : base(ConnectionGrouping.None, ConnectionGrouping.App, ConnectionGrouping.Destination, ConnectionGrouping.Address, ConnectionGrouping.Owner,
            ConnectionGrouping.Country, ConnectionGrouping.Port, ConnectionGrouping.Verdict, ConnectionGrouping.Direction)
    {
        _link = link;
        _onceSeconds = onceSeconds;
        _toast = toast;
        Payload = new PayloadViewModel(link);
        _verdictFilter = VerdictOptions[0];
        _directionFilter = DirectionOptions[0];
        View = CollectionViewSource.GetDefaultView(Rows);
        View.Filter = Accept;
        SetGrouping(grouping);
        _flushTimer = new DispatcherTimer(DispatcherPriority.Background) { Interval = TimeSpan.FromMilliseconds(BaseInterval) };
        _flushTimer.Tick += (_, _) => _ = Flush();
        _flushTimer.Start();
        _link.IntelReceived += i =>
        {
            if (Selected != null && i.Address == Selected.RemoteAddress) SelectedIntel = i;
        };
        UiResources.LanguageChanged += () =>
        {
            OnPropertyChanged(nameof(PauseLabel));
            if (IsGrouped) View.Refresh();
        };
    }

    protected override Verdict? VerdictOf(object item) => (item as ConnectionEvent)?.Verdict;

    public bool HasSelection => Selected != null;
    public string PauseLabel => UiResources.T(Paused ? "Conn.Resume" : "Conn.Pause");
    public bool IsHolding => Paused || ScrolledAway || PointerOver;

    public bool ViewActive
    {
        get => _viewActive;
        set
        {
            if (_viewActive == value) return;
            _viewActive = value;
            if (value) _ = Flush();
        }
    }

    private bool Live => _viewActive && !Paused && !ScrolledAway && !PointerOver && Application.Current?.MainWindow?.WindowState != WindowState.Minimized;

    public void Load(IEnumerable<ConnectionEvent> recent)
    {
        _incoming.Clear();
        BufferedCount = 0;
        Rows.ReplaceAll(recent.Reverse().Take(MaxRows));
        RefreshStats();
    }

    public void Add(List<ConnectionEvent> batch)
    {
        _incoming.AddRange(batch);
        if (_incoming.Count > MaxRows) _incoming.RemoveRange(0, _incoming.Count - MaxRows);
    }

    public async Task Flush()
    {
        if (_incoming.Count == 0)
        {
            if (BufferedCount != 0) BufferedCount = 0;
            return;
        }
        if (_flushing) return;
        if (!Live)
        {
            if (IsHolding) BufferedCount = _incoming.Count;
            return;
        }
        _flushing = true;
        try
        {
            if (_incoming.Count >= ResetThreshold)
            {
                var batch = _incoming.ToList();
                _incoming.Clear();
                var selected = Selected;
                var started = System.Diagnostics.Stopwatch.GetTimestamp();
                Rows.ReplaceAll(Enumerable.Reverse(batch).Concat(Rows).Take(MaxRows).ToList());
                if (selected != null && Rows.Contains(selected)) Selected = selected;
                await Dispatcher.Yield(DispatcherPriority.Background);
                var cost = System.Diagnostics.Stopwatch.GetElapsedTime(started);
                _flushTimer.Interval = TimeSpan.FromMilliseconds(Math.Clamp(cost.TotalMilliseconds * 10, BaseInterval, 3000));
            }
            else
            {
                _flushTimer.Interval = TimeSpan.FromMilliseconds(BaseInterval);
                while (_incoming.Count > 0 && Live)
                {
                    var n = Math.Min(ChunkSize, _incoming.Count);
                    for (var i = 0; i < n; i++) Rows.Insert(0, _incoming[i]);
                    _incoming.RemoveRange(0, n);
                    while (Rows.Count > MaxRows) Rows.RemoveAt(Rows.Count - 1);
                    if (_incoming.Count > 0) await Dispatcher.Yield(DispatcherPriority.Background);
                }
            }
            BufferedCount = _incoming.Count;
            RefreshStats();
        }
        finally
        {
            _flushing = false;
        }
    }

    private bool Accept(object o)
    {
        if (o is not ConnectionEvent e) return false;
        if (VerdictFilter.Value is { } v && e.Verdict != v) return false;
        if (DirectionFilter.Value is { } d && e.Direction != d) return false;
        if (SuspiciousOnly && e.Suspicion is not { Count: > 0 }) return false;
        if (string.IsNullOrWhiteSpace(Search)) return true;
        var q = Search.Trim();
        return Contains(e.AppName, q) || Contains(e.AppPath, q) || Contains(e.RemoteAddress, q) || Contains(e.Fqdn, q)
            || Contains(e.Intel?.CountryCode, q) || Contains(e.Intel?.AsnOrg, q) || e.RemotePort.ToString() == q || e.ProcessId?.ToString() == q;
    }

    private static bool Contains(string? s, string q) => s != null && s.Contains(q, StringComparison.OrdinalIgnoreCase);

    private void Refilter()
    {
        View.Refresh();
        RefreshStats();
    }

    partial void OnSearchChanged(string value) => Refilter();
    partial void OnVerdictFilterChanged(OptionItem<Verdict?> value) => Refilter();
    partial void OnDirectionFilterChanged(OptionItem<Direction?> value) => Refilter();
    partial void OnSuspiciousOnlyChanged(bool value) => Refilter();
    partial void OnPausedChanged(bool value) => _ = Flush();
    partial void OnScrolledAwayChanged(bool value) => _ = Flush();
    partial void OnPointerOverChanged(bool value) => _ = Flush();

    partial void OnSelectedChanged(ConnectionEvent? value)
    {
        SelectedIntel = value?.Intel;
        Advice?.Target(value?.FlowKey, null, value);
        Payload.Target(value?.RemoteAddress, value?.RemotePort ?? 0, value?.LocalPort ?? 0, value?.Transport ?? Transport.Any, value?.Timestamp);
        if (value == null) return;
        Decision.Prepare(value.Fqdn, value.RemoteAddress);
        _ = _link.Send(JogressProtocol.Client.LookupIntel, value.RemoteAddress);
    }

    [RelayCommand]
    private void TogglePause() => Paused = !Paused;

    [RelayCommand]
    private void JumpToTop()
    {
        ScrollToTopRequested?.Invoke();
        ScrolledAway = false;
        PointerOver = false;
        Paused = false;
    }

    [RelayCommand]
    private void Clear()
    {
        Rows.Clear();
        _incoming.Clear();
        BufferedCount = 0;
        RefreshStats();
    }
    private bool CanDecide() => Selected != null;

    [RelayCommand(CanExecute = nameof(CanDecide))]
    private Task Allow() => Decide(Verdict.Allow);

    [RelayCommand(CanExecute = nameof(CanDecide))]
    private Task Deny() => Decide(Verdict.Deny);

    private async Task Decide(Verdict action)
    {
        var e = Selected!;
        var crest = CrestFactory.FromEvent(e, action, Decision.Scope.Value, Decision.Duration.Value, Decision.HostEnabled ? Decision.Host : null, _onceSeconds());
        await _link.Send(JogressProtocol.Client.AddCrest, crest);
        var now = DateTime.Now;
        var touched = 0;
        foreach (var row in Rows)
        {
            if (row.CrestId != null || !System.Net.IPAddress.TryParse(row.RemoteAddress, out var ip)) continue;
            string[] names = row.Fqdn == null ? [] : [row.Fqdn];
            if (!CrestBook.IsMatch(crest, now, row.Direction, row.Transport, CrestBook.NormalizeApp(row.AppPath), ip, row.RemotePort, row.LocalPort, names, row.Intel?.Asn)) continue;
            row.MarkDecided(crest.Action, crest.Id, crest.Name);
            touched++;
        }
        if (touched > 0)
        {
            if (Grouping.Value == ConnectionGrouping.Verdict || VerdictFilter.Value != null) View.Refresh();
            RefreshStats();
        }
        var id = crest.Id;
        _toast(UiResources.F("Toast.Created", UiResources.T(action == Verdict.Allow ? "Verdict.Allow" : "Verdict.Deny"), e.AppName, crest.Host ?? UiResources.T("Crest.AnyHost")),
            () => _link.Send(JogressProtocol.Client.RemoveCrest, id));
    }
}
