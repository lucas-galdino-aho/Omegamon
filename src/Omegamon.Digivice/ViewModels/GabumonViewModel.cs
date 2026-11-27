using System.Collections.ObjectModel;
using System.Net;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public enum OverlayMode { Off, Held, AllNew, Suspicious }

public sealed record ScopeChoice(CrestScope Scope, string? Host, string Label);

public sealed partial class GabumonViewModel : ObservableObject
{
    private readonly DigiviceLink _link;
    private readonly Func<int> _holdSeconds;
    private readonly HashSet<string> _snoozed = [];
    private readonly DateTime _since = DateTime.Now;
    private readonly DispatcherTimer _clock;
    private List<PendingFlow> _last = [];

    public ObservableCollection<PendingFlow> Queue { get; } = [];
    public AdviceViewModel? Advice { get; set; }
    public ObservableCollection<ScopeChoice> ScopeChoices { get; } = [];
    public ObservableCollection<AlertRow> AlertQueue { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAlert), nameof(HasAnything))]
    [NotifyCanExecuteChangedFor(nameof(AlertIgnoreCommand), nameof(AlertBlockAddressCommand), nameof(AlertBlockOwnerCommand), nameof(AlertTrustCommand), nameof(AlertDetailsCommand))]
    private AlertRow? _currentAlert;

    public bool HasAlert => CurrentAlert != null && Mode != OverlayMode.Off;
    public bool HasAnything => HasCurrent || HasAlert;

    public List<OptionItem<CrestDuration>> DurationOptions { get; } = Options.Build(
        (CrestDuration.Permanent, "Duration.Permanent"),
        (CrestDuration.Once, "Duration.Once"));

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasCurrent), nameof(HasAnything), nameof(PositionText), nameof(IsHeld), nameof(StateText), nameof(Destination), nameof(Details), nameof(SuspicionText), nameof(IsSuspicious))]
    [NotifyCanExecuteChangedFor(nameof(AllowCommand), nameof(DenyCommand), nameof(LaterCommand), nameof(NextCommand), nameof(PreviousCommand), nameof(ShowDetailsCommand))]
    private PendingFlow? _current;

    [ObservableProperty] private ScopeChoice? _scope;
    [ObservableProperty] private OptionItem<CrestDuration> _duration;
    [ObservableProperty] private OverlayMode _mode;
    [ObservableProperty] private string _countdownText = "";
    [ObservableProperty] private double _countdownFraction;

    public event Action? OpenMainRequested;
    public event Action<string>? DetailsRequested;
    public event Action<string>? AlertDetailsRequested;

    public GabumonViewModel(DigiviceLink link, OverlayMode mode, Func<int> holdSeconds)
    {
        _link = link;
        _mode = mode;
        _holdSeconds = holdSeconds;
        _duration = DurationOptions[0];
        _clock = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        _clock.Tick += (_, _) => Tick();
        _clock.Start();
        UiResources.LanguageChanged += () =>
        {
            BuildScopes();
            OnPropertyChanged(string.Empty);
        };
    }

    public bool HasCurrent => Current != null;
    public bool IsHeld => Current is { HeldCount: > 0 };
    public string PositionText => Current == null ? "" : $"{Queue.IndexOf(Current) + 1}/{Queue.Count}";
    public string Destination => Current == null ? "" : Current.Fqdn ?? Current.RemoteAddress;

    public string Details
    {
        get
        {
            if (Current == null) return "";
            var parts = new List<string> { $"{Current.RemoteAddress}:{Current.RemotePort} {Current.Transport.ToString().ToUpperInvariant()}" };
            if (Current.Intel?.CountryCode is { } cc) parts.Add(cc);
            if (Current.Intel?.AsnOrg is { } org) parts.Add(org);
            else if (Current.Intel != null) parts.Add(UiResources.T("Category." + Current.Intel.Category));
            return string.Join(" · ", parts);
        }
    }

    public bool IsSuspicious => Current?.IsSuspicious == true;
    public string SuspicionText => Current?.Suspicion is { Count: > 0 } s ? string.Join(" · ", s.Select(r => UiResources.T("Suspicion." + r))) : "";

    public string StateText => Current == null ? "" :
        UiResources.F(IsHeld ? "Gabumon.HeldState" : Current.Blocked ? "Gabumon.BlockedState" : "Gabumon.ObservedState", Current.Hits);

    partial void OnModeChanged(OverlayMode value)
    {
        Update(_last);
        OnPropertyChanged(nameof(HasAlert));
        OnPropertyChanged(nameof(HasAnything));
    }

    public void UpdateAlerts(IEnumerable<AlertRow> alerts)
    {
        var keep = CurrentAlert?.Model.Key;
        AlertQueue.Clear();
        foreach (var a in alerts) AlertQueue.Add(a);
        CurrentAlert = AlertQueue.FirstOrDefault(a => a.Model.Key == keep) ?? AlertQueue.FirstOrDefault();
        OnPropertyChanged(nameof(HasAlert));
        OnPropertyChanged(nameof(HasAnything));
    }

    private bool HasAlertNow() => CurrentAlert != null;

    [RelayCommand(CanExecute = nameof(HasAlertNow))]
    private Task AlertIgnore() => AlertSend(JogressProtocol.Client.DismissAlert, CurrentAlert!.Model.Key);

    [RelayCommand(CanExecute = nameof(HasAlertNow))]
    private Task AlertTrust() => AlertSend(JogressProtocol.Client.TrustAlert, CurrentAlert!.Model.Key);

    [RelayCommand(CanExecute = nameof(HasAlertNow))]
    private void AlertDetails() => AlertDetailsRequested?.Invoke(CurrentAlert!.Model.Key);

    [RelayCommand(CanExecute = nameof(HasAlertNow))]
    private Task AlertBlockAddress() => AlertSend(JogressProtocol.Client.BlockAlert, new AlertAction { Key = CurrentAlert!.Model.Key, BlockOwner = false });

    [RelayCommand(CanExecute = nameof(HasAlertNow))]
    private Task AlertBlockOwner() => AlertSend(JogressProtocol.Client.BlockAlert, new AlertAction { Key = CurrentAlert!.Model.Key, BlockOwner = true });

    private Task AlertSend(string type, object payload)
    {
        var current = CurrentAlert!;
        AlertQueue.Remove(current);
        CurrentAlert = AlertQueue.FirstOrDefault();
        OnPropertyChanged(nameof(HasAlert));
        OnPropertyChanged(nameof(HasAnything));
        return _link.Send(type, payload);
    }

    partial void OnCurrentChanged(PendingFlow? oldValue, PendingFlow? newValue)
    {
        if (newValue?.Key == oldValue?.Key) return;
        BuildScopes();
        Advice?.Target(newValue?.Key, newValue, null);
    }

    public void Update(List<PendingFlow> pending)
    {
        _last = pending;
        var keep = Current?.Key;
        _snoozed.IntersectWith(pending.Select(p => p.Key));
        var visible = pending.Where(Accept).OrderBy(p => p.HeldCount > 0 ? 0 : 1).ThenBy(p => p.FirstSeen).ToList();
        Queue.Clear();
        foreach (var p in visible) Queue.Add(p);
        Current = Queue.FirstOrDefault(p => p.Key == keep) ?? Queue.FirstOrDefault();
        OnPropertyChanged(nameof(PositionText));
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(Details));
        OnPropertyChanged(nameof(SuspicionText));
        OnPropertyChanged(nameof(IsSuspicious));
        Tick();
    }

    private void BuildScopes()
    {
        var keep = Scope;
        ScopeChoices.Clear();
        var p = Current;
        if (p == null)
        {
            Scope = null;
            return;
        }
        var host = p.Fqdn ?? p.RemoteAddress;
        var port = p.Direction == Direction.Outbound ? p.RemotePort : p.LocalPort;
        ScopeChoices.Add(new ScopeChoice(CrestScope.AppDestination, host, "→ " + host));
        if (p.Fqdn != null && !IPAddress.TryParse(p.Fqdn, out _))
        {
            var wildcard = HostPattern.SuggestWildcard(p.Fqdn);
            if (!wildcard.Equals(p.Fqdn, StringComparison.OrdinalIgnoreCase)) ScopeChoices.Add(new ScopeChoice(CrestScope.AppDestination, wildcard, "→ " + wildcard));
        }
        ScopeChoices.Add(new ScopeChoice(CrestScope.AppDestinationPort, host, $"→ {host}:{port}"));
        if (p.Intel?.Asn is { } asn)
            ScopeChoices.Add(new ScopeChoice(CrestScope.AppDestination, $"AS{asn}", $"→ {p.Intel.AsnOrg ?? "?"} (AS{asn})"));
        ScopeChoices.Add(new ScopeChoice(CrestScope.App, null, "→ " + UiResources.T("Gabumon.AnyDestination")));
        Scope = ScopeChoices.FirstOrDefault(c => keep != null && c.Scope == keep.Scope && c.Host == keep.Host) ?? ScopeChoices[0];
    }

    private bool Accept(PendingFlow p)
    {
        if (_snoozed.Contains(p.Key)) return false;
        return Mode switch
        {
            OverlayMode.Held => p.HeldCount > 0,
            OverlayMode.AllNew => p.HeldCount > 0 || p.FirstSeen >= _since,
            OverlayMode.Suspicious => p.IsSuspicious,
            _ => false
        };
    }

    private void Tick()
    {
        if (Current?.HoldDeadline is not { } deadline)
        {
            CountdownText = "";
            CountdownFraction = 0;
            return;
        }
        var left = Math.Max(0, (deadline - DateTime.Now).TotalSeconds);
        CountdownText = $"{Math.Ceiling(left):0}s";
        CountdownFraction = Math.Clamp(left / Math.Max(1, _holdSeconds()), 0, 1);
    }

    private bool CanAct() => Current != null;
    private bool CanMove() => Queue.Count > 1;

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task Allow() => Send(Verdict.Allow);

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task Deny() => Send(Verdict.Deny);

    [RelayCommand(CanExecute = nameof(CanAct))]
    private void Later()
    {
        _snoozed.Add(Current!.Key);
        Update(_last);
    }

    [RelayCommand(CanExecute = nameof(CanMove))]
    private void Next() => Move(1);

    [RelayCommand(CanExecute = nameof(CanMove))]
    private void Previous() => Move(-1);

    [RelayCommand]
    private void OpenMain() => OpenMainRequested?.Invoke();

    [RelayCommand(CanExecute = nameof(CanAct))]
    private void ShowDetails() => DetailsRequested?.Invoke(Current!.Key);

    private void Move(int delta)
    {
        if (Current == null || Queue.Count == 0) return;
        var i = (Queue.IndexOf(Current) + delta + Queue.Count) % Queue.Count;
        Current = Queue[i];
        OnPropertyChanged(nameof(PositionText));
        Tick();
    }

    private Task Send(Verdict action)
    {
        var p = Current!;
        var choice = Scope ?? new ScopeChoice(CrestScope.AppDestination, null, "");
        var request = new DecideRequest
        {
            PendingKey = p.Key,
            Action = action,
            Scope = choice.Scope,
            Host = choice.Host,
            Duration = Duration.Value,
            Source = CrestSource.Gabumon
        };
        _snoozed.Add(p.Key);
        Update(_last);
        return _link.Send(JogressProtocol.Client.Decide, request);
    }
}
