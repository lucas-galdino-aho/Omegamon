using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private SettingsView? _serverSettings;
    private readonly DispatcherTimer _toastTimer = new() { Interval = TimeSpan.FromSeconds(6) };
    private Func<Task>? _toastUndo;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasToast))]
    private string? _toast;

    [ObservableProperty] private bool _toastCanUndo;

    public bool HasToast => !string.IsNullOrEmpty(Toast);

    public void ShowToast(string text, Func<Task>? undo = null)
    {
        Toast = text;
        _toastUndo = undo;
        ToastCanUndo = undo != null;
        _toastTimer.Stop();
        _toastTimer.Start();
    }

    [RelayCommand]
    private async Task UndoToast()
    {
        var undo = _toastUndo;
        HideToast();
        if (undo != null)
        {
            await undo();
            ShowToast(UiResources.T("Toast.Undone"));
        }
    }

    [RelayCommand]
    private void HideToast()
    {
        _toastTimer.Stop();
        Toast = null;
        _toastUndo = null;
        ToastCanUndo = false;
    }

    public DigiviceLink Link { get; }
    public UiPrefs Prefs { get; }
    public DashboardViewModel Dashboard { get; }
    public ConnectionsViewModel Connections { get; }
    public PendingViewModel Pending { get; }
    public CrestsViewModel Crests { get; }
    public BlocksViewModel Blocks { get; }
    public SettingsViewModel Settings { get; }
    public GabumonViewModel Gabumon { get; }
    public AlertsViewModel Alerts { get; }
    public AlterSViewModel AlterS { get; }
    public ServiceLauncher Launcher { get; }
    public int HoldSeconds => _serverSettings?.HoldTimeoutSeconds ?? 30;

    [ObservableProperty] private object _currentPage;
    [ObservableProperty] private string _currentKey = "dashboard";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ConnectionText))]
    private bool _connected;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEnforce), nameof(ModeText), nameof(DigiEggArmed), nameof(DigiEggText))]
    private ServiceStatus? _status;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ScaleText))]
    private double _scale;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBanner))]
    private string? _banner;

    public MainViewModel(DigiviceLink link, UiPrefs prefs)
    {
        Link = link;
        Prefs = prefs;
        _scale = prefs.Scale;
        _toastTimer.Tick += (_, _) => HideToast();
        Launcher = new ServiceLauncher(link);
        Launcher.StateChanged += () => OnPropertyChanged(nameof(ConnectionText));
        Dashboard = new DashboardViewModel(link);
        Connections = new ConnectionsViewModel(link, () => _serverSettings?.OnceDurationSeconds ?? 30, ShowToast,
            Enum.TryParse<ConnectionGrouping>(prefs.ConnectionsGroup, out var grouping) ? grouping : ConnectionGrouping.None);
        Connections.GroupingChanged += g =>
        {
            Prefs.ConnectionsGroup = g.ToString();
            Prefs.Save();
        };
        Pending = new PendingViewModel(link, Enum.TryParse<ConnectionGrouping>(prefs.PendingGroup, out var pendingGrouping) ? pendingGrouping : ConnectionGrouping.None) { Toast = ShowToast };
        Pending.GroupingChanged += g =>
        {
            Prefs.PendingGroup = g.ToString();
            Prefs.Save();
        };
        Crests = new CrestsViewModel(link, Enum.TryParse<ConnectionGrouping>(prefs.CrestsGroup, out var crestsGrouping) ? crestsGrouping : ConnectionGrouping.Kind) { Toast = ShowToast };
        Crests.GroupingChanged += g =>
        {
            Prefs.CrestsGroup = g.ToString();
            Prefs.Save();
        };
        Blocks = new BlocksViewModel(link, Enum.TryParse<ConnectionGrouping>(prefs.BlocksGroup, out var blocksGrouping) ? blocksGrouping : ConnectionGrouping.None);
        Blocks.GroupingChanged += g =>
        {
            Prefs.BlocksGroup = g.ToString();
            Prefs.Save();
        };
        Blocks.OpenCrestRequested += id =>
        {
            Navigate("crests");
            Crests.Reveal(id);
        };
        Gabumon = new GabumonViewModel(link, Enum.TryParse<OverlayMode>(prefs.Overlay, out var overlay) ? overlay : OverlayMode.Held, () => HoldSeconds);
        Settings = new SettingsViewModel(link, this);
        Alerts = new AlertsViewModel(link) { Toast = ShowToast };
        Alerts.ShowConnectionsRequested += term =>
        {
            Connections.Search = term;
            Navigate("connections");
        };
        AlterS = new AlterSViewModel(link);
        Connections.Advice = new AdviceViewModel(link, AdviceStore, () => Status?.AiReady == true);
        Pending.Advice = new AdviceViewModel(link, AdviceStore, () => Status?.AiReady == true);
        Gabumon.Advice = new AdviceViewModel(link, AdviceStore, () => Status?.AiReady == true);
        Dashboard.Alerts = Alerts;
        Alerts.Changed += () =>
        {
            Gabumon.UpdateAlerts(Alerts.Items);
            OnPropertyChanged(nameof(AlertBadge));
        };
        _currentPage = Dashboard;
        Pending.CountChanged += () => OnPropertyChanged(nameof(PendingBadge));

        link.ConnectionChanged += c =>
        {
            Connected = c;
            Settings.StatusChanged();
        };
        link.SnapshotReceived += s =>
        {
            ApplyStatus(s.Status);
            _serverSettings = s.Settings;
            Settings.LoadServer(s.Settings);
            Crests.Update(s.Crests);
            Settings.StatusChanged();
            Pending.Update(s.Pending);
            Gabumon.Update(s.Pending);
            Alerts.Update(s.Alerts);
            AlterS.State = s.AlterS;
            Connections.Load(s.Recent);
            Dashboard.Update(s.Stats);
            AdviceStore.Load(s.Advice);
        };
        link.EventsReceived += Connections.Add;
        link.PendingReceived += Pending.Update;
        link.PendingReceived += Gabumon.Update;
        link.AlertsReceived += Alerts.Update;
        link.AlterSReceived += w => AlterS.State = w;
        link.CrestsReceived += Crests.Update;
        link.CrestsReceived += _ => Settings.StatusChanged();
        link.StatsReceived += Dashboard.Update;
        link.StatusReceived += ApplyStatus;
        link.SettingsReceived += s =>
        {
            _serverSettings = s;
            Settings.LoadServer(s);
        };
        link.ErrorReceived += e => Banner = TranslateError(e);
        link.AdviceReceived += AdviceStore.Set;
        UiResources.LanguageChanged += () => OnPropertyChanged(string.Empty);
    }

    public AdviceStore AdviceStore { get; } = new();
    public bool IsEnforce => Status?.Mode == OperatingMode.Enforce;
    public string ModeText => UiResources.T(IsEnforce ? "Mode.Enforce" : "Mode.Monitor");
    public string ConnectionText => Connected ? UiResources.T("Link.Connected") : Launcher.State switch
    {
        LaunchState.StartingWindowsService => UiResources.T("Link.StartingService"),
        LaunchState.StartingLocal => UiResources.T("Link.StartingLocal"),
        LaunchState.NotFound => UiResources.F("Link.NotFound", ServiceLauncher.ServiceExe),
        LaunchState.Failed => UiResources.F("Link.Failed", Launcher.Error, ServiceLauncher.LogPath),
        _ => UiResources.T("Link.Connecting")
    };
    public bool DigiEggArmed => Status?.EnforceArmed == true;
    public string DigiEggText => UiResources.F("DigiEgg.Countdown", Status?.DigiEggSecondsLeft ?? 0);
    public string ScaleText => $"{Scale * 100:0}%";
    public bool HasBanner => !string.IsNullOrEmpty(Banner);
    public string AlertBadge => Alerts.Items.Count == 0 ? "" : Alerts.Items.Count.ToString();
    public string PendingBadge => Pending.Items.Count == 0 ? "" : Pending.Items.Count > 999 ? "999+" : Pending.Items.Count.ToString();

    private void ApplyStatus(ServiceStatus s)
    {
        var previousRevert = Status?.LastRevertReason;
        var aiChanged = Status?.AiReady != s.AiReady;
        Status = s;
        if (aiChanged)
        {
            Connections.Advice?.RefreshReady();
            Pending.Advice?.RefreshReady();
            Gabumon.Advice?.RefreshReady();
        }
        if (s.LastRevertReason != null && s.LastRevertReason != previousRevert) Banner = TranslateError(s.LastRevertReason);
        Settings.StatusChanged();
    }

    private static string TranslateError(string code)
    {
        var head = code.Split(':')[0];
        var detail = code.Length > head.Length ? code[(head.Length + 1)..].Trim() : null;
        var key = "Error." + head;
        var text = UiResources.T(key);
        if (text == key) text = code;
        return detail != null && text != code ? $"{text} ({detail})" : text;
    }

    partial void OnScaleChanged(double value)
    {
        var clamped = Math.Round(Math.Clamp(value, UiPrefs.MinScale, UiPrefs.MaxScale), 2);
        if (Math.Abs(clamped - value) > 0.0001)
        {
            Scale = clamped;
            return;
        }
        Prefs.Scale = clamped;
        Prefs.Save();
        Settings?.SyncScale();
    }

    [RelayCommand]
    private void Navigate(string key)
    {
        CurrentKey = key;
        CurrentPage = key switch
        {
            "connections" => Connections,
            "pending" => Pending,
            "crests" => Crests,
            "blocks" => Blocks,
            "settings" => Settings,
            "alter-s" => AlterS,
            _ => Dashboard
        };
        Blocks.SetActive(key == "blocks");
    }

    public void OpenAlert(string key)
    {
        Navigate("dashboard");
        foreach (var row in Alerts.Items) row.IsExpanded = row.Model.Key == key;
    }

    public void OpenPending(string key)
    {
        Navigate("pending");
        Pending.Reveal(key);
    }

    [RelayCommand]
    private void ZoomIn() => Scale += 0.1;

    [RelayCommand]
    private void ZoomOut() => Scale -= 0.1;

    [RelayCommand]
    private void ZoomReset() => Scale = 1.0;

    [RelayCommand]
    private Task ConfirmEnforce() => Link.Send(JogressProtocol.Client.ConfirmEnforce);

    [RelayCommand]
    private Task RevertNow() => Link.Send(JogressProtocol.Client.SetMode, new ModeRequest { Mode = OperatingMode.Monitor });

    [RelayCommand]
    private void DismissBanner() => Banner = null;
}
