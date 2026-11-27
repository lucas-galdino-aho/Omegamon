using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed record CorporateGroup(string Label, int Total, int Covered, string Paths)
{
    public bool Done => Total > 0 && Covered == Total;
    public string Text => Done ? UiResources.F("Settings.CorporateGroupDone", Label, Total) : UiResources.F("Settings.CorporateGroupMissing", Label, Total, Total - Covered);
}

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly DigiviceLink _link;
    private readonly MainViewModel _main;

    public List<OptionItem<string>> LanguageOptions { get; } =
        [new("pt-BR", "Português (Brasil)", true), new("en", "English", true)];

    public List<OptionItem<string>> ThemeOptions { get; } = Options.Build(("Dark", "Theme.Dark"), ("Light", "Theme.Light"), ("Garuru", "Theme.Garuru"));

    public List<OptionItem<OverlayMode>> OverlayOptions { get; } = Options.Build(
        (OverlayMode.Held, "Overlay.Held"), (OverlayMode.Suspicious, "Overlay.Suspicious"), (OverlayMode.AllNew, "Overlay.AllNew"), (OverlayMode.Off, "Overlay.Off"));

    public List<OptionItem<double>> ScaleOptions { get; } =
        new[] { 0.8, 0.9, 1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6 }.Select(s => new OptionItem<double>(s, $"{s * 100:0}%", true)).ToList();

    [ObservableProperty] private int _digiEggTimeout = 60;
    [ObservableProperty] private int _onceDuration = 30;
    [ObservableProperty] private int _holdTimeout = 30;
    [ObservableProperty] private bool _allowEnforceManaged;
    [ObservableProperty] private bool _allowAlterSManaged;
    [ObservableProperty] private List<KeyValuePair<string, string>> _trusted = [];
    private bool _loading;
    [ObservableProperty] private OptionItem<OverlayMode> _overlay;
    [ObservableProperty] private bool _showLoopback;
    [ObservableProperty] private bool _autoPayload = true;
    [ObservableProperty] private bool _startWithWindows;
    private bool _autoStartLoading = true;
    [ObservableProperty] private bool _reverseDns = true;
    [ObservableProperty] private bool _reputationEnabled;
    [ObservableProperty] private bool _reputationKeySet;
    [ObservableProperty] private string _apiKey = "";
    [ObservableProperty] private OptionItem<string> _language;
    [ObservableProperty] private OptionItem<string> _theme;
    [ObservableProperty] private OptionItem<double>? _scaleOption;

    public List<OptionItem<AiProvider>> AiProviderOptions { get; } = Options.Build((AiProvider.Anthropic, "Ai.ProviderAnthropic"), (AiProvider.OpenAiCompatible, "Ai.ProviderOpenAi"));

    [ObservableProperty] private bool _aiEnabled;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AiIsOpenAi), nameof(AiModelHint))]
    private OptionItem<AiProvider>? _aiProviderOption;
    [ObservableProperty] private string _aiModel = AiDefaults.AnthropicModel;
    [ObservableProperty] private string _aiBaseUrl = "";
    [ObservableProperty] private string _aiApiKey = "";
    [ObservableProperty] private bool _aiKeySet;
    [ObservableProperty] private bool _aiAuto = true;
    [ObservableProperty] private int _aiDailyLimit = 100;

    public bool AiIsOpenAi => AiProviderOption?.Value == AiProvider.OpenAiCompatible;
    public string AiModelHint => UiResources.T(AiIsOpenAi ? "Ai.ModelHintOpenAi" : "Ai.ModelHintAnthropic");
    public string AiUsageText => Status == null ? "" : UiResources.F("Ai.Usage", Status.AiUsedToday, AiDailyLimit);

    public SettingsViewModel(DigiviceLink link, MainViewModel main)
    {
        _link = link;
        _main = main;
        _language = LanguageOptions.FirstOrDefault(o => o.Value == UiResources.Language) ?? LanguageOptions[0];
        _theme = ThemeOptions.FirstOrDefault(o => o.Value == UiResources.Theme) ?? ThemeOptions[0];
        _overlay = OverlayOptions.FirstOrDefault(o => o.Value == main.Gabumon.Mode) ?? OverlayOptions[0];
        SyncScale();
        Task.Run(AutoStart.Enabled).ContinueWith(t =>
        {
            Application.Current?.Dispatcher.BeginInvoke(() =>
            {
                StartWithWindows = t.Status == TaskStatus.RanToCompletion && t.Result;
                _autoStartLoading = false;
            });
        });
        UiResources.LanguageChanged += () => OnPropertyChanged(string.Empty);
    }

    public ServiceStatus? Status => _main.Status;
    public bool IsEnforce => Status?.Mode == OperatingMode.Enforce;
    public bool CanEnableEnforce => _main.Connected && Status is { EnforceAllowedOnThisDevice: true, Mode: OperatingMode.Monitor };
    public bool CanDisableEnforce => _main.Connected && IsEnforce;
    public bool ShowManagedWarning => Status?.ManagedDevice == true;
    public string ManagedAgents => Status == null ? "" : string.Join(", ", Status.ManagedAgents);
    public string IntelDbText => Status?.Intel is not { } i ? "" :
        i.Updating ? UiResources.T("Settings.IntelUpdating") :
        i.GeoDb ? UiResources.F("Settings.IntelReady", i.GeoDbDate?.ToString("d") ?? "?", i.AsnDb ? "ASN" : "-") :
        UiResources.T("Settings.IntelMissing");
    public string? IntelError => Status?.Intel.LastUpdateError;
    public string SensorText => Status == null ? "" : UiResources.F("Settings.SensorState",
        UiResources.T(Status.SensorRunning ? "State.On" : "State.Off"),
        UiResources.T(Status.DnsSensorRunning ? "State.On" : "State.Off"),
        UiResources.T(Status.WfpReady ? "State.On" : "State.Off"),
        UiResources.T(Status.WatchingDrops ? "State.On" : "State.Off"));
    public string? SensorError => Status?.SensorError ?? Status?.WfpError;
    public string Version => Status?.Version ?? "-";
    public string RecorderText => Status == null ? "" : Status.PayloadRecording ? UiResources.F("Settings.RecorderOn", Status.RecordedFlows) : Status.PayloadRecorderError != null ? UiResources.F("Settings.RecorderError", Status.PayloadRecorderError) : UiResources.T("Settings.RecorderOff");
    public string HoldText => Status == null ? "" : UiResources.F("Settings.HoldState",
        UiResources.T(Status.HoldAvailable ? "State.Installed" : "State.Missing"),
        UiResources.T(Status.HoldActive ? "State.On" : "State.Off"));
    public string? HoldError => Status?.HoldError;

    public List<CorporateAgent> CorporateAgents => Status?.CorporateExecutables ?? [];

    public List<CorporateGroup> CorporateGroups => CorporateAgents
        .Where(a => a.Executable != null)
        .GroupBy(a => a.Label)
        .Select(g => new CorporateGroup(g.Key, g.Count(),
            g.Count(a => Covered(a.Executable!)),
            string.Join(Environment.NewLine, g.Select(a => a.Executable))))
        .ToList();

    public int CorporateMissing => CorporateGroups.Sum(g => g.Total - g.Covered);
    public bool CorporateAllCovered => CorporateGroups.Count > 0 && CorporateMissing == 0;
    public string CorporateButtonText => CorporateAllCovered ? UiResources.T("Settings.CorporateDone") : UiResources.F("Settings.CorporateCreateMissing", CorporateMissing);
    public string ManagedTitle => UiResources.T(AllowEnforceManaged ? "Settings.ManagedTitleAllowed" : "Settings.ManagedTitle");

    private bool Covered(string executable)
    {
        var app = Omegamon.Core.Crests.CrestBook.NormalizeApp(executable) ?? executable;
        return _main.Crests.Covers(app, Direction.Outbound) && _main.Crests.Covers(app, Direction.Inbound);
    }
    public bool HasTrusted => Trusted.Count > 0;

    partial void OnTrustedChanged(List<KeyValuePair<string, string>> value) => OnPropertyChanged(nameof(HasTrusted));

    partial void OnAllowEnforceManagedChanged(bool value)
    {
        OnPropertyChanged(nameof(ManagedTitle));
        SendManagedEnforce(value);
    }

    private void SendManagedEnforce(bool value) => SendManaged(value, "Settings.AllowEnforceConfirm", new SettingsUpdate { AllowEnforceOnManagedDevice = value }, () => AllowEnforceManaged = false);

    partial void OnAllowAlterSManagedChanged(bool value) => SendManaged(value, "Settings.AllowAlterSConfirm", new SettingsUpdate { AllowAlterSOnManagedDevice = value }, () => AllowAlterSManaged = false);

    private void SendManaged(bool enabling, string confirmKey, SettingsUpdate update, Action revert)
    {
        if (_loading) return;
        if (enabling && !Views.ConfirmDialog.Confirm(UiResources.T("Settings.ManagedConfirmTitle"), UiResources.T(confirmKey), UiResources.T("Common.Enable"), Views.DialogKind.Warning))
        {
            _loading = true;
            revert();
            _loading = false;
            return;
        }
        _ = _link.Send(JogressProtocol.Client.SetSettings, update);
    }

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (_autoStartLoading) return;
        var error = value ? AutoStart.Enable() : AutoStart.Disable();
        if (error == null) return;
        Views.ConfirmDialog.Inform(UiResources.T("Settings.StartWithWindows"), UiResources.F("Settings.AutoStartError", error));
        _autoStartLoading = true;
        StartWithWindows = !value;
        _autoStartLoading = false;
    }

    [RelayCommand]
    private Task CreateCorporateCrests() => _link.Send(JogressProtocol.Client.CreateCorporateCrests);

    [RelayCommand]
    private Task Untrust(string? key) => key == null ? Task.CompletedTask : _link.Send(JogressProtocol.Client.UntrustAlert, key);

    public void LoadServer(SettingsView s)
    {
        _loading = true;
        AllowEnforceManaged = s.AllowEnforceOnManagedDevice;
        AllowAlterSManaged = s.AllowAlterSOnManagedDevice;
        Trusted = s.TrustedAlerts.OrderBy(kv => kv.Value).ToList();
        DigiEggTimeout = s.DigiEggTimeoutSeconds;
        OnceDuration = s.OnceDurationSeconds;
        HoldTimeout = s.HoldTimeoutSeconds;
        ShowLoopback = s.ShowLoopback;
        AutoPayload = s.AutoPayload;
        AiEnabled = s.AiEnabled;
        ReverseDns = s.ReverseDnsEnabled;
        ReputationEnabled = s.ReputationEnabled;
        _loading = false;
        AiProviderOption = AiProviderOptions.FirstOrDefault(o => o.Value == s.AiProvider) ?? AiProviderOptions[0];
        AiModel = s.AiModel;
        AiBaseUrl = s.AiBaseUrl ?? "";
        AiKeySet = s.AiKeySet;
        AiAuto = s.AiAuto;
        AiDailyLimit = s.AiDailyLimit;
        ReputationKeySet = s.ReputationKeySet;
    }

    partial void OnShowLoopbackChanged(bool value) => SendIfUser(new SettingsUpdate { ShowLoopback = value });

    partial void OnAutoPayloadChanged(bool value) => SendIfUser(new SettingsUpdate { AutoPayload = value });

    partial void OnReverseDnsChanged(bool value) => SendIfUser(new SettingsUpdate { ReverseDnsEnabled = value });

    partial void OnReputationEnabledChanged(bool value) => SendIfUser(new SettingsUpdate { ReputationEnabled = value });

    private void SendIfUser(SettingsUpdate update)
    {
        if (!_loading) _ = _link.Send(JogressProtocol.Client.SetSettings, update);
    }

    public void StatusChanged() => OnPropertyChanged(string.Empty);

    public void SyncScale() => ScaleOption = ScaleOptions.FirstOrDefault(o => Math.Abs(o.Value - _main.Scale) < 0.001);

    partial void OnLanguageChanged(OptionItem<string> value)
    {
        if (value.Value == UiResources.Language) return;
        UiResources.ApplyLanguage(value.Value);
        _ = _link.Send(JogressProtocol.Client.SetSettings, new SettingsUpdate { AiLanguage = value.Value });
        _main.Prefs.Language = value.Value;
        _main.Prefs.Save();
    }

    partial void OnThemeChanged(OptionItem<string> value)
    {
        if (value.Value == UiResources.Theme) return;
        UiResources.ApplyTheme(value.Value);
        _main.Prefs.Theme = value.Value;
        _main.Prefs.Save();
    }

    partial void OnOverlayChanged(OptionItem<OverlayMode> value)
    {
        _main.Gabumon.Mode = value.Value;
        _main.Prefs.Overlay = value.Value.ToString();
        _main.Prefs.Save();
    }

    partial void OnScaleOptionChanged(OptionItem<double>? value)
    {
        if (value != null) _main.Scale = value.Value;
    }

    [RelayCommand]
    private Task Save()
    {
        var update = new SettingsUpdate
        {
            DigiEggTimeoutSeconds = DigiEggTimeout,
            OnceDurationSeconds = OnceDuration,
            HoldTimeoutSeconds = HoldTimeout,
            ShowLoopback = ShowLoopback,
            AutoPayload = AutoPayload,
            ReverseDnsEnabled = ReverseDns,
            ReputationEnabled = ReputationEnabled,
            AbuseIpDbKey = string.IsNullOrWhiteSpace(ApiKey) ? null : ApiKey
        };
        ApiKey = "";
        return _link.Send(JogressProtocol.Client.SetSettings, update);
    }

    partial void OnAiEnabledChanged(bool value)
    {
        if (_loading) return;
        if (value && !Views.ConfirmDialog.Confirm(UiResources.T("Ai.EnableTitle"), UiResources.T("Ai.EnableText"), UiResources.T("Common.Enable"), Views.DialogKind.Warning))
        {
            _loading = true;
            AiEnabled = false;
            _loading = false;
            return;
        }
        _ = _link.Send(JogressProtocol.Client.SetSettings, new SettingsUpdate { AiEnabled = value, AiLanguage = UiResources.Language });
    }

    partial void OnAiProviderOptionChanged(OptionItem<AiProvider>? oldValue, OptionItem<AiProvider>? newValue)
    {
        if (oldValue == null || newValue == null || oldValue.Value == newValue.Value) return;
        AiModel = newValue.Value == AiProvider.Anthropic ? AiDefaults.AnthropicModel : AiDefaults.OpenAiModel;
        if (newValue.Value == AiProvider.OpenAiCompatible && AiBaseUrl.Length == 0) AiBaseUrl = AiDefaults.OpenAiBaseUrl;
    }

    [RelayCommand]
    private Task SaveAi()
    {
        var update = new SettingsUpdate
        {
            AiProvider = AiProviderOption?.Value ?? AiProvider.Anthropic,
            AiModel = AiModel,
            AiBaseUrl = AiBaseUrl,
            AiApiKey = string.IsNullOrWhiteSpace(AiApiKey) ? null : AiApiKey,
            AiAuto = AiAuto,
            AiDailyLimit = AiDailyLimit,
            AiLanguage = UiResources.Language
        };
        AiApiKey = "";
        _main.ShowToast(UiResources.T("Ai.Saved"));
        return _link.Send(JogressProtocol.Client.SetSettings, update);
    }

    [RelayCommand]
    private Task ClearAiKey() => _link.Send(JogressProtocol.Client.SetSettings, new SettingsUpdate { ClearAiApiKey = true });

    [RelayCommand]
    private Task ClearApiKey() => _link.Send(JogressProtocol.Client.SetSettings, new SettingsUpdate { ClearAbuseIpDbKey = true, ReputationEnabled = false });

    [RelayCommand]
    private Task EnableEnforce()
    {
        var text = UiResources.F("Settings.EnforceConfirm", DigiEggTimeout);
        if (!Views.ConfirmDialog.Confirm(UiResources.T("Settings.EnforceConfirmTitle"), text, UiResources.T("Settings.EnforceConfirmButton"), Views.DialogKind.Warning))
            return Task.CompletedTask;
        return _link.Send(JogressProtocol.Client.SetMode, new ModeRequest { Mode = OperatingMode.Enforce });
    }

    [RelayCommand]
    private Task DisableEnforce() => _link.Send(JogressProtocol.Client.SetMode, new ModeRequest { Mode = OperatingMode.Monitor });

    [RelayCommand]
    private Task UpdateIntelDb() => _link.Send(JogressProtocol.Client.UpdateIntelDb);
}
