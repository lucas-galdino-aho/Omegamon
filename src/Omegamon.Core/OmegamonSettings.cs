namespace Omegamon.Core;

public sealed class OmegamonSettings
{
    public OperatingMode Mode { get; set; } = OperatingMode.Monitor;
    public bool AllowEnforceOnManagedDevice { get; set; }
    public bool AllowAlterSOnManagedDevice { get; set; }
    public int DigiEggTimeoutSeconds { get; set; } = 60;
    public int OnceDurationSeconds { get; set; } = 30;
    public int HoldTimeoutSeconds { get; set; } = 30;
    public bool ShowLoopback { get; set; }
    public bool ReverseDnsEnabled { get; set; } = true;
    public bool ReputationEnabled { get; set; }
    public string? AbuseIpDbKey { get; set; }
    public int MaxRecentEvents { get; set; } = 2000;
    public bool VpnAutoRotate { get; set; }
    public int VpnIntervalMinutes { get; set; } = 60;
    public string? ActiveVpnProfile { get; set; }
    public Dictionary<string, string> TrustedAlerts { get; set; } = [];
    public bool AutoPayload { get; set; } = true;
    public bool AiEnabled { get; set; }
    public AiProvider AiProvider { get; set; } = AiProvider.Anthropic;
    public string AiModel { get; set; } = AiDefaults.AnthropicModel;
    public string? AiBaseUrl { get; set; }
    public string? AiApiKey { get; set; }
    public bool AiAuto { get; set; } = true;
    public int AiDailyLimit { get; set; } = 100;
    public string AiLanguage { get; set; } = "pt-BR";

    public static OmegamonSettings Load() => JsonDefaults.ReadFile<OmegamonSettings>(OmegamonPaths.SettingsFile) ?? new OmegamonSettings();

    public void Save() => JsonDefaults.WriteFileAtomic(OmegamonPaths.SettingsFile, this);

    public SettingsView ToView() => new()
    {
        Mode = Mode,
        DigiEggTimeoutSeconds = DigiEggTimeoutSeconds,
        OnceDurationSeconds = OnceDurationSeconds,
        HoldTimeoutSeconds = HoldTimeoutSeconds,
        ShowLoopback = ShowLoopback,
        ReverseDnsEnabled = ReverseDnsEnabled,
        ReputationEnabled = ReputationEnabled,
        ReputationKeySet = !string.IsNullOrWhiteSpace(AbuseIpDbKey),
        AllowEnforceOnManagedDevice = AllowEnforceOnManagedDevice,
        AllowAlterSOnManagedDevice = AllowAlterSOnManagedDevice,
        AutoPayload = AutoPayload,
        AiEnabled = AiEnabled,
        AiProvider = AiProvider,
        AiModel = AiModel,
        AiBaseUrl = AiBaseUrl,
        AiKeySet = !string.IsNullOrWhiteSpace(AiApiKey),
        AiAuto = AiAuto,
        AiDailyLimit = AiDailyLimit,
        TrustedAlerts = new Dictionary<string, string>(TrustedAlerts)
    };

    public void Apply(SettingsUpdate u)
    {
        if (u.DigiEggTimeoutSeconds is { } t) DigiEggTimeoutSeconds = Math.Clamp(t, 15, 600);
        if (u.OnceDurationSeconds is { } o) OnceDurationSeconds = Math.Clamp(o, 5, 3600);
        if (u.HoldTimeoutSeconds is { } h) HoldTimeoutSeconds = Math.Clamp(h, 5, 115);
        if (u.ShowLoopback is { } l) ShowLoopback = l;
        if (u.ReverseDnsEnabled is { } r) ReverseDnsEnabled = r;
        if (u.ReputationEnabled is { } re) ReputationEnabled = re;
        if (u.AllowEnforceOnManagedDevice is { } ae) AllowEnforceOnManagedDevice = ae;
        if (u.AllowAlterSOnManagedDevice is { } aw) AllowAlterSOnManagedDevice = aw;
        if (u.AutoPayload is { } ap) AutoPayload = ap;
        if (u.AiEnabled is { } aie) AiEnabled = aie;
        if (u.AiProvider is { } aip && aip != AiProvider)
        {
            AiProvider = aip;
            if (u.AiModel == null) AiModel = aip == AiProvider.Anthropic ? AiDefaults.AnthropicModel : AiDefaults.OpenAiModel;
        }
        if (!string.IsNullOrWhiteSpace(u.AiModel)) AiModel = u.AiModel.Trim();
        if (u.AiBaseUrl != null) AiBaseUrl = string.IsNullOrWhiteSpace(u.AiBaseUrl) ? null : u.AiBaseUrl.Trim().TrimEnd('/');
        if (u.AiAuto is { } aia) AiAuto = aia;
        if (u.AiDailyLimit is { } ail) AiDailyLimit = Math.Clamp(ail, 0, 5000);
        if (!string.IsNullOrWhiteSpace(u.AiLanguage)) AiLanguage = u.AiLanguage;
        if (u.ClearAiApiKey) AiApiKey = null;
        else if (!string.IsNullOrWhiteSpace(u.AiApiKey)) AiApiKey = u.AiApiKey.Trim();
        if (u.ClearAbuseIpDbKey) AbuseIpDbKey = null;
        else if (!string.IsNullOrWhiteSpace(u.AbuseIpDbKey)) AbuseIpDbKey = u.AbuseIpDbKey.Trim();
    }
}
