using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.Views;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed class AddressRow(TemporaryAddress a)
{
    public string Interface { get; } = a.Interface;
    public string Address { get; } = a.Address;
    public bool Temporary { get; } = a.Temporary;
    public string Kind => UiResources.T(a.Temporary ? "AlterS.Temporary" : "AlterS.Stable");
    public string Preferred => Span(a.PreferredSecondsLeft);
    public string Valid => Span(a.ValidSecondsLeft);

    private static string Span(int seconds)
    {
        if (seconds <= 0) return "0";
        if (seconds >= int.MaxValue - 1 || seconds > 3650 * 86400) return "∞";
        var t = TimeSpan.FromSeconds(seconds);
        return t.TotalDays >= 1 ? $"{(int)t.TotalDays}d {t.Hours}h" : t.TotalHours >= 1 ? $"{(int)t.TotalHours}h {t.Minutes}m" : $"{t.Minutes}m";
    }
}

public sealed partial class AlterSViewModel : ObservableObject
{
    private readonly DigiviceLink _link;

    public List<OptionItem<int>> LifetimeOptions { get; } =
        new[] { 15, 30, 60, 240, 1440 }.Select(m => new OptionItem<int>(m, m < 60 ? $"{m} min" : $"{m / 60} h", true)).ToList();

    public List<OptionItem<int>> IntervalOptions { get; } =
        new[] { 15, 30, 60, 120, 240, 720 }.Select(m => new OptionItem<int>(m, m < 60 ? $"{m} min" : $"{m / 60} h", true)).ToList();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanChange), nameof(ShowBlocked), nameof(PrivacyText), nameof(VpnText), nameof(PublicIpText), nameof(Error), nameof(Addresses), nameof(ProfilesText), nameof(CanRotateVpn))]
    [NotifyCanExecuteChangedFor(nameof(ApplyLifetimeCommand), nameof(RotateIpv6Command), nameof(RotateVpnCommand), nameof(SaveVpnCommand))]
    private AlterSState? _state;

    [ObservableProperty] private OptionItem<int> _lifetime;
    [ObservableProperty] private OptionItem<int> _interval;
    [ObservableProperty] private bool _autoRotate;

    public AlterSViewModel(DigiviceLink link)
    {
        _link = link;
        _lifetime = LifetimeOptions[2];
        _interval = IntervalOptions[2];
        UiResources.LanguageChanged += () => OnPropertyChanged(string.Empty);
    }

    public bool CanChange => State?.ChangesAllowed == true;
    public bool ShowBlocked => State is { ChangesAllowed: false };
    public bool CanRotateVpn => CanChange && State is { WireGuardInstalled: true, Profiles.Length: > 0 };
    public List<AddressRow> Addresses => State?.Addresses.Select(a => new AddressRow(a)).OrderByDescending(a => a.Temporary).ToList() ?? [];
    public string? Error => State?.LastError;

    public string PrivacyText => State == null ? "" : UiResources.F("AlterS.PrivacyState",
        UiResources.T(State.Ipv6PrivacyEnabled ? "State.On" : "State.Off"),
        Minutes(State.PreferredLifetimeMinutes), Minutes(State.ValidLifetimeMinutes),
        State.LastIpv6Rotation?.ToString("g", Culture) ?? "-");

    public string VpnText => State == null ? "" : !State.WireGuardInstalled ? UiResources.T("AlterS.WireGuardMissing") :
        UiResources.F("AlterS.VpnState", State.ActiveProfile ?? "-", State.Profiles.Length, State.LastVpnRotation?.ToString("g", Culture) ?? "-");

    public string ProfilesText => State == null ? "" : UiResources.F("AlterS.ProfilesFolder", State.ProfilesFolder);

    public string PublicIpText => State?.PublicIp is { } ip
        ? UiResources.F("AlterS.PublicIp", ip, State.PublicIpCheckedAt?.ToString("T", Culture) ?? "")
        : UiResources.T("AlterS.PublicIpUnknown");

    private static CultureInfo Culture => CultureInfo.GetCultureInfo(UiResources.Language);

    private static string Minutes(int? m) => m switch
    {
        null => "?",
        >= 1440 => $"{m / 1440}d",
        >= 60 => $"{m / 60}h",
        _ => $"{m}min"
    };

    partial void OnStateChanged(AlterSState? value)
    {
        if (value == null) return;
        AutoRotate = value.VpnAutoRotate;
        Interval = IntervalOptions.FirstOrDefault(o => o.Value == value.VpnIntervalMinutes) ?? Interval;
        if (value.PreferredLifetimeMinutes is { } p) Lifetime = LifetimeOptions.FirstOrDefault(o => o.Value == p) ?? Lifetime;
    }

    private bool Allowed() => CanChange;
    private bool VpnAllowed() => CanRotateVpn;

    [RelayCommand(CanExecute = nameof(Allowed))]
    private Task ApplyLifetime() => _link.Send(JogressProtocol.Client.SetIpv6Lifetime, new AlterSLifetime { PreferredMinutes = Lifetime.Value });

    [RelayCommand(CanExecute = nameof(Allowed))]
    private Task RotateIpv6()
    {
        if (!ConfirmDialog.Confirm(UiResources.T("AlterS.RotateConfirmTitle"), UiResources.T("AlterS.RotateConfirm"), UiResources.T("AlterS.RotateConfirmButton"), DialogKind.Warning))
            return Task.CompletedTask;
        return _link.Send(JogressProtocol.Client.RotateIpv6);
    }

    [RelayCommand(CanExecute = nameof(VpnAllowed))]
    private Task RotateVpn() => _link.Send(JogressProtocol.Client.RotateVpn);

    [RelayCommand(CanExecute = nameof(Allowed))]
    private Task SaveVpn() => _link.Send(JogressProtocol.Client.SetVpnConfig, new AlterSVpnConfig { AutoRotate = AutoRotate, IntervalMinutes = Interval.Value });

    [RelayCommand]
    private Task CheckPublicIp() => _link.Send(JogressProtocol.Client.CheckPublicIp);

    [RelayCommand]
    private Task Refresh() => _link.Send(JogressProtocol.Client.RefreshAlterS);

    [RelayCommand]
    private void OpenProfiles()
    {
        if (State?.ProfilesFolder is { } dir && Directory.Exists(dir))
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
    }
}
