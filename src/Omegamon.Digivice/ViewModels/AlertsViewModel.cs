using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed partial class AlertRow(InboundAlert alert) : ObservableObject
{
    [ObservableProperty] private bool _isExpanded;

    public InboundAlert Model { get; } = alert;
    public string Title => Model.ByOwner
        ? $"{Model.Org ?? "?"} (AS{Model.Asn})"
        : Model.Org is { } org ? $"{Model.RemoteAddress} · {org}" : Model.RemoteAddress;

    public string Summary
    {
        get
        {
            var parts = new List<string> { UiResources.F("Alert.Attempts", Model.Attempts) };
            if (Model.ByOwner) parts.Add(UiResources.F("Alert.Addresses", Model.Addresses.Length));
            if (Model.CountryCode != null) parts.Add(Model.CountryCode);
            if (Model.Apps.Length > 0) parts.Add(UiResources.F("Alert.ToApp", string.Join(", ", Model.Apps)));
            if (Model.Ports.Length > 0) parts.Add(UiResources.F("Alert.Ports", string.Join(", ", Model.Ports)));
            if (Model.AbuseScore is > 0) parts.Add(UiResources.F("Alert.Abuse", Model.AbuseScore));
            return string.Join(" · ", parts);
        }
    }

    private static CultureInfo Culture => CultureInfo.GetCultureInfo(UiResources.Language);

    public string When => Model.LastSeen.ToString("t", Culture);
    public bool CanBlockOwner => Model.Asn != null;
    public string OwnerLabel => Model.Org ?? (Model.Asn is { } a ? $"AS{a}" : "");
    public string Reason => UiResources.T("Alert.Reason." + (string.IsNullOrEmpty(Model.Reason) ? "ip" : Model.Reason));
    public string AppsText => Model.Apps.Length == 0 ? UiResources.T("Alert.NoApp") : string.Join(", ", Model.Apps);
    public string LocalPortsText => Model.Ports.Length == 0 ? "-" : string.Join(", ", Model.Ports);
    public string RemotePortsText => Model.RemotePorts.Length == 0 ? "-" : string.Join(", ", Model.RemotePorts);
    public string AddressesText => string.Join(", ", Model.Addresses);
    public string NamesText => Model.Names.Length > 0 ? string.Join(", ", Model.Names) : Model.ReverseDns ?? "-";
    public string Window => $"{Model.FirstSeen.ToString("T", Culture)} → {Model.LastSeen.ToString("T", Culture)}";
    public string OwnerText => Model.Asn is { } asn ? $"{Model.Org ?? "?"} · AS{asn} · {Model.CountryCode ?? "?"}" : Model.CountryCode ?? "-";
    public string Reputation => Model.AbuseScore is { } s ? $"{s}%" : UiResources.T("Detail.ReputationNone");
    public string SearchTerm => Model.ByOwner ? Model.Org ?? Model.RemoteAddress : Model.RemoteAddress;
}

public sealed partial class AlertsViewModel : ObservableObject
{
    private readonly DigiviceLink _link;

    public ObservableCollection<AlertRow> Items { get; } = [];
    public bool HasAlerts => Items.Count > 0;

    public event Action? Changed;
    public event Action<string>? ShowConnectionsRequested;
    public Action<string, Func<Task>?>? Toast { get; set; }

    public AlertsViewModel(DigiviceLink link)
    {
        _link = link;
        UiResources.LanguageChanged += () => Update(Items.Select(i => i.Model).ToList());
    }

    public void Update(List<InboundAlert> alerts)
    {
        var expanded = Items.Where(i => i.IsExpanded).Select(i => i.Model.Key).ToHashSet();
        Items.Clear();
        foreach (var a in alerts) Items.Add(new AlertRow(a) { IsExpanded = expanded.Contains(a.Key) });
        OnPropertyChanged(nameof(HasAlerts));
        Changed?.Invoke();
    }

    [RelayCommand]
    private void ToggleDetails(AlertRow? row)
    {
        if (row != null) row.IsExpanded = !row.IsExpanded;
    }

    [RelayCommand]
    private void ShowConnections(AlertRow? row)
    {
        if (row != null) ShowConnectionsRequested?.Invoke(row.SearchTerm);
    }

    [RelayCommand]
    private Task Dismiss(AlertRow? row) => Act(row, JogressProtocol.Client.DismissAlert, row?.Model.Key, "Toast.Ignored", null);

    [RelayCommand]
    private Task Trust(AlertRow? row) => Act(row, JogressProtocol.Client.TrustAlert, row?.Model.Key, "Toast.Trusted",
        row == null ? null : () => _link.Send(JogressProtocol.Client.UntrustAlert, row.Model.Key));

    [RelayCommand]
    private Task BlockAddress(AlertRow? row) => Act(row, JogressProtocol.Client.BlockAlert, row == null ? null : new AlertAction { Key = row.Model.Key, BlockOwner = false }, "Toast.Blocked", null);

    [RelayCommand]
    private Task BlockOwner(AlertRow? row) => Act(row, JogressProtocol.Client.BlockAlert, row == null ? null : new AlertAction { Key = row.Model.Key, BlockOwner = true }, "Toast.Blocked", null);

    private async Task Act(AlertRow? row, string type, object? payload, string toastKey, Func<Task>? undo)
    {
        if (row == null || payload == null) return;
        await _link.Send(type, payload);
        Toast?.Invoke(UiResources.F(toastKey, row.Title), undo);
    }
}
