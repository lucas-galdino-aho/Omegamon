using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Omegamon.Core;
using Omegamon.Digivice.Services;

namespace Omegamon.Digivice.ViewModels;

public sealed class ActivityRow(ActivityEntry model) : ObservableObject
{
    public ActivityEntry Model { get; private set; } = model;
    public string Key { get; } = ActivityBook.KeyOf(model);

    public void Update(ActivityEntry latest)
    {
        if (latest.Count == Model.Count && latest.Last == Model.Last) return;
        Model = latest;
        OnPropertyChanged(string.Empty);
    }

    public void RefreshText() => OnPropertyChanged(string.Empty);
    public Verdict Verdict => Model.Verdict;
    public bool Enforced => Model.Enforced;
    public Direction Direction => Model.Direction;
    public string App => Model.AppName.Length > 0 ? Model.AppName : System.IO.Path.GetFileName(Model.AppPath) ?? "";
    public string Destination => string.IsNullOrEmpty(Model.Fqdn) ? Model.RemoteAddress : Model.Fqdn;
    public int Port => Model.Direction == Direction.Outbound ? Model.RemotePort : Model.LocalPort;
    public string Transport => Model.Transport == Core.Transport.Any ? "" : Model.Transport.ToString().ToUpperInvariant();
    public long Count => Model.Count;
    public DateTime Last => Model.Last;
    public DateTime First => Model.First;
    public string LastText => Model.Last.ToString("g", CultureInfo.CurrentCulture);
    public string FirstText => Model.First.ToString("g", CultureInfo.CurrentCulture);
    public string Country => Model.CountryCode ?? "";
    public bool HasCrest => Model.CrestId != null;
    public IpIntel Intel => new() { Address = Model.RemoteAddress, CountryCode = Model.CountryCode, Country = Model.Country, Asn = Model.Asn, AsnOrg = Model.AsnOrg };

    public string ReasonText => Model.Reason switch
    {
        ActivityReason.Crest => UiResources.F("Reason.CrestNamed", Model.CrestName ?? "?"),
        _ => UiResources.T("Reason." + Model.Reason)
    };
}

public sealed partial class CrestDetailsViewModel(CrestRow row) : ObservableObject
{
    public CrestRow Row { get; } = row;
    public ObservableCollection<ActivityRow> Activity { get; } = [];

    [ObservableProperty] private bool _loading = true;
    [ObservableProperty] private CrestOrigin? _origin;

    public void Load(CrestDetails d)
    {
        Origin = d.Origin;
        Activity.Clear();
        foreach (var e in d.Activity) Activity.Add(new ActivityRow(e));
        Loading = false;
        Refresh();
    }

    public void Refresh() => OnPropertyChanged(string.Empty);

    private Crest Crest => Row.Model;
    private string Action => UiResources.T(Crest.Action == Verdict.Deny ? "Why.Blocked" : "Why.Allowed");

    public string Title => $"{UiResources.T(Crest.Action == Verdict.Deny ? "Verdict.Deny" : "Verdict.Allow")} · {Row.App} → {Row.Host}";

    public string WhyText
    {
        get
        {
            var when = Crest.CreatedAt.ToString("g", CultureInfo.CurrentCulture);
            if (Crest.IsBaseline) return UiResources.F("Why.Baseline", Crest.Name ?? "");
            return Crest.Source switch
            {
                CrestSource.Gabumon or CrestSource.Pending or CrestSource.Connections => UiResources.F("Why.Decided", Action, UiResources.T("Why.Where." + Crest.Source), when),
                CrestSource.Corporate => UiResources.F("Why.Corporate", Origin?.Note ?? Crest.Name ?? ""),
                CrestSource.Alert => UiResources.F("Why.Alert", when),
                CrestSource.Manual => UiResources.F("Why.Manual", when),
                _ => Row.IsCorporate ? UiResources.F("Why.Corporate", Crest.Name ?? "") : UiResources.F("Why.Unknown", when)
            };
        }
    }

    public string? AlertReason => Crest.Source == CrestSource.Alert && Origin?.Note is { Length: > 0 } r ? UiResources.T("Alert.Reason." + r) : null;
    public bool HasAlertReason => AlertReason != null;

    public bool HasFlow => Origin is { } o && (o.RemoteAddress != null || o.Process != null) && Crest.Source != CrestSource.Corporate;

    public string FlowText
    {
        get
        {
            if (Origin is not { } o) return "";
            var dest = string.IsNullOrEmpty(o.Fqdn) ? o.RemoteAddress : $"{o.Fqdn} ({o.RemoteAddress})";
            var port = o.Direction == Direction.Outbound ? o.RemotePort : o.LocalPort;
            var transport = o.Transport == Transport.Any ? "" : o.Transport.ToString().ToUpperInvariant() + " ";
            return $"{(o.Direction == Direction.Inbound ? "↓" : "↑")} {o.AppName} → {transport}{dest}{(port > 0 ? ":" + port : "")}";
        }
    }

    public string StateText => Origin is not { } o ? ""
        : UiResources.F(o.WasHeld ? "Why.StateHeld" : o.WasBlocked ? "Why.StateBlocked" : "Why.StateObserved", o.Attempts, o.At.ToString("g", CultureInfo.CurrentCulture));

    public List<string>? Suspicion => Origin?.Suspicion is { Count: > 0 } s ? s : null;
    public ProcessInfo? Process => Origin?.Process;
    public IpIntel? Intel => Origin?.Intel;

    public bool HasAdvice => Origin?.Advice != null;
    public AiVerdict AdviceKind => Origin?.Advice?.Verdict ?? AiVerdict.Investigate;
    public string AdviceVerdict => Origin?.Advice is { } a ? UiResources.T("Ai.Verdict." + a.Verdict) : "";
    public string AdviceConfidence => Origin?.Advice is { } a ? UiResources.F("Ai.Confidence", UiResources.T("Ai.Confidence." + a.Confidence)) : "";
    public string AdviceSummary => Origin?.Advice?.Summary ?? "";
    public List<string> AdviceReasons => Origin?.Advice?.Reasons ?? [];
    public string? AdviceCheck => Origin?.Advice?.Check;
    public bool HasAdviceCheck => !string.IsNullOrWhiteSpace(AdviceCheck);
    public string AdviceMeta => Origin?.Advice is { } a ? $"{a.Model} · {a.At.ToString("g", CultureInfo.CurrentCulture)}" : "";
    public bool AdviceDisagrees => Origin?.Advice is { } a && ((a.Verdict == AiVerdict.Block && Crest.Action == Verdict.Allow) || (a.Verdict == AiVerdict.Allow && Crest.Action == Verdict.Deny));

    public bool HasActivity => Activity.Count > 0;
    public bool NoActivity => !Loading && Activity.Count == 0;

    public string ActivitySummary
    {
        get
        {
            if (Activity.Count == 0) return "";
            var blocked = Activity.Where(a => a.Verdict == Verdict.Deny && a.Enforced).Sum(a => a.Count);
            var would = Activity.Where(a => a.Verdict == Verdict.Deny && !a.Enforced).Sum(a => a.Count);
            var allowed = Activity.Where(a => a.Verdict == Verdict.Allow).Sum(a => a.Count);
            var parts = new List<string>();
            if (blocked > 0) parts.Add(UiResources.F("Activity.Blocked", blocked.ToString("N0", CultureInfo.CurrentCulture)));
            if (would > 0) parts.Add(UiResources.F("Activity.WouldBlock", would.ToString("N0", CultureInfo.CurrentCulture)));
            if (allowed > 0) parts.Add(UiResources.F("Activity.Allowed", allowed.ToString("N0", CultureInfo.CurrentCulture)));
            parts.Add(UiResources.F("Activity.Last", Activity.Max(a => a.Last).ToString("g", CultureInfo.CurrentCulture)));
            return string.Join(" · ", parts);
        }
    }
}
