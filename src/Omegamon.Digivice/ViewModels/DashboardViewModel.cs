using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed class TimelineBar
{
    public GridLength Empty { get; init; }
    public GridLength Allowed { get; init; }
    public GridLength Denied { get; init; }
    public GridLength Unknown { get; init; }
    public string Tip { get; init; } = "";
}

public sealed class RankRow
{
    public string Label { get; init; } = "";
    public string? Detail { get; init; }
    public string CountText { get; init; } = "";
    public string? DeniedText { get; init; }
    public GridLength Fill { get; init; }
    public GridLength Rest { get; init; }
}

public sealed partial class DashboardViewModel : ObservableObject
{
    private readonly DigiviceLink _link;

    [ObservableProperty] private StatsSnapshot? _stats;

    public AlertsViewModel? Alerts { get; set; }

    public ObservableCollection<TimelineBar> Timeline { get; } = [];
    public ObservableCollection<RankRow> TopApps { get; } = [];
    public ObservableCollection<RankRow> TopDestinations { get; } = [];
    public ObservableCollection<RankRow> TopCountries { get; } = [];

    public DashboardViewModel(DigiviceLink link)
    {
        _link = link;
        UiResources.LanguageChanged += () => Update(Stats);
    }

    private static CultureInfo Culture => CultureInfo.GetCultureInfo(UiResources.Language);

    public string Total => N(Stats?.Total);
    public string Allowed => N(Stats?.Allowed);
    public string Denied => N(Stats?.Denied);
    public string Unknown => N(Stats?.Unknown);
    public string Pending => N(Stats?.PendingCount);
    public string Crests => N(Stats?.ActiveCrests);
    public string UniqueApps => N(Stats?.UniqueApps);
    public string UniqueDestinations => N(Stats?.UniqueDestinations);
    public string AllowedShare => Share(Stats?.Allowed);
    public string DeniedShare => Share(Stats?.Denied);
    public string UnknownShare => Share(Stats?.Unknown);
    public string Direction => Stats == null ? "" : UiResources.F("Dash.DirectionSplit", N(Stats.Outbound), N(Stats.Inbound));
    public string Since => Stats == null ? "" : UiResources.F("Dash.Since", Stats.Since.ToString("g", Culture));
    public string TimelineMax { get; private set; } = "";

    public void Update(StatsSnapshot? s)
    {
        Stats = s;
        Timeline.Clear();
        TopApps.Clear();
        TopDestinations.Clear();
        TopCountries.Clear();
        if (s != null)
        {
            var max = Math.Max(1, s.Timeline.Count == 0 ? 1 : s.Timeline.Max(b => b.Allowed + b.Denied + b.Unknown));
            TimelineMax = UiResources.F("Dash.PerMinuteMax", N(max));
            foreach (var b in s.Timeline)
            {
                var total = b.Allowed + b.Denied + b.Unknown;
                Timeline.Add(new TimelineBar
                {
                    Empty = new GridLength(max - total, GridUnitType.Star),
                    Allowed = new GridLength(b.Allowed, GridUnitType.Star),
                    Denied = new GridLength(b.Denied, GridUnitType.Star),
                    Unknown = new GridLength(b.Unknown, GridUnitType.Star),
                    Tip = UiResources.F("Dash.BarTip", b.Minute.ToString("t", Culture), N(b.Allowed), N(b.Denied), N(b.Unknown))
                });
            }
            Fill(TopApps, s.TopApps);
            Fill(TopDestinations, s.TopDestinations);
            Fill(TopCountries, s.TopCountries);
        }
        OnPropertyChanged(string.Empty);
    }

    private static void Fill(ObservableCollection<RankRow> target, List<CountItem> items)
    {
        var max = Math.Max(1, items.Count == 0 ? 1 : items.Max(i => i.Count));
        foreach (var i in items)
            target.Add(new RankRow
            {
                Label = System.IO.Path.GetFileName(i.Label) is { Length: > 0 } f && i.Label.Contains('\\') ? f : i.Label,
                Detail = i.Detail ?? (i.Label.Contains('\\') ? i.Label : null),
                CountText = N(i.Count),
                DeniedText = i.Denied > 0 ? UiResources.F("Dash.DeniedCount", N(i.Denied)) : null,
                Fill = new GridLength(i.Count, GridUnitType.Star),
                Rest = new GridLength(max - i.Count, GridUnitType.Star)
            });
    }

    private string Share(long? part)
    {
        if (Stats is not { Total: > 0 } s || part == null) return "";
        return (part.Value / (double)s.Total).ToString("P0", Culture);
    }

    private static string N(long? v) => v?.ToString("N0", Culture) ?? "0";

    [RelayCommand]
    private Task Reset() => _link.Send(JogressProtocol.Client.ResetStats);
}
