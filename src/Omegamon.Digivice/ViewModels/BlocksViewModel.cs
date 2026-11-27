using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed partial class BlocksViewModel : GroupedList
{
    private readonly DigiviceLink _link;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(10) };
    private bool _loaded;

    public ObservableCollection<ActivityRow> Items { get; } = [];
    public override ICollectionView View { get; }

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private bool _includeWouldBlock = true;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenCrestCommand))]
    private ActivityRow? _selected;

    public event Action<Guid>? OpenCrestRequested;

    public BlocksViewModel(DigiviceLink link, ConnectionGrouping grouping = ConnectionGrouping.None)
        : base(ConnectionGrouping.None, ConnectionGrouping.App, ConnectionGrouping.Destination, ConnectionGrouping.Address, ConnectionGrouping.Owner,
            ConnectionGrouping.Country, ConnectionGrouping.Port, ConnectionGrouping.Direction, ConnectionGrouping.Reason)
    {
        _link = link;
        View = CollectionViewSource.GetDefaultView(Items);
        View.Filter = Accept;
        SetGrouping(grouping);
        link.BlockHistoryReceived += Load;
        _timer.Tick += (_, _) => _ = Refresh();
        UiResources.LanguageChanged += () =>
        {
            foreach (var r in Items) r.RefreshText();
            OnPropertyChanged(nameof(SummaryText));
            if (IsGrouped) View.Refresh();
        };
    }

    public bool IsEmpty => _loaded && Items.Count == 0;
    public bool IsLoading => !_loaded;

    public string SummaryText
    {
        get
        {
            var rows = Items.Where(r => IncludeWouldBlock || r.Enforced).ToList();
            var total = rows.Sum(r => r.Count);
            var apps = rows.Select(r => r.App).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            var destinations = rows.Select(r => r.Destination).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            return UiResources.F("Blocks.Summary", total.ToString("N0", CultureInfo.CurrentCulture), apps, destinations);
        }
    }

    public void SetActive(bool active)
    {
        if (active)
        {
            _ = Refresh();
            _timer.Start();
        }
        else _timer.Stop();
    }

    [RelayCommand]
    private Task Refresh() => _link.Send(JogressProtocol.Client.GetBlockHistory);

    public void Load(List<ActivityEntry> entries)
    {
        var incoming = new Dictionary<string, ActivityEntry>();
        foreach (var e in entries) incoming[ActivityBook.KeyOf(e)] = e;
        var added = false;
        for (var i = Items.Count - 1; i >= 0; i--)
            if (!incoming.ContainsKey(Items[i].Key)) Items.RemoveAt(i);
        var existing = Items.ToDictionary(r => r.Key);
        foreach (var e in entries.OrderBy(e => e.Last))
        {
            var key = ActivityBook.KeyOf(e);
            if (existing.TryGetValue(key, out var row)) row.Update(e);
            else
            {
                Items.Insert(0, new ActivityRow(e));
                added = true;
            }
        }
        if (added && IsGrouped) View.Refresh();
        _loaded = true;
        RefreshStats();
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(IsLoading));
        OnPropertyChanged(nameof(SummaryText));
    }

    protected override Verdict? VerdictOf(object item) => item is ActivityRow r ? r.Verdict : null;

    private bool Accept(object o)
    {
        if (o is not ActivityRow r) return false;
        if (!IncludeWouldBlock && !r.Enforced) return false;
        if (string.IsNullOrWhiteSpace(Search)) return true;
        var q = Search.Trim();
        return r.App.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Destination.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Model.RemoteAddress.Contains(q, StringComparison.OrdinalIgnoreCase)
            || (r.Model.AppPath?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
            || (r.Model.CrestName?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
            || (r.Model.AsnOrg?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
            || r.Port.ToString(CultureInfo.InvariantCulture) == q;
    }

    partial void OnSearchChanged(string value) => Refilter();

    partial void OnIncludeWouldBlockChanged(bool value)
    {
        Refilter();
        OnPropertyChanged(nameof(SummaryText));
    }

    private void Refilter()
    {
        View.Refresh();
        RefreshStats();
    }

    private bool CanOpenCrest() => Selected?.Model.CrestId != null;

    [RelayCommand(CanExecute = nameof(CanOpenCrest))]
    private void OpenCrest() => OpenCrestRequested?.Invoke(Selected!.Model.CrestId!.Value);
}
