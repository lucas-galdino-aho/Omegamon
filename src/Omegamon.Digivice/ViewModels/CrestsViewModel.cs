using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.Views;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed class CrestRow : ObservableObject
{
    private readonly DigiviceLink _link;
    private bool _enabled;

    public CrestRow(Crest model, DigiviceLink link)
    {
        Model = model;
        _link = link;
        _enabled = model.Enabled;
    }

    public Crest Model { get; private set; }
    public Verdict Verdict => Model.Action;
    public Direction Direction => Model.Direction;
    public const string CorporatePrefix = "Corporate · ";

    public bool IsBaseline => Model.IsBaseline;
    public bool IsCorporate => !Model.IsBaseline && (Model.Source == CrestSource.Corporate || Model.Name?.StartsWith(CorporatePrefix, StringComparison.Ordinal) == true);
    public CrestKind Kind => IsBaseline ? CrestKind.Baseline : IsCorporate ? CrestKind.Corporate : CrestKind.User;
    public bool CanToggle => !Model.IsBaseline;
    public string App => Model.AppPath == null ? UiResources.T("Crest.AnyApp") : System.IO.Path.GetFileName(Model.AppPath) is { Length: > 0 } f ? f : Model.AppPath;
    public string? AppPath => Model.AppPath;
    public string Host => Model.Host == null ? UiResources.T("Crest.AnyHost") : Model.Host == Core.Crests.HostPattern.Loopback ? UiResources.T("Crest.Loopback") : Model.Host == Core.Crests.HostPattern.Internet ? UiResources.T("Crest.Internet") : Model.Host;
    public string Port => Model.Port?.ToString() ?? (Model.LocalPort is { } lp ? UiResources.F("Crest.LocalPort", lp) : UiResources.T("Crest.AnyPort"));
    public string Transport => Model.Transport == Core.Transport.Any ? UiResources.T("Crest.AnyProtocol") : Model.Transport.ToString().ToUpperInvariant();
    public string Duration => Model.IsBaseline ? UiResources.T("Crest.Baseline") : Model.Duration == CrestDuration.Once ? UiResources.T("Duration.Once") : UiResources.T("Duration.Permanent");
    public string Hits => Model.Hits.ToString("N0");
    public string Created => Model.IsBaseline ? "" : Model.CreatedAt.ToString("g");
    public string OriginText => Model.IsBaseline ? UiResources.T("Crest.Baseline") : UiResources.T("Source." + (IsCorporate ? CrestSource.Corporate : Model.Source));

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (!SetProperty(ref _enabled, value) || Model.IsBaseline) return;
            _ = _link.Send(JogressProtocol.Client.ToggleCrest, new CrestToggle { Id = Model.Id, Enabled = value });
        }
    }

    public void RefreshText() => OnPropertyChanged(string.Empty);

    public void Refresh(Crest latest)
    {
        var hitsChanged = latest.Hits != Model.Hits || latest.LastHit != Model.LastHit;
        Model = latest;
        if (latest.Enabled != _enabled)
        {
            _enabled = latest.Enabled;
            OnPropertyChanged(nameof(Enabled));
        }
        if (hitsChanged)
        {
            OnPropertyChanged(nameof(Hits));
            OnPropertyChanged(nameof(LastHit));
        }
    }

    public string LastHit => Model.LastHit?.ToString("T") ?? "";
}

public sealed partial class CrestsViewModel : GroupedList
{
    private readonly DigiviceLink _link;

    public ObservableCollection<CrestRow> Items { get; } = [];
    public override ICollectionView View { get; }

    [ObservableProperty] private string _search = "";
    [ObservableProperty] private bool _showBaseline = true;
    [ObservableProperty] private bool _showCorporate = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    private CrestRow? _selected;

    [ObservableProperty] private CrestDetailsViewModel? _details;

    public bool HasSelection => Selected != null;

    public CrestsViewModel(DigiviceLink link, ConnectionGrouping grouping = ConnectionGrouping.Kind)
        : base(ConnectionGrouping.Kind, ConnectionGrouping.None, ConnectionGrouping.App, ConnectionGrouping.Destination, ConnectionGrouping.Verdict,
            ConnectionGrouping.Direction, ConnectionGrouping.Origin)
    {
        _link = link;
        View = CollectionViewSource.GetDefaultView(Items);
        View.Filter = Accept;
        SetGrouping(grouping);
        ApplyGrouping();
        link.CrestDetailsReceived += OnDetails;
        UiResources.LanguageChanged += () =>
        {
            foreach (var r in Items) r.RefreshText();
            OnPropertyChanged(nameof(RemoveText));
            Details?.Refresh();
            if (IsGrouped) View.Refresh();
        };
    }

    protected override Verdict? VerdictOf(object item) => item is CrestRow r ? r.Verdict : null;

    partial void OnSelectedChanged(CrestRow? value)
    {
        if (value == null)
        {
            Details = null;
            return;
        }
        if (Details?.Row.Model.Id == value.Model.Id) return;
        Details = new CrestDetailsViewModel(value);
        _ = _link.Send(JogressProtocol.Client.GetCrestDetails, value.Model.Id);
    }

    private void OnDetails(CrestDetails d)
    {
        if (Details?.Row.Model.Id == d.CrestId) Details.Load(d);
    }

    [RelayCommand]
    private Task RefreshDetails() => Selected == null ? Task.CompletedTask : _link.Send(JogressProtocol.Client.GetCrestDetails, Selected.Model.Id);

    public void Reveal(Guid id)
    {
        if (Items.FirstOrDefault(r => r.Model.Id == id) is not { } row) return;
        if (!ShowBaseline && row.IsBaseline) ShowBaseline = true;
        if (!ShowCorporate && row.IsCorporate) ShowCorporate = true;
        Search = "";
        Selected = row;
    }

    public void Update(List<Crest> crests)
    {
        var ordered = crests.OrderBy(c => new CrestRow(c, _link).Kind).ThenByDescending(c => c.CreatedAt).ToList();
        if (ordered.Count == Items.Count && ordered.Select(c => c.Id).SequenceEqual(Items.Select(r => r.Model.Id)))
        {
            for (var i = 0; i < ordered.Count; i++) Items[i].Refresh(ordered[i]);
            Details?.Refresh();
            return;
        }
        var selectedId = Selected?.Model.Id;
        Items.Clear();
        foreach (var c in ordered) Items.Add(new CrestRow(c, _link));
        Selected = Items.FirstOrDefault(r => r.Model.Id == selectedId);
        RefreshStats();
    }

    private bool Accept(object o)
    {
        if (o is not CrestRow r) return false;
        if (!ShowBaseline && r.IsBaseline) return false;
        if (!ShowCorporate && r.IsCorporate) return false;
        if (string.IsNullOrWhiteSpace(Search)) return true;
        var q = Search.Trim();
        return (r.AppPath?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
            || r.Host.Contains(q, StringComparison.OrdinalIgnoreCase)
            || (r.Model.Name?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
            || r.Port.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    partial void OnSearchChanged(string value) => Refilter();
    partial void OnShowBaselineChanged(bool value) => Refilter();
    partial void OnShowCorporateChanged(bool value) => Refilter();

    private void Refilter()
    {
        View.Refresh();
        RefreshStats();
    }

    public bool Covers(string executable, Direction direction) =>
        Items.Any(r => r.Model.Action == Verdict.Allow && r.Model.Enabled && r.Model.Direction == direction && r.Model.Host == null && r.Model.Port == null
            && string.Equals(r.Model.AppPath, executable, StringComparison.OrdinalIgnoreCase));

    [RelayCommand]
    private void New()
    {
        var editor = new CrestEditorWindow { Owner = Application.Current.MainWindow };
        if (editor.ShowDialog() == true && editor.Result != null)
            _ = _link.Send(JogressProtocol.Client.AddCrest, editor.Result);
    }

    public Action<string, Func<Task>?>? Toast { get; set; }

    private List<CrestRow> _selection = [];

    public int RemovableCount => _selection.Count(r => !r.IsBaseline);
    public string RemoveText => RemovableCount > 1 ? UiResources.F("Crest.RemoveMany", RemovableCount) : UiResources.T("Crest.Remove");

    public void SetSelection(IEnumerable<CrestRow> rows)
    {
        _selection = rows.ToList();
        OnPropertyChanged(nameof(RemovableCount));
        OnPropertyChanged(nameof(RemoveText));
        RemoveCommand.NotifyCanExecuteChanged();
    }

    public static string Describe(CrestRow r) =>
        $"{UiResources.T(r.Verdict == Verdict.Allow ? "Verdict.Allow" : "Verdict.Deny")} · {(r.Direction == Direction.Inbound ? "↓" : "↑")} {r.App} → {r.Host}{(r.Model.Port is { } p ? ":" + p : "")}";

    private bool CanRemove() => RemovableCount > 0;

    [RelayCommand(CanExecute = nameof(CanRemove))]
    private async Task Remove()
    {
        var rows = _selection.Where(r => !r.IsBaseline).ToList();
        if (rows.Count == 0) return;
        var skipped = _selection.Count - rows.Count;
        var title = rows.Count == 1 ? UiResources.T("Crest.ConfirmRemoveTitle") : UiResources.F("Crest.ConfirmRemoveManyTitle", rows.Count);
        var note = skipped > 0 ? UiResources.F("Crest.ConfirmRemoveSkipped", skipped) : null;
        var confirm = rows.Count == 1 ? UiResources.T("Crest.Remove") : UiResources.F("Crest.RemoveMany", rows.Count);
        if (!ConfirmDialog.Confirm(title, UiResources.T("Crest.ConfirmRemoveText"), confirm, DialogKind.Danger, rows.Select(Describe).ToList(), note)) return;
        var snapshot = rows.Select(r => r.Model).ToList();
        var ids = snapshot.Select(c => c.Id).ToList();
        if (ids.Count == 1) await _link.Send(JogressProtocol.Client.RemoveCrest, ids[0]);
        else await _link.Send(JogressProtocol.Client.RemoveCrests, ids);
        var text = rows.Count == 1 ? UiResources.F("Toast.Removed", rows[0].App, rows[0].Host) : UiResources.F("Toast.RemovedMany", rows.Count);
        Toast?.Invoke(text, () => _link.Send(JogressProtocol.Client.RestoreCrests, snapshot));
    }
}
