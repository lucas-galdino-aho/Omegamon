using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed partial class PendingViewModel : GroupedList
{
    private readonly DigiviceLink _link;

    public ObservableCollection<PendingFlow> Items { get; } = [];
    public override ICollectionView View { get; }

    [ObservableProperty] private bool _suspiciousOnly;
    public DecisionViewModel Decision { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    [NotifyCanExecuteChangedFor(nameof(AllowCommand), nameof(DenyCommand), nameof(DismissCommand))]
    private PendingFlow? _selected;

    public PendingViewModel(DigiviceLink link, ConnectionGrouping grouping = ConnectionGrouping.None)
        : base(ConnectionGrouping.None, ConnectionGrouping.App, ConnectionGrouping.Destination, ConnectionGrouping.Address, ConnectionGrouping.Owner,
            ConnectionGrouping.Country, ConnectionGrouping.Port, ConnectionGrouping.Direction)
    {
        _link = link;
        Payload = new PayloadViewModel(link);
        View = CollectionViewSource.GetDefaultView(Items);
        View.Filter = o => !SuspiciousOnly || o is PendingFlow { IsSuspicious: true };
        SetGrouping(grouping);
        UiResources.LanguageChanged += () =>
        {
            if (IsGrouped) View.Refresh();
        };
    }

    partial void OnSuspiciousOnlyChanged(bool value) => View.Refresh();

    public PayloadViewModel Payload { get; }
    public AdviceViewModel? Advice { get; set; }

    public Action<string, Func<Task>?>? Toast { get; init; }

    public bool HasSelection => Selected != null;
    public bool IsEmpty => Items.Count == 0;

    public event Action? CountChanged;

    public void Reveal(string key)
    {
        if (Items.FirstOrDefault(p => p.Key == key) is not { } flow) return;
        if (SuspiciousOnly && !flow.IsSuspicious) SuspiciousOnly = false;
        Selected = flow;
    }

    public void Update(List<PendingFlow> list)
    {
        var selectedKey = Selected?.Key;
        var incoming = list.DistinctBy(p => p.Key).ToList();
        var keys = incoming.Select(p => p.Key).ToHashSet();
        var seen = new HashSet<string>();
        for (var i = Items.Count - 1; i >= 0; i--)
            if (!keys.Contains(Items[i].Key) || !seen.Add(Items[i].Key)) Items.RemoveAt(i);
        var index = new Dictionary<string, int>();
        for (var i = 0; i < Items.Count; i++) index[Items[i].Key] = i;
        var added = new List<PendingFlow>();
        var regroup = false;
        foreach (var p in incoming.OrderBy(p => p.LastSeen))
        {
            if (index.TryGetValue(p.Key, out var i))
            {
                var row = Items[i];
                var wasSuspicious = row.IsSuspicious;
                if (row.Apply(p) && SuspiciousOnly && wasSuspicious != row.IsSuspicious) regroup = true;
            }
            else added.Add(p);
        }
        foreach (var p in added) Items.Insert(0, p);
        if (regroup) View.Refresh();
        if (selectedKey != null) Selected = Items.FirstOrDefault(p => p.Key == selectedKey) ?? Items.FirstOrDefault();
        else if (Selected == null && Items.Count > 0) Selected = Items[0];
        OnPropertyChanged(nameof(IsEmpty));
        RefreshStats();
        CountChanged?.Invoke();
    }

    partial void OnSelectedChanged(PendingFlow? oldValue, PendingFlow? newValue)
    {
        if (newValue != null && newValue.Key != oldValue?.Key) Decision.Prepare(newValue.Fqdn, newValue.RemoteAddress);
        if (newValue?.Key != oldValue?.Key) Advice?.Target(newValue?.Key, newValue, null);
        Payload.Target(newValue?.RemoteAddress, newValue?.RemotePort ?? 0, newValue?.LocalPort ?? 0, newValue?.Transport ?? Transport.Any, newValue?.LastSeen);
    }

    private bool CanAct() => Selected != null;

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task Allow() => Send(Verdict.Allow);

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task Deny() => Send(Verdict.Deny);

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task Dismiss() => _link.Send(JogressProtocol.Client.DismissPending, Selected!.Key);

    private async Task Send(Verdict action)
    {
        var p = Selected!;
        var request = Decision.ToRequest(p.Key, action);
        request.CrestId = Guid.NewGuid();
        await _link.Send(JogressProtocol.Client.Decide, request);
        var id = request.CrestId.Value;
        var target = request.Host ?? UiResources.T("Crest.AnyHost");
        Toast?.Invoke(UiResources.F("Toast.Created", UiResources.T(action == Verdict.Allow ? "Verdict.Allow" : "Verdict.Deny"), p.AppName, target),
            () => _link.Send(JogressProtocol.Client.RemoveCrest, id));
    }
}
