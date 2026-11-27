using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;

namespace Omegamon.Digivice.ViewModels;

public abstract partial class GroupedList : ObservableObject
{
    private readonly HashSet<string> _collapsed = [];
    private readonly Dictionary<string, int[]> _stats = [];

    protected GroupedList(params ConnectionGrouping[] modes)
    {
        GroupOptions = Options.Build(modes.Select(m => (m, "Group." + m)).ToArray());
        _grouping = GroupOptions[0];
    }

    public abstract ICollectionView View { get; }
    public List<OptionItem<ConnectionGrouping>> GroupOptions { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsGrouped))]
    private OptionItem<ConnectionGrouping> _grouping;

    [ObservableProperty] private int _collapseVersion;
    [ObservableProperty] private int _statsVersion;

    public bool IsGrouped => Grouping.Value != ConnectionGrouping.None;
    public event Action<ConnectionGrouping>? GroupingChanged;

    public void SetGrouping(ConnectionGrouping mode) => Grouping = GroupOptions.FirstOrDefault(o => o.Value == mode) ?? GroupOptions[0];

    private static string CollapseKey(object? name) => name switch
    {
        null => "",
        Enum e => e.GetType().Name + "." + e,
        _ => name.ToString() ?? ""
    };

    public bool IsCollapsed(object? name) => _collapsed.Contains(CollapseKey(name));

    public int CountOf(object? name, Verdict verdict) =>
        _stats.TryGetValue(CollapseKey(name), out var c) ? c[(int)verdict] : 0;

    partial void OnGroupingChanged(OptionItem<ConnectionGrouping> value)
    {
        ApplyGrouping();
        GroupingChanged?.Invoke(value.Value);
    }

    protected void ApplyGrouping()
    {
        _collapsed.Clear();
        using (View.DeferRefresh())
        {
            View.GroupDescriptions.Clear();
            if (IsGrouped)
                View.GroupDescriptions.Add(new PropertyGroupDescription(null, new ConnectionGroupKey(Grouping.Value)) { CustomSort = GroupNameComparer.Instance });
        }
        CollapseVersion++;
        RefreshStats();
    }

    protected virtual Verdict? VerdictOf(object item) => null;

    protected void RefreshStats()
    {
        if (!IsGrouped || View.Groups == null) return;
        _stats.Clear();
        foreach (var g in View.Groups.OfType<CollectionViewGroup>())
        {
            var counts = new int[3];
            foreach (var item in g.Items)
                if (VerdictOf(item) is { } v && (int)v is >= 0 and < 3) counts[(int)v]++;
            _stats[CollapseKey(g.Name)] = counts;
        }
        StatsVersion++;
    }

    [RelayCommand]
    private void ToggleGroup(object? name)
    {
        var key = CollapseKey(name);
        if (!_collapsed.Remove(key)) _collapsed.Add(key);
        CollapseVersion++;
    }

    [RelayCommand]
    private void CollapseAll()
    {
        foreach (var g in View.Groups?.OfType<CollectionViewGroup>() ?? []) _collapsed.Add(CollapseKey(g.Name));
        CollapseVersion++;
    }

    [RelayCommand]
    private void ExpandAll()
    {
        _collapsed.Clear();
        CollapseVersion++;
    }
}
