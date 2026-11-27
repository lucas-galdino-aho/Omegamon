using CommunityToolkit.Mvvm.ComponentModel;
using Omegamon.Digivice.Services;

namespace Omegamon.Digivice.ViewModels;

public sealed class OptionItem<T>(T value, string key, bool literal = false) : ObservableObject
{
    public T Value { get; } = value;
    public string Key { get; } = key;
    public string Label => literal ? Key : UiResources.T(Key);

    public void Refresh() => OnPropertyChanged(nameof(Label));

    public override string ToString() => Label;
}

public static class Options
{
    public static List<OptionItem<T>> Build<T>(params (T Value, string Key)[] items)
    {
        var list = items.Select(i => new OptionItem<T>(i.Value, i.Key)).ToList();
        UiResources.LanguageChanged += () => list.ForEach(o => o.Refresh());
        return list;
    }
}
