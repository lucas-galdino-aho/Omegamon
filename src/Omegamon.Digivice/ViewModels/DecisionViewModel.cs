using System.Net;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Core.Crests;

namespace Omegamon.Digivice.ViewModels;

public sealed partial class DecisionViewModel : ObservableObject
{
    public List<OptionItem<CrestScope>> ScopeOptions { get; } = Options.Build(
        (CrestScope.AppDestination, "Scope.AppDestination"),
        (CrestScope.App, "Scope.App"),
        (CrestScope.AppDestinationPort, "Scope.AppDestinationPort"));

    public List<OptionItem<CrestDuration>> DurationOptions { get; } = Options.Build(
        (CrestDuration.Permanent, "Duration.Permanent"),
        (CrestDuration.Once, "Duration.Once"));

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HostEnabled))]
    private OptionItem<CrestScope> _scope;

    [ObservableProperty]
    private OptionItem<CrestDuration> _duration;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(UseWildcardCommand))]
    private string _host = "";

    public DecisionViewModel()
    {
        _scope = ScopeOptions[0];
        _duration = DurationOptions[0];
    }

    public bool HostEnabled => Scope.Value != CrestScope.App;

    public void Prepare(string? fqdn, string address)
    {
        Host = string.IsNullOrWhiteSpace(fqdn) ? address : fqdn;
    }

    private bool CanUseWildcard() => !string.IsNullOrWhiteSpace(Host) && !IPAddress.TryParse(Host, out _) && !Host.StartsWith("*.", StringComparison.Ordinal);

    [RelayCommand(CanExecute = nameof(CanUseWildcard))]
    private void UseWildcard() => Host = HostPattern.SuggestWildcard(Host);

    public DecideRequest ToRequest(string key, Verdict action) => new()
    {
        PendingKey = key,
        Action = action,
        Scope = Scope.Value,
        Duration = Duration.Value,
        Host = HostEnabled ? Host : null
    };
}
