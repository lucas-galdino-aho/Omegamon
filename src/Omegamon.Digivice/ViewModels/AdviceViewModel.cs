using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed class AdviceStore
{
    private const int Max = 600;
    private readonly Dictionary<string, AiAdvice> _items = [];

    public event Action<string>? Changed;

    public AiAdvice? Get(string? key) => key != null && _items.TryGetValue(key, out var a) ? a : null;

    public void Set(AiAdvice advice)
    {
        _items[advice.Key] = advice;
        if (_items.Count > Max)
            foreach (var old in _items.Values.OrderBy(a => a.At).Take(_items.Count - Max).ToList()) _items.Remove(old.Key);
        Changed?.Invoke(advice.Key);
    }

    public void Load(IEnumerable<AiAdvice> list)
    {
        _items.Clear();
        foreach (var a in list) _items[a.Key] = a;
        Changed?.Invoke("");
    }
}

public sealed partial class AdviceViewModel : ObservableObject
{
    private readonly DigiviceLink _link;
    private readonly AdviceStore _store;
    private readonly Func<bool> _ready;
    private string? _key;
    private PendingFlow? _pending;
    private ConnectionEvent? _event;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsRunning), nameof(HasResult), nameof(HasError), nameof(ErrorText), nameof(VerdictKind), nameof(VerdictText),
        nameof(ConfidenceText), nameof(Summary), nameof(Reasons), nameof(Check), nameof(HasCheck), nameof(MetaText), nameof(SentJson), nameof(AnalyzeLabel), nameof(ShowIdle))]
    [NotifyCanExecuteChangedFor(nameof(AnalyzeCommand))]
    private AiAdvice? _current;

    [ObservableProperty] private bool _showSent;

    public AdviceViewModel(DigiviceLink link, AdviceStore store, Func<bool> ready)
    {
        _link = link;
        _store = store;
        _ready = ready;
        store.Changed += key =>
        {
            if (_key != null && (key.Length == 0 || key == _key)) Current = _store.Get(_key);
        };
        UiResources.LanguageChanged += () => OnPropertyChanged(string.Empty);
    }

    public bool HasTarget => _key != null;
    public bool Ready => _ready();
    public bool NotReady => !Ready;
    public bool IsRunning => Current?.Running == true;
    public bool HasError => Current is { Running: false, Error: not null };
    public bool HasResult => Current is { Running: false, Error: null };
    public bool ShowIdle => Current == null;
    public string VerdictKind => Current?.Verdict.ToString() ?? "";
    public string VerdictText => Current == null ? "" : UiResources.T("Ai.Verdict." + Current.Verdict);
    public string ConfidenceText => Current == null ? "" : UiResources.F("Ai.Confidence", UiResources.T("Ai.Confidence." + Current.Confidence));
    public string Summary => Current?.Summary ?? "";
    public List<string> Reasons => Current?.Reasons ?? [];
    public string? Check => Current?.Check;
    public bool HasCheck => !string.IsNullOrWhiteSpace(Current?.Check);
    public string? SentJson => Current?.SentJson;
    public string AnalyzeLabel => UiResources.T(Current is { Running: false } ? "Ai.AnalyzeAgain" : "Ai.Analyze");

    public string ErrorText
    {
        get
        {
            if (Current?.Error is not { } e) return "";
            var key = "Ai.Error." + (e.Contains(':') ? e[..e.IndexOf(':')] : e.StartsWith("http-") ? "http" : e);
            var text = UiResources.T(key);
            return text == key ? UiResources.F("Ai.Error.generic", e) : text;
        }
    }

    public string MetaText => Current == null ? "" : string.Join(" · ", new[]
    {
        Current.Model,
        Current.Auto ? UiResources.T("Ai.Auto") : null,
        Current.At.ToString("HH:mm")
    }.Where(s => !string.IsNullOrEmpty(s)));

    public void Target(string? key, PendingFlow? pending, ConnectionEvent? ev)
    {
        _key = string.IsNullOrEmpty(key) ? null : key;
        _pending = pending;
        _event = ev;
        ShowSent = false;
        Current = _store.Get(_key);
        OnPropertyChanged(nameof(HasTarget));
        RefreshReady();
    }

    public void RefreshReady()
    {
        OnPropertyChanged(nameof(Ready));
        OnPropertyChanged(nameof(NotReady));
        AnalyzeCommand.NotifyCanExecuteChanged();
    }

    private bool CanAnalyze() => _key != null && !IsRunning && Ready;

    [RelayCommand(CanExecute = nameof(CanAnalyze))]
    private Task Analyze()
    {
        var key = _key!;
        Current = new AiAdvice { Key = key, Running = true };
        return _link.Send(JogressProtocol.Client.AnalyzeAi, new AiAnalyzeRequest
        {
            Key = key,
            PendingKey = _pending?.Key,
            Event = _pending == null ? _event : null,
            Language = UiResources.Language
        });
    }

    [RelayCommand]
    private void ToggleSent() => ShowSent = !ShowSent;
}
