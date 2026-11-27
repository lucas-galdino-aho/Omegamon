using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Omegamon.Digivice.Services;

public static class UiResources
{
    public static readonly string[] Languages = ["pt-BR", "en"];
    public static readonly string[] Themes = ["Dark", "Light", "Garuru"];

    private static ResourceDictionary? _themeDictionary;
    private static ResourceDictionary? _stringsDictionary;

    public static string Language { get; private set; } = "pt-BR";
    public static string Theme { get; private set; } = "Dark";

    public static event Action? LanguageChanged;
    public static event Action? ThemeChanged;

    public static void ApplyLanguage(string lang)
    {
        if (!Languages.Contains(lang)) lang = Languages[0];
        Swap(ref _stringsDictionary, Pack($"Strings/{lang}.xaml"), _themeDictionary == null ? 0 : 1);
        Language = lang;
        LanguageChanged?.Invoke();
    }

    public static void ApplyTheme(string theme)
    {
        if (!Themes.Contains(theme)) theme = Themes[0];
        Swap(ref _themeDictionary, Pack($"Themes/{theme}.xaml"), 0);
        Theme = theme;
        foreach (Window w in Application.Current.Windows) ApplyTitleBar(w);
        ThemeChanged?.Invoke();
    }

    public static string T(string key) => Application.Current?.TryFindResource(key) as string ?? key;

    public static string F(string key, params object?[] args) => string.Format(T(key), args);

    private static Uri Pack(string path) => new($"pack://application:,,,/Omegamon;component/{path}", UriKind.Absolute);

    private static void Swap(ref ResourceDictionary? current, Uri source, int position)
    {
        var merged = Application.Current.Resources.MergedDictionaries;
        var next = new ResourceDictionary { Source = source };
        var index = current == null ? -1 : merged.IndexOf(current);
        if (index >= 0) merged[index] = next;
        else merged.Insert(Math.Min(position, merged.Count), next);
        current = next;
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    public static void ApplyTitleBar(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;
        var dark = Theme == "Light" ? 0 : 1;
        DwmSetWindowAttribute(hwnd, 20, ref dark, sizeof(int));
    }
}
