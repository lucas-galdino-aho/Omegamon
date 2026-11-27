using System.Windows;
using System.Windows.Input;
using Omegamon.Digivice.Services;

namespace Omegamon.Digivice.Views;

public enum DialogKind { Info, Warning, Danger }

public partial class ConfirmDialog : Window
{
    private const int MaxItems = 200;

    public ConfirmDialog()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => UiResources.ApplyTitleBar(this);
        MouseLeftButtonDown += (_, e) =>
        {
            if (e.ButtonState == MouseButtonState.Pressed) DragMove();
        };
    }

    public static bool Confirm(string title, string message, string confirmText, DialogKind kind = DialogKind.Warning, IReadOnlyList<string>? items = null, string? note = null) =>
        Show(title, message, confirmText, kind, items, note, true);

    public static void Inform(string title, string message, DialogKind kind = DialogKind.Warning) =>
        Show(title, message, UiResources.T("Common.Ok"), kind, null, null, false);

    private static bool Show(string title, string message, string confirmText, DialogKind kind, IReadOnlyList<string>? items, string? note, bool cancellable) =>
        Create(title, message, confirmText, kind, items, note, cancellable).ShowDialog() == true;

    internal static ConfirmDialog Create(string title, string message, string confirmText, DialogKind kind, IReadOnlyList<string>? items, string? note, bool cancellable)
    {
        var dialog = new ConfirmDialog();
        var owner = Application.Current?.MainWindow;
        if (owner is { IsVisible: true } && owner != dialog) dialog.Owner = owner;
        else
        {
            dialog.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            dialog.Topmost = true;
        }
        dialog.Setup(title, message, confirmText, kind, items, note, cancellable);
        return dialog;
    }

    private void Setup(string title, string message, string confirmText, DialogKind kind, IReadOnlyList<string>? items, string? note, bool cancellable)
    {
        TitleText.Text = title;
        MessageText.Text = message;
        ConfirmButton.Content = confirmText;
        var (glyph, brush, soft, button) = kind switch
        {
            DialogKind.Danger => ("", "Brush.Deny", "Brush.DenySoft", "Button.Deny"),
            DialogKind.Info => ("", "Brush.Info", "Brush.Surface3", "Button.Primary"),
            _ => ("", "Brush.Unknown", "Brush.UnknownSoft", "Button.Primary")
        };
        IconGlyph.Text = glyph;
        IconGlyph.SetResourceReference(System.Windows.Controls.TextBlock.ForegroundProperty, brush);
        IconBadge.SetResourceReference(System.Windows.Controls.Border.BackgroundProperty, soft);
        ConfirmButton.SetResourceReference(StyleProperty, button);
        if (items is { Count: > 0 })
        {
            ItemsList.ItemsSource = items.Count > MaxItems ? items.Take(MaxItems).Append(UiResources.F("Dialog.More", items.Count - MaxItems)).ToList() : items;
            ItemsBox.Visibility = Visibility.Visible;
        }
        if (!string.IsNullOrEmpty(note))
        {
            NoteText.Text = note;
            NoteText.Visibility = Visibility.Visible;
        }
        if (!cancellable)
        {
            CancelButton.Visibility = Visibility.Collapsed;
            ConfirmButton.IsCancel = true;
        }
        ConfirmButton.IsDefault = kind != DialogKind.Danger;
        Loaded += (_, _) => (kind == DialogKind.Danger && cancellable ? CancelButton : ConfirmButton).Focus();
    }

    private void OnConfirm(object sender, RoutedEventArgs e) => DialogResult = true;
}
