using System.Runtime.InteropServices;
using Omegamon.Digivice.ViewModels;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace Omegamon.Digivice.Services;

public enum TrayState { Disconnected, Monitor, Enforce, Attention }

public sealed class TrayIcon : IDisposable
{
    private readonly Forms.NotifyIcon _icon = new();
    private readonly MainViewModel _vm;
    private IntPtr _handle;
    private TrayState? _state;
    private bool _hintShown;
    private bool _disposed;

    public event Action? OpenRequested;
    public event Action<string>? NavigateRequested;
    public event Action? ExitRequested;

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);

    public TrayIcon(MainViewModel vm)
    {
        _vm = vm;
        _icon.MouseClick += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Left) OpenRequested?.Invoke();
        };
        BuildMenu();
        UiResources.LanguageChanged += BuildMenu;
        vm.PropertyChanged += OnVmChanged;
        Refresh();
        _icon.Visible = true;
    }

    private void OnVmChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e) => Refresh();

    public void Refresh()
    {
        if (_disposed) return;
        var state = !_vm.Connected ? TrayState.Disconnected
            : _vm.Pending.Items.Any(p => p.HeldCount > 0) || _vm.Alerts.HasAlerts ? TrayState.Attention
            : _vm.IsEnforce ? TrayState.Enforce
            : TrayState.Monitor;
        if (state != _state)
        {
            _state = state;
            SetIcon(state);
        }
        var text = _vm.Connected
            ? UiResources.F("Tray.Tooltip", _vm.ModeText, _vm.Pending.Items.Count, _vm.Alerts.Items.Count)
            : UiResources.T("Tray.Disconnected");
        _icon.Text = text.Length > 120 ? text[..120] : text;
    }

    public void HintOnce()
    {
        if (_hintShown) return;
        _hintShown = true;
        _icon.ShowBalloonTip(4000, "Omegamon", UiResources.T("Tray.StillRunning"), Forms.ToolTipIcon.Info);
    }

    private void BuildMenu()
    {
        if (_disposed) return;
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add(UiResources.T("Tray.Open"), null, (_, _) => OpenRequested?.Invoke());
        menu.Items.Add(UiResources.T("Nav.Pending"), null, (_, _) => NavigateRequested?.Invoke("pending"));
        menu.Items.Add(UiResources.T("Nav.Connections"), null, (_, _) => NavigateRequested?.Invoke("connections"));
        menu.Items.Add(new Forms.ToolStripSeparator());
        var overlay = new Forms.ToolStripMenuItem(UiResources.T("Settings.Overlay"));
        foreach (var option in _vm.Settings.OverlayOptions)
        {
            var item = new Forms.ToolStripMenuItem(option.Label) { Checked = _vm.Gabumon.Mode == option.Value };
            item.Click += (_, _) => _vm.Settings.Overlay = option;
            overlay.DropDownItems.Add(item);
        }
        overlay.DropDownOpening += (_, _) =>
        {
            for (var i = 0; i < overlay.DropDownItems.Count; i++)
                if (overlay.DropDownItems[i] is Forms.ToolStripMenuItem mi) mi.Checked = _vm.Gabumon.Mode == _vm.Settings.OverlayOptions[i].Value;
        };
        menu.Items.Add(overlay);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add(UiResources.T("Tray.Exit"), null, (_, _) => ExitRequested?.Invoke());
        var old = _icon.ContextMenuStrip;
        _icon.ContextMenuStrip = menu;
        old?.Dispose();
    }

    private void SetIcon(TrayState state)
    {
        var color = state switch
        {
            TrayState.Monitor => Drawing.Color.FromArgb(0x0C, 0xA3, 0x0C),
            TrayState.Enforce => Drawing.Color.FromArgb(0xF2, 0x8C, 0x28),
            TrayState.Attention => Drawing.Color.FromArgb(0xFA, 0xB2, 0x19),
            _ => Drawing.Color.FromArgb(0xD0, 0x3B, 0x3B)
        };
        using var bmp = new Drawing.Bitmap(32, 32);
        using (var g = Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = Drawing.Drawing2D.SmoothingMode.AntiAlias;
            g.TextRenderingHint = Drawing.Text.TextRenderingHint.AntiAliasGridFit;
            using var path = new Drawing.Drawing2D.GraphicsPath();
            const int r = 8;
            path.AddArc(0, 0, r * 2, r * 2, 180, 90);
            path.AddArc(31 - r * 2, 0, r * 2, r * 2, 270, 90);
            path.AddArc(31 - r * 2, 31 - r * 2, r * 2, r * 2, 0, 90);
            path.AddArc(0, 31 - r * 2, r * 2, r * 2, 90, 90);
            path.CloseFigure();
            using var fill = new Drawing.SolidBrush(color);
            g.FillPath(fill, path);
            using var font = new Drawing.Font("Segoe UI", 17, Drawing.FontStyle.Bold, Drawing.GraphicsUnit.Pixel);
            using var ink = new Drawing.SolidBrush(state == TrayState.Attention ? Drawing.Color.FromArgb(0x0B, 0x0B, 0x0B) : Drawing.Color.White);
            var size = g.MeasureString("Ω", font);
            g.DrawString("Ω", font, ink, (32 - size.Width) / 2, (32 - size.Height) / 2);
        }
        var handle = bmp.GetHicon();
        var icon = Drawing.Icon.FromHandle(handle);
        var previous = _icon.Icon;
        var previousHandle = _handle;
        _icon.Icon = icon;
        _handle = handle;
        previous?.Dispose();
        if (previousHandle != IntPtr.Zero) DestroyIcon(previousHandle);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        UiResources.LanguageChanged -= BuildMenu;
        _vm.PropertyChanged -= OnVmChanged;
        _icon.Visible = false;
        _icon.ContextMenuStrip?.Dispose();
        _icon.Icon?.Dispose();
        _icon.Dispose();
        if (_handle != IntPtr.Zero) DestroyIcon(_handle);
        _handle = IntPtr.Zero;
    }
}
