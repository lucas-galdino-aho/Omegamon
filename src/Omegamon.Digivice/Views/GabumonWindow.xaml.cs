using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Digivice.Views;

public partial class GabumonWindow : Window
{
    private const double BaseWidth = 340;
    private const double EdgeGap = 16;
    private readonly GabumonViewModel _vm;
    private bool _userMoved;
    private bool _closed;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint flags);

    [DllImport("user32.dll")]
    private static extern bool GetMonitorInfo(IntPtr monitor, ref MONITORINFO info);

    public GabumonWindow(GabumonViewModel vm, double scale)
    {
        InitializeComponent();
        _vm = vm;
        DataContext = vm;
        ApplyScale(scale);
        SourceInitialized += (_, _) =>
        {
            UiResources.ApplyTitleBar(this);
            var round = 2;
            DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, 33, ref round, sizeof(int));
        };
        SizeChanged += (_, _) =>
        {
            Place();
            UpdateBar();
        };
        LocationChanged += (_, _) =>
        {
            if (_userMoved && Mouse.LeftButton != MouseButtonState.Pressed) Place();
        };
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged += OnDisplayChanged;
        vm.PropertyChanged += OnVmChanged;
        Closing += OnClosing;
        Dispatcher.BeginInvoke(Sync);
        Closed += (_, _) =>
        {
            _closed = true;
            vm.PropertyChanged -= OnVmChanged;
            Microsoft.Win32.SystemEvents.DisplaySettingsChanged -= OnDisplayChanged;
        };
    }

    public void ApplyScale(double scale)
    {
        Root.LayoutTransform = new ScaleTransform(scale, scale);
        Width = BaseWidth * scale;
        UpdateBar();
    }

    public void Sync()
    {
        if (_closed) return;
        var show = _vm.HasAnything && _vm.Mode != OverlayMode.Off;
        if (show && !IsVisible)
        {
            Show();
            Place();
        }
        else if (!show && IsVisible)
        {
            Hide();
            _userMoved = false;
        }
    }

    private void OnVmChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(GabumonViewModel.HasCurrent) or nameof(GabumonViewModel.HasAnything) or nameof(GabumonViewModel.HasAlert) or nameof(GabumonViewModel.Current) or nameof(GabumonViewModel.Mode) or "") Sync();
        if (e.PropertyName is nameof(GabumonViewModel.CountdownFraction) or "") UpdateBar();
    }

    private void UpdateBar() => Bar.Width = Math.Max(0, (Bar.Parent as FrameworkElement)?.ActualWidth * _vm.CountdownFraction ?? 0);

    private void OnDisplayChanged(object? sender, EventArgs e) => Dispatcher.BeginInvoke(Place);

    private void Place()
    {
        if (!IsVisible) return;
        var area = WorkArea();
        MaxHeight = Math.Max(160, area.Height - EdgeGap * 2);
        var width = ActualWidth > 0 ? ActualWidth : Width;
        var height = ActualHeight > 0 ? ActualHeight : 0;
        if (!_userMoved)
        {
            Left = area.Right - width - EdgeGap;
            Top = area.Bottom - height - EdgeGap;
            return;
        }
        Left = Math.Clamp(Left, area.Left, Math.Max(area.Left, area.Right - width));
        Top = Math.Clamp(Top, area.Top, Math.Max(area.Top, area.Bottom - height));
    }

    private Rect WorkArea()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        var source = PresentationSource.FromVisual(this);
        if (hwnd == IntPtr.Zero || source?.CompositionTarget == null) return SystemParameters.WorkArea;
        var info = new MONITORINFO { cbSize = Marshal.SizeOf<MONITORINFO>() };
        if (!GetMonitorInfo(MonitorFromWindow(hwnd, 2), ref info)) return SystemParameters.WorkArea;
        var toDip = source.CompositionTarget.TransformFromDevice;
        var topLeft = toDip.Transform(new Point(info.rcWork.Left, info.rcWork.Top));
        var bottomRight = toDip.Transform(new Point(info.rcWork.Right, info.rcWork.Bottom));
        return new Rect(topLeft, bottomRight);
    }

    private void OnDrag(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState != MouseButtonState.Pressed) return;
        DragMove();
        _userMoved = true;
        Place();
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (!App.Exiting && Application.Current?.MainWindow is { } main && main != this)
        {
            e.Cancel = true;
            if (_vm.LaterCommand.CanExecute(null)) _vm.LaterCommand.Execute(null);
        }
    }
}
