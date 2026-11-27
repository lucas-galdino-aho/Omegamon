using System.Windows;
using System.Windows.Input;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Digivice;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;

    public MainWindow(MainViewModel vm)
    {
        InitializeComponent();
        _vm = vm;
        DataContext = vm;
        var area = SystemParameters.WorkArea;
        Width = Math.Min(area.Width, Math.Max(MinWidth, vm.Prefs.WindowWidth));
        Height = Math.Min(area.Height, Math.Max(MinHeight, vm.Prefs.WindowHeight));
        SourceInitialized += (_, _) => UiResources.ApplyTitleBar(this);
        Closing += (_, _) =>
        {
            if (WindowState == WindowState.Normal)
            {
                _vm.Prefs.WindowWidth = ActualWidth;
                _vm.Prefs.WindowHeight = ActualHeight;
            }
            _vm.Prefs.Save();
        };
        PreviewMouseWheel += OnWheel;
    }

    private void OnWheel(object sender, MouseWheelEventArgs e)
    {
        if (Keyboard.Modifiers != ModifierKeys.Control) return;
        if (e.Delta > 0) _vm.ZoomInCommand.Execute(null);
        else _vm.ZoomOutCommand.Execute(null);
        e.Handled = true;
    }
}
