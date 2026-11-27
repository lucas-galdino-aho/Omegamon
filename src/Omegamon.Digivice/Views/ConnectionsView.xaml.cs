using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Digivice.Views;

public partial class ConnectionsView : UserControl
{
    private ConnectionsViewModel? _vm;
    private ScrollViewer? _scroll;

    public ConnectionsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (IsLoaded) Attach();
        };
        IsVisibleChanged += (_, _) => Sync();
        Loaded += (_, _) =>
        {
            if (_scroll == null && FindScroll(ConnGrid) is { } sv)
            {
                _scroll = sv;
                _scroll.ScrollChanged += OnScroll;
            }
            Attach();
        };
        Unloaded += (_, _) => Detach();
        ConnGrid.MouseEnter += (_, _) =>
        {
            if (_vm != null) _vm.PointerOver = true;
        };
        ConnGrid.MouseLeave += (_, _) =>
        {
            if (_vm != null) _vm.PointerOver = false;
        };
    }

    private void Attach()
    {
        Detach();
        _vm = DataContext as ConnectionsViewModel;
        if (_vm == null) return;
        _vm.ScrollToTopRequested += ScrollTop;
        Sync();
    }

    private void Detach()
    {
        if (_vm == null) return;
        _vm.ScrollToTopRequested -= ScrollTop;
        _vm.ViewActive = false;
        _vm.ScrolledAway = false;
        _vm.PointerOver = false;
        _vm = null;
    }

    private void Sync()
    {
        if (_vm != null) _vm.ViewActive = IsLoaded && IsVisible;
    }

    private void OnScroll(object sender, ScrollChangedEventArgs e)
    {
        if (_vm != null && _scroll != null) _vm.ScrolledAway = _scroll.VerticalOffset > 0.5;
    }

    private void ScrollTop() => _scroll?.ScrollToTop();

    private static ScrollViewer? FindScroll(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is ScrollViewer sv) return sv;
            if (FindScroll(child) is { } deep) return deep;
        }
        return null;
    }
}
