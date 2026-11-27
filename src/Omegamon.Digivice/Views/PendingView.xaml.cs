using System.Windows.Controls;

namespace Omegamon.Digivice.Views;

public partial class PendingView : UserControl
{
    public PendingView() => InitializeComponent();

    private void OnSelected(object sender, SelectionChangedEventArgs e)
    {
        if (sender is DataGrid grid && grid.SelectedItem is { } item) grid.ScrollIntoView(item);
    }
}
