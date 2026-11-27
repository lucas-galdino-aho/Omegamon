using System.Windows.Controls;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Digivice.Views;

public partial class CrestsView : UserControl
{
    public CrestsView() => InitializeComponent();

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DataContext is CrestsViewModel vm) vm.SetSelection(RulesGrid.SelectedItems.OfType<CrestRow>());
    }
}
