using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Digivice.Views;

public partial class SettingsView : UserControl
{
    private SettingsViewModel? _vm;

    public SettingsView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (IsLoaded) Attach();
        };
        Loaded += (_, _) => Attach();
        Unloaded += (_, _) => Detach();
    }

    private void Attach()
    {
        Detach();
        _vm = DataContext as SettingsViewModel;
        if (_vm == null) return;
        _vm.PropertyChanged += OnVmChanged;
        UpdateKeyState();
    }

    private void Detach()
    {
        if (_vm != null) _vm.PropertyChanged -= OnVmChanged;
        _vm = null;
    }

    private void OnVmChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_vm == null) return;
        if (e.PropertyName is nameof(SettingsViewModel.ApiKey) or "" && _vm.ApiKey.Length == 0 && KeyBox.Password.Length > 0) KeyBox.Clear();
        if (e.PropertyName is nameof(SettingsViewModel.AiApiKey) or "" && _vm.AiApiKey.Length == 0 && AiKeyBox.Password.Length > 0) AiKeyBox.Clear();
        if (e.PropertyName is nameof(SettingsViewModel.ReputationKeySet) or "") UpdateKeyState();
    }

    private void UpdateKeyState()
    {
        if (_vm != null) KeyState.Text = (string)FindResource(_vm.ReputationKeySet ? "Settings.KeyStored" : "Settings.KeyMissing");
    }

    private void OnKeyChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is SettingsViewModel vm) vm.ApiKey = KeyBox.Password;
    }

    private void OnAiKeyChanged(object sender, RoutedEventArgs e)
    {
        if (DataContext is SettingsViewModel vm) vm.AiApiKey = AiKeyBox.Password;
    }
}
