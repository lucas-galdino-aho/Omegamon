using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.Digivice.Services;

namespace Omegamon.Digivice.Views;

public partial class CrestEditorWindow : Window
{
    public Crest? Result { get; private set; }

    public CrestEditorWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => UiResources.ApplyTitleBar(this);
    }

    private void OnBrowse(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "*.exe|*.exe", CheckFileExists = true };
        if (dlg.ShowDialog(this) == true) AppBox.Text = dlg.FileName;
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        var app = AppBox.Text.Trim().Trim('"');
        if (app.Length > 0 && !app.Equals("System", StringComparison.OrdinalIgnoreCase) && !File.Exists(app))
        {
            ErrorText.Text = UiResources.T("Editor.AppMissing");
            return;
        }
        var host = HostBox.Text.Trim();
        if (host.Length > 0 && host.Contains('/') && !HostPattern.TryParseNetwork(host, out _))
        {
            ErrorText.Text = UiResources.T("Editor.HostInvalid");
            return;
        }
        int? port = null;
        if (PortBox.Text.Trim().Length > 0)
        {
            if (!int.TryParse(PortBox.Text.Trim(), out var p) || p is < 1 or > 65535)
            {
                ErrorText.Text = UiResources.T("Editor.PortInvalid");
                return;
            }
            port = p;
        }
        if (app.Length == 0 && host.Length == 0 && port == null && ActAllow.IsChecked == true)
        {
            ErrorText.Text = UiResources.T("Editor.TooBroad");
            return;
        }
        var transport = ((ProtoBox.SelectedItem as ComboBoxItem)?.Tag as string) switch
        {
            "Tcp" => Transport.Tcp,
            "Udp" => Transport.Udp,
            _ => Transport.Any
        };
        var inbound = DirIn.IsChecked == true;
        Result = new Crest
        {
            Name = app.Length > 0 ? Path.GetFileName(app) : host.Length > 0 ? host : UiResources.T("Crest.AnyApp"),
            Action = ActDeny.IsChecked == true ? Verdict.Deny : Verdict.Allow,
            Direction = inbound ? Direction.Inbound : Direction.Outbound,
            AppPath = app.Length > 0 ? app : null,
            Host = host.Length > 0 ? host : null,
            Port = inbound ? null : port,
            LocalPort = inbound ? port : null,
            Transport = transport,
            Duration = DurOnce.IsChecked == true ? CrestDuration.Once : CrestDuration.Permanent,
            Source = CrestSource.Manual
        };
        DialogResult = true;
    }
}
