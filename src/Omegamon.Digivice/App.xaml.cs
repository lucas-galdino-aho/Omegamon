using System.ComponentModel;
using System.IO;
using System.Windows;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.ViewModels;
using Omegamon.Digivice.Views;

namespace Omegamon.Digivice;

public partial class App : Application
{
    private const string InstanceName = @"Local\Omegamon.Digivice";
    private const string ShowSignalName = @"Local\Omegamon.Digivice.Show";

    private DigiviceLink? _link;
    private ServiceLauncher? _launcher;
    private TrayIcon? _tray;
    private Mutex? _instance;
    private EventWaitHandle? _showSignal;
    private bool _exiting;

    internal static bool SuppressStartup { get; set; }
    internal static bool Exiting { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (SuppressStartup) return;

        _instance = new Mutex(true, InstanceName, out var first);
        _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, ShowSignalName);
        if (!first)
        {
            _showSignal.Set();
            _instance.Dispose();
            _instance = null;
            Shutdown();
            return;
        }

        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        DispatcherUnhandledException += (_, args) =>
        {
            Log(args.Exception);
            args.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, args) => Log(args.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            Log(args.Exception);
            args.SetObserved();
        };

        var prefs = UiPrefs.Load();
        UiResources.ApplyTheme(prefs.Theme);
        UiResources.ApplyLanguage(prefs.Language);
        _link = new DigiviceLink();
        var vm = new MainViewModel(_link, prefs);
        var window = new MainWindow(vm);
        MainWindow = window;
        var startHidden = e.Args.Contains(AutoStart.TrayArgument, StringComparer.OrdinalIgnoreCase);
        if (!startHidden) window.Show();

        var overlay = new GabumonWindow(vm.Gabumon, vm.Scale);
        vm.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.Scale)) overlay.ApplyScale(vm.Scale);
        };

        void Restore()
        {
            if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
            window.Show();
            window.Activate();
        }

        _tray = new TrayIcon(vm);
        _tray.OpenRequested += Restore;
        _tray.NavigateRequested += page =>
        {
            Restore();
            vm.NavigateCommand.Execute(page);
        };
        _tray.ExitRequested += ExitApp;

        window.Closing += (_, args) =>
        {
            if (_exiting) return;
            args.Cancel = true;
            window.Hide();
            _tray?.HintOnce();
        };

        vm.Gabumon.OpenMainRequested += () =>
        {
            Restore();
            vm.NavigateCommand.Execute("pending");
        };
        vm.Gabumon.DetailsRequested += key =>
        {
            Restore();
            vm.OpenPending(key);
        };
        vm.Gabumon.AlertDetailsRequested += key =>
        {
            Restore();
            vm.OpenAlert(key);
        };

        var signal = _showSignal;
        new Thread(() =>
        {
            try
            {
                while (signal.WaitOne())
                {
                    if (_exiting) break;
                    Dispatcher.BeginInvoke(Restore);
                }
            }
            catch (ObjectDisposedException)
            {
            }
        }) { IsBackground = true, Name = "Digivice-Show" }.Start();

        _link.Start();
        _launcher = vm.Launcher;
        _ = _launcher.EnsureRunningAsync();
    }

    private void ExitApp()
    {
        _exiting = true;
        Exiting = true;
        _showSignal?.Set();
        foreach (Window w in Windows) w.Close();
        Shutdown();
    }

    public static string LogPath { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Omegamon", "digivice.log");

    internal static void Log(Exception? ex)
    {
        if (ex == null) return;
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
            if (File.Exists(LogPath) && new FileInfo(LogPath).Length > 2_000_000) File.Delete(LogPath);
            File.AppendAllText(LogPath, $"[{DateTime.Now:O}] {ex}{Environment.NewLine}");
        }
        catch
        {
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _exiting = true;
        Exiting = true;
        _tray?.Dispose();
        var launcher = _launcher;
        var link = _link;
        Task.Run(async () =>
        {
            if (launcher != null) await launcher.StopOwnedAsync();
            if (link != null) await link.DisposeAsync();
        }).Wait(TimeSpan.FromSeconds(8));
        _showSignal?.Dispose();
        if (_instance != null)
        {
            try { _instance.ReleaseMutex(); } catch { }
            _instance.Dispose();
        }
        base.OnExit(e);
    }
}
