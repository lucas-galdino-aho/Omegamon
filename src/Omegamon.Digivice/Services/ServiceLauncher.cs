using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using Omegamon.Jogress;

namespace Omegamon.Digivice.Services;

public enum LaunchState { Connecting, StartingWindowsService, StartingLocal, NotFound, Failed }

public sealed class ServiceLauncher(DigiviceLink link)
{
    public const string WindowsServiceName = "Omegamon";
    public const string ServiceExe = "omegamon-service.exe";

    private Process? _owned;
    private StreamWriter? _log;

    public static string LogPath { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Omegamon", "omegamon-service.log");

    public LaunchState State { get; private set; } = LaunchState.Connecting;
    public string? Error { get; private set; }
    public bool OwnsService => _owned is { HasExited: false };

    public event Action? StateChanged;

    public async Task EnsureRunningAsync()
    {
        if (await WaitConnected(TimeSpan.FromSeconds(1.5))) return;
        try
        {
            if (TryStartWindowsService()) return;
            StartLocal();
        }
        catch (Exception ex)
        {
            Set(LaunchState.Failed, ex.Message);
        }
    }

    private bool TryStartWindowsService()
    {
        var service = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName.Equals(WindowsServiceName, StringComparison.OrdinalIgnoreCase));
        if (service == null) return false;
        using (service)
        {
            if (service.Status is ServiceControllerStatus.Stopped or ServiceControllerStatus.Paused)
            {
                Set(LaunchState.StartingWindowsService);
                service.Start();
            }
        }
        return true;
    }

    public static string ServiceExePath
    {
        get
        {
            var installed = Path.Combine(AppContext.BaseDirectory, "service", ServiceExe);
            return File.Exists(installed) ? installed : Path.Combine(AppContext.BaseDirectory, ServiceExe);
        }
    }

    private void StartLocal()
    {
        var exe = ServiceExePath;
        if (!File.Exists(exe))
        {
            Set(LaunchState.NotFound, exe);
            return;
        }
        Set(LaunchState.StartingLocal);
        Directory.CreateDirectory(Path.GetDirectoryName(LogPath)!);
        _log = new StreamWriter(new FileStream(LogPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
        var p = new Process
        {
            StartInfo = new ProcessStartInfo(exe, $"run --parent {Environment.ProcessId}")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(exe)!
            },
            EnableRaisingEvents = true
        };
        p.OutputDataReceived += (_, e) => Write(e.Data);
        p.ErrorDataReceived += (_, e) => Write(e.Data);
        p.Exited += (_, _) =>
        {
            var code = SafeExitCode(p);
            Write($"exited with code {code}");
            if (!link.IsConnected || State == LaunchState.StartingLocal)
                System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => Set(LaunchState.Failed, $"exit code {code}"));
        };
        if (!p.Start())
        {
            Set(LaunchState.Failed, exe);
            return;
        }
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        _owned = p;
    }

    public async Task StopOwnedAsync()
    {
        var p = _owned;
        if (p == null || p.HasExited) return;
        try
        {
            if (link.IsConnected) await link.Send(JogressProtocol.Client.StopService);
            if (!p.WaitForExit(5000)) p.Kill(true);
        }
        catch
        {
        }
    }

    private void Write(string? line)
    {
        if (line == null) return;
        try
        {
            lock (this) _log?.WriteLine(line);
        }
        catch { }
    }

    private static int SafeExitCode(Process p)
    {
        try { return p.ExitCode; } catch { return -1; }
    }

    private async Task<bool> WaitConnected(TimeSpan timeout)
    {
        var until = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < until)
        {
            if (link.IsConnected) return true;
            await Task.Delay(100);
        }
        return link.IsConnected;
    }

    private void Set(LaunchState state, string? error = null)
    {
        State = state;
        Error = error;
        StateChanged?.Invoke();
    }
}
