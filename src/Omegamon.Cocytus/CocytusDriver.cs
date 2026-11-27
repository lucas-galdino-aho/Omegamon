using System.Diagnostics;
using Microsoft.Win32;

namespace Omegamon.Cocytus;

public static class CocytusDriver
{
    public static bool Installed()
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{CocytusProtocol.ServiceName}");
        return key != null;
    }

    public static string? BesideExecutable()
    {
        var dir = Path.GetDirectoryName(Environment.ProcessPath);
        if (dir == null) return null;
        var path = Path.Combine(dir, CocytusProtocol.DriverFile);
        return File.Exists(path) ? path : null;
    }

    public static int Install(string sysPath) =>
        Sc($"create {CocytusProtocol.ServiceName} type= kernel start= demand error= normal binPath= \"{sysPath}\" DisplayName= \"Omegamon Cocytus\"");

    public static bool EnsureStarted()
    {
        if (CocytusClient.DeviceAvailable()) return true;
        if (!Installed()) return false;
        Sc($"start {CocytusProtocol.ServiceName}");
        for (var i = 0; i < 20; i++)
        {
            if (CocytusClient.DeviceAvailable()) return true;
            Thread.Sleep(100);
        }
        return false;
    }

    public static int Stop() => Sc($"stop {CocytusProtocol.ServiceName}");

    public static int Uninstall()
    {
        Stop();
        return Sc($"delete {CocytusProtocol.ServiceName}");
    }

    private static int Sc(string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo("sc.exe", arguments) { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true });
        if (p == null) return -1;
        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return p.ExitCode;
    }
}
