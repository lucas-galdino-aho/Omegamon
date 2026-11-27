using System.Diagnostics;

namespace Omegamon.Digivice.Services;

public static class AutoStart
{
    public const string TaskName = "Omegamon Digivice";
    public const string TrayArgument = "--tray";

    public static bool Enabled() => Run($"/query /tn \"{TaskName}\"") == 0;

    public static string? Enable()
    {
        var exe = Environment.ProcessPath;
        if (exe == null) return "exe";
        var user = $"{Environment.UserDomainName}\\{Environment.UserName}";
        var code = Run($"/create /f /tn \"{TaskName}\" /tr \"\\\"{exe}\\\" {TrayArgument}\" /sc onlogon /rl highest /ru \"{user}\" /it");
        return code == 0 ? null : $"schtasks {code}";
    }

    public static string? Disable()
    {
        var code = Run($"/delete /f /tn \"{TaskName}\"");
        return code == 0 ? null : $"schtasks {code}";
    }

    private static int Run(string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("schtasks.exe", arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
            if (p == null) return -1;
            p.StandardOutput.ReadToEnd();
            p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return p.ExitCode;
        }
        catch
        {
            return -1;
        }
    }
}
