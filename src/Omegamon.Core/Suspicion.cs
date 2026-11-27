namespace Omegamon.Core;

public static class Suspicion
{
    public const int AbuseThreshold = 25;

    private static readonly HashSet<string> LivingOffTheLand = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
        "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msiexec.exe",
        "wmic.exe", "forfiles.exe", "hh.exe", "cmstp.exe", "odbcconf.exe", "esentutl.exe", "expand.exe", "curl.exe", "bash.exe", "wsl.exe"
    };

    private static readonly HashSet<int> BadPorts = [1337, 4444, 5555, 6666, 6667, 6668, 6669, 6697, 9001, 9030, 9050, 9150, 12345, 31337, 54321];

    private static readonly HashSet<int> CommonPorts = [20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5228, 8080, 8443];

    private static readonly string[] UserWritable =
    [
        @"\appdata\local\temp\", @"\windows\temp\", @"\downloads\", @"\users\public\", @"\$recycle.bin\", @"\appdata\roaming\microsoft\windows\start menu\programs\startup\"
    ];

    public static List<string>? Evaluate(Direction direction, string? appPath, string? appName, ProcessInfo? process, IpIntel? intel, int remotePort, string? fqdn)
    {
        var reasons = new List<string>(3);
        var publicRemote = intel?.Category == AddressCategory.Public;
        var path = (appPath ?? process?.Path ?? "").Replace('/', '\\');
        var name = appName ?? process?.Name ?? Path.GetFileName(path);

        if (intel?.AbuseScore is >= AbuseThreshold) reasons.Add("abuse");
        if (process?.Signature == SignatureState.Invalid) reasons.Add("bad-signature");
        else if (process?.Signature == SignatureState.NotEmbedded && path.Length > 0 && !IsSystemLocation(path)) reasons.Add("unsigned");
        if (path.Length > 0 && UserWritable.Any(u => path.Contains(u, StringComparison.OrdinalIgnoreCase))) reasons.Add("user-writable");
        if (publicRemote && direction == Direction.Outbound && !string.IsNullOrEmpty(name) && LivingOffTheLand.Contains(name)) reasons.Add("lolbin");
        if (publicRemote && BadPorts.Contains(remotePort)) reasons.Add("bad-port");
        if (publicRemote && direction == Direction.Outbound && string.IsNullOrEmpty(fqdn) && (intel?.Names.Length ?? 0) == 0 && !CommonPorts.Contains(remotePort)) reasons.Add("raw-ip");
        if (publicRemote && direction == Direction.Inbound) reasons.Add("inbound-public");
        return reasons.Count == 0 ? null : reasons;
    }

    public static string Describe(string code) => code switch
    {
        "abuse" => "the remote IP has abuse reports",
        "bad-signature" => "the executable has an invalid digital signature",
        "unsigned" => "unsigned executable outside the Windows and Program Files folders",
        "user-writable" => "executable runs from a temporary, Downloads, Public or Startup folder",
        "lolbin" => "built-in Windows tool often abused by malware is talking to the internet",
        "bad-port" => "remote port typical of malware, Tor or IRC",
        "raw-ip" => "direct connection to a public IP with no DNS name, on a port outside the common web/mail/DNS set",
        "inbound-public" => "inbound connection from the internet",
        _ => code
    };

    public static List<string>? Evaluate(ConnectionEvent e) =>
        Evaluate(e.Direction, e.AppPath, e.AppName, e.Process, e.Intel, e.RemotePort, e.Fqdn);

    public static List<string>? Evaluate(PendingFlow p) =>
        Evaluate(p.Direction, p.AppPath, p.AppName, p.Process, p.Intel, p.RemotePort, p.Fqdn);

    private static bool IsSystemLocation(string path)
    {
        foreach (var root in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            var dir = Environment.GetFolderPath(root);
            if (dir.Length > 0 && path.StartsWith(dir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
