using Microsoft.Win32;
using Omegamon.Core;

namespace Omegamon.WarGreymon;

public static class ManagedDeviceGuard
{
    private const int MaxCompanions = 10;

    private static readonly (string Service, string Label)[] Known =
    [
        ("CSFalconService", "CrowdStrike Falcon"),
        ("Sense", "Microsoft Defender for Endpoint"),
        ("WinDefend", "Microsoft Defender Antivirus"),
        ("MDCoreSvc", "Microsoft Defender Antivirus"),
        ("WdNisSvc", "Microsoft Defender Antivirus"),
        ("IntuneManagementExtension", "Microsoft Intune"),
        ("ZSAService", "Zscaler"),
        ("ZSATunnel", "Zscaler"),
        ("ZEPService", "Zscaler"),
        ("csc_vpnagent", "Cisco Secure Client VPN"),
        ("vpnagent", "Cisco AnyConnect VPN"),
        ("csc_iseagent", "Cisco ISE Posture"),
        ("PanGPS", "Palo Alto GlobalProtect"),
        ("stAgentSvc", "Netskope"),
        ("SentinelAgent", "SentinelOne"),
        ("CbDefense", "Carbon Black"),
        ("TaniumClient", "Tanium"),
        ("FortiClient", "FortiClient"),
        ("SepMasterService", "Symantec Endpoint Protection"),
        ("xagt", "Trellix/FireEye")
    ];

    private static readonly HashSet<string> Detectors = new(StringComparer.OrdinalIgnoreCase)
    {
        "CSFalconService", "Sense", "IntuneManagementExtension", "ZSAService", "ZEPService", "csc_vpnagent", "vpnagent", "csc_iseagent",
        "PanGPS", "stAgentSvc", "SentinelAgent", "CbDefense", "TaniumClient", "FortiClient", "SepMasterService", "xagt"
    };

    public static string[] Detect()
    {
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services == null) return [];
        var names = new HashSet<string>(services.GetSubKeyNames(), StringComparer.OrdinalIgnoreCase);
        return Known.Where(k => Detectors.Contains(k.Service) && names.Contains(k.Service)).Select(k => k.Label).Distinct().ToArray();
    }

    public static List<CorporateAgent> Executables()
    {
        var result = new List<CorporateAgent>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services == null) return result;
        foreach (var (service, label) in Known)
        {
            using var key = services.OpenSubKey(service);
            if (key?.GetValue("ImagePath") is not string raw) continue;
            var exe = ParseImagePath(raw);
            if (exe == null || IsSharedHost(exe) || !File.Exists(exe)) continue;
            if (seen.Add(exe)) result.Add(new CorporateAgent { Label = label, Service = service, Executable = exe });
            var dir = Path.GetDirectoryName(exe);
            if (dir == null || IsWindowsDirectory(dir)) continue;
            foreach (var companion in Directory.EnumerateFiles(dir, "*.exe").Take(MaxCompanions))
                if (seen.Add(companion)) result.Add(new CorporateAgent { Label = label, Service = service, Executable = companion });
        }
        return result;
    }

    public static string? ParseImagePath(string raw)
    {
        var value = Environment.ExpandEnvironmentVariables(raw.Trim());
        if (value.StartsWith(@"\??\", StringComparison.Ordinal)) value = value[4..];
        if (value.StartsWith('"'))
        {
            var end = value.IndexOf('"', 1);
            return end > 1 ? value[1..end] : null;
        }
        var exeEnd = value.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return exeEnd > 0 ? value[..(exeEnd + 4)] : null;
    }

    private static bool IsSharedHost(string exe) =>
        Path.GetFileName(exe).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase);

    private static bool IsWindowsDirectory(string dir)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        return dir.StartsWith(windows, StringComparison.OrdinalIgnoreCase);
    }
}
