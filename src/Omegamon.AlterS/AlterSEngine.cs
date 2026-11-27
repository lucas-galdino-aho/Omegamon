using System.Diagnostics;
using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.ServiceProcess;
using Omegamon.Core;

namespace Omegamon.AlterS;

public sealed class AlterSEngine : IDisposable
{
    public const string TunnelServicePrefix = "WireGuardTunnel$";
    private static readonly string WireGuardExe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard", "wireguard.exe");

    private readonly object _gate = new();
    private readonly HttpClient _http;
    private Timer? _vpnTimer;
    private string? _publicIp;
    private DateTime? _publicIpAt;
    private DateTime? _lastIpv6;
    private DateTime? _lastVpn;
    private string? _lastError;

    public string ProfilesFolder { get; }
    public bool ChangesAllowed { get; set; }
    public string? BlockedReason { get; set; }
    public bool VpnAutoRotate { get; private set; }
    public int VpnIntervalMinutes { get; private set; } = 60;
    public string? ActiveProfile { get; private set; }

    public event Action? Changed;

    public AlterSEngine(string profilesFolder, HttpClient http)
    {
        ProfilesFolder = profilesFolder;
        _http = http;
        Directory.CreateDirectory(profilesFolder);
    }

    public static bool WireGuardInstalled => File.Exists(WireGuardExe);

    public string[] Profiles() =>
        Directory.Exists(ProfilesFolder)
            ? Directory.GetFiles(ProfilesFolder, "*.conf").Select(Path.GetFileNameWithoutExtension).OfType<string>().Order(StringComparer.OrdinalIgnoreCase).ToArray()
            : [];

    public AlterSState State()
    {
        var (enabled, preferred, valid) = ReadPrivacy();
        string? active;
        lock (_gate) active = ActiveProfile ?? InstalledTunnels().FirstOrDefault();
        return new AlterSState
        {
            ChangesAllowed = ChangesAllowed,
            BlockedReason = BlockedReason,
            Ipv6PrivacyEnabled = enabled,
            PreferredLifetimeMinutes = preferred,
            ValidLifetimeMinutes = valid,
            Addresses = Ipv6Addresses(),
            WireGuardInstalled = WireGuardInstalled,
            ProfilesFolder = ProfilesFolder,
            Profiles = Profiles(),
            ActiveProfile = active,
            VpnAutoRotate = VpnAutoRotate,
            VpnIntervalMinutes = VpnIntervalMinutes,
            LastVpnRotation = _lastVpn,
            LastIpv6Rotation = _lastIpv6,
            PublicIp = _publicIp,
            PublicIpCheckedAt = _publicIpAt,
            LastError = _lastError
        };
    }

    public string? SetPreferredLifetime(int minutes)
    {
        if (Guard() is { } blocked) return blocked;
        minutes = Math.Clamp(minutes, 10, 7 * 24 * 60);
        var valid = Math.Max(minutes * 4, 24 * 60);
        var args = $"interface ipv6 set privacy state=enabled maxpreferredlifetime={minutes}m maxvalidlifetime={valid}m";
        var error = Netsh(args + " store=persistent") ?? Netsh(args + " store=active");
        return Report(error);
    }

    public string? RotateIpv6Now()
    {
        if (Guard() is { } blocked) return blocked;
        var error = Netsh("interface ipv6 set privacy state=disabled store=active") ?? Netsh("interface ipv6 set privacy state=enabled store=active");
        if (error == null) _lastIpv6 = DateTime.Now;
        return Report(error);
    }

    public void ConfigureVpn(bool autoRotate, int intervalMinutes, string? activeProfile)
    {
        lock (_gate)
        {
            VpnAutoRotate = autoRotate;
            VpnIntervalMinutes = Math.Clamp(intervalMinutes, 5, 24 * 60);
            ActiveProfile = activeProfile;
            _vpnTimer?.Dispose();
            _vpnTimer = null;
            if (autoRotate && ChangesAllowed && WireGuardInstalled)
            {
                var period = TimeSpan.FromMinutes(VpnIntervalMinutes);
                _vpnTimer = new Timer(_ => RotateVpn(), null, period, period);
            }
        }
        Changed?.Invoke();
    }

    public string? RotateVpn()
    {
        if (Guard() is { } blocked) return blocked;
        if (!WireGuardInstalled) return Report("wireguard-missing");
        var profiles = Profiles();
        if (profiles.Length == 0) return Report("no-profiles");
        lock (_gate)
        {
            var current = ActiveProfile ?? InstalledTunnels().FirstOrDefault();
            var index = current == null ? -1 : Array.FindIndex(profiles, p => p.Equals(current, StringComparison.OrdinalIgnoreCase));
            var next = profiles[(index + 1) % profiles.Length];
            foreach (var tunnel in InstalledTunnels())
                Run(WireGuardExe, $"/uninstalltunnelservice \"{tunnel}\"");
            var error = Run(WireGuardExe, $"/installtunnelservice \"{Path.Combine(ProfilesFolder, next + ".conf")}\"");
            if (error == null)
            {
                ActiveProfile = next;
                _lastVpn = DateTime.Now;
                _publicIp = null;
            }
            return Report(error);
        }
    }

    public async Task<string?> CheckPublicIpAsync(CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            var ip = (await _http.GetStringAsync("https://api.ipify.org", cts.Token)).Trim();
            _publicIp = ip.Length <= 45 ? ip : null;
            _publicIpAt = DateTime.Now;
            return Report(null);
        }
        catch (Exception ex)
        {
            return Report(ex.Message);
        }
    }

    public static List<TemporaryAddress> Ipv6Addresses()
    {
        var list = new List<TemporaryAddress>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var a in nic.GetIPProperties().UnicastAddresses)
                {
                    if (a.Address.AddressFamily != AddressFamily.InterNetworkV6 || a.Address.IsIPv6LinkLocal || a.Address.IsIPv6SiteLocal) continue;
                    list.Add(new TemporaryAddress
                    {
                        Interface = nic.Name,
                        Address = a.Address.ToString(),
                        Temporary = a.SuffixOrigin == SuffixOrigin.Random,
                        PreferredSecondsLeft = (int)Math.Min(int.MaxValue, a.AddressPreferredLifetime),
                        ValidSecondsLeft = (int)Math.Min(int.MaxValue, a.AddressValidLifetime)
                    });
                }
            }
        }
        catch
        {
        }
        return list;
    }

    private static (bool Enabled, int? Preferred, int? Valid) ReadPrivacy()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT * FROM MSFT_NetIPv6Protocol");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    if (o["PolicyStore"] is string store && !store.Equals("ActiveStore", StringComparison.OrdinalIgnoreCase)) continue;
                    var use = Convert.ToInt32(o["UseTemporaryAddresses"] ?? 0);
                    return (use is 1 or 2, Minutes(o["MaxTemporaryPreferredLifetime"]), Minutes(o["MaxTemporaryValidLifetime"]));
                }
            }
        }
        catch
        {
        }
        return (false, null, null);
    }

    internal static int? Minutes(object? value) => value switch
    {
        null => null,
        string s when s.Length >= 25 && s[21] == ':' => (int)ManagementDateTimeConverter.ToTimeSpan(s).TotalMinutes,
        string s when TimeSpan.TryParse(s, out var t) => (int)t.TotalMinutes,
        uint u => (int)(u / 60),
        int i => i / 60,
        long l => (int)(l / 60),
        ulong ul => (int)(ul / 60),
        _ => null
    };

    private static IEnumerable<string> InstalledTunnels()
    {
        ServiceController[] services;
        try { services = ServiceController.GetServices(); }
        catch { yield break; }
        foreach (var s in services)
            using (s)
                if (s.ServiceName.StartsWith(TunnelServicePrefix, StringComparison.OrdinalIgnoreCase))
                    yield return s.ServiceName[TunnelServicePrefix.Length..];
    }

    private string? Guard() => ChangesAllowed ? null : Report(BlockedReason ?? "managed-device");

    private string? Report(string? error)
    {
        _lastError = error;
        Changed?.Invoke();
        return error;
    }

    private static string? Netsh(string arguments) => Run("netsh.exe", arguments);

    private static string? Run(string exe, string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, arguments) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true });
            if (p == null) return $"{Path.GetFileName(exe)}: start failed";
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            return p.ExitCode == 0 ? null : $"{Path.GetFileName(exe)} {p.ExitCode}: {output.Trim()}";
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }

    public void Dispose()
    {
        lock (_gate) _vpnTimer?.Dispose();
    }
}
