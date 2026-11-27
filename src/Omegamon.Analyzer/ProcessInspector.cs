using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using Omegamon.Core;

namespace Omegamon.Analyzer;

public sealed class ProcessInspector
{
    private readonly ConcurrentDictionary<(int Pid, long Start), ProcessInfo> _byPid = new();
    private readonly ConcurrentDictionary<string, ProcessInfo> _byPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _servicesGate = new();
    private Dictionary<int, string[]> _servicesByPid = [];
    private DateTime _servicesLoadedAt;

    public ProcessInfo Inspect(int pid)
    {
        if (pid is 0 or 4) return SystemProcess(pid);
        var start = StartTime(pid);
        if (_byPid.TryGetValue((pid, start), out var cached)) return cached;
        var info = Build(pid);
        if (_byPid.Count > 4000) _byPid.Clear();
        _byPid[(pid, start)] = info;
        return info;
    }

    public ProcessInfo InspectPath(string? path)
    {
        if (string.IsNullOrEmpty(path)) return new ProcessInfo { Name = "?" };
        if (path.Equals("System", StringComparison.OrdinalIgnoreCase)) return SystemProcess(4);
        return _byPath.GetOrAdd(path, p =>
        {
            var info = new ProcessInfo { Name = Path.GetFileName(p), Path = p };
            FillFromFile(info, p);
            var running = FindRunning(p);
            if (running != null)
            {
                info.Pid = running;
                info.Services = ServicesFor(running.Value);
            }
            info.Role = KnownRoles.For(info);
            return info;
        });
    }

    private static ProcessInfo SystemProcess(int pid) => new()
    {
        Pid = pid,
        Name = "System",
        Path = "System",
        Description = "NT Kernel & System",
        Company = "Microsoft Corporation",
        Signature = SignatureState.Valid,
        Signer = "Microsoft Windows",
        Role = "system"
    };

    private ProcessInfo Build(int pid)
    {
        var info = new ProcessInfo { Pid = pid };
        var path = ImagePath(pid);
        info.Path = path;
        info.Name = path != null ? Path.GetFileName(path) : SafeName(pid) ?? $"pid {pid}";
        if (path != null) FillFromFile(info, path);
        info.Services = ServicesFor(pid);
        FillFromWmi(info, pid);
        info.Role = KnownRoles.For(info);
        return info;
    }

    private static readonly ConcurrentDictionary<string, FileFacts> FileCache = new(StringComparer.OrdinalIgnoreCase);

    private sealed record FileFacts(string? Description, string? Company, string? Product, string? Version, SignatureState Signature, string? Signer);

    private static void FillFromFile(ProcessInfo info, string path)
    {
        var f = FileCache.GetOrAdd(path, p =>
        {
            string? d = null, c = null, pr = null, ver = null;
            try
            {
                var v = FileVersionInfo.GetVersionInfo(p);
                d = Blank(v.FileDescription);
                c = Blank(v.CompanyName);
                pr = Blank(v.ProductName);
                ver = Blank(v.FileVersion);
            }
            catch { }
            var (state, signer) = SignatureVerifier.Verify(p);
            return new FileFacts(d, c, pr, ver, state, signer);
        });
        info.Description = f.Description;
        info.Company = f.Company;
        info.Product = f.Product;
        info.Version = f.Version;
        info.Signature = f.Signature;
        info.Signer = f.Signer;
    }

    private static void FillFromWmi(ProcessInfo info, int pid)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT CommandLine, ParentProcessId FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    info.CommandLine = o["CommandLine"] as string;
                    if (o["ParentProcessId"] is uint ppid)
                    {
                        info.ParentPid = (int)ppid;
                        info.ParentName = SafeName((int)ppid);
                    }
                }
            }
        }
        catch { }
    }

    public string[] ServicesFor(int pid)
    {
        lock (_servicesGate)
        {
            if (DateTime.UtcNow - _servicesLoadedAt > TimeSpan.FromSeconds(30))
            {
                var map = new Dictionary<int, List<string>>();
                try
                {
                    using var searcher = new ManagementObjectSearcher("SELECT Name, DisplayName, ProcessId FROM Win32_Service WHERE ProcessId <> 0");
                    foreach (var o in searcher.Get())
                    {
                        using (o)
                        {
                            if (o["ProcessId"] is not uint p) continue;
                            var label = o["DisplayName"] as string ?? o["Name"] as string ?? "?";
                            if (o["Name"] is string n && !label.Contains(n, StringComparison.OrdinalIgnoreCase)) label = $"{label} ({n})";
                            if (!map.TryGetValue((int)p, out var list)) map[(int)p] = list = [];
                            list.Add(label);
                        }
                    }
                }
                catch { }
                _servicesByPid = map.ToDictionary(k => k.Key, v => v.Value.ToArray());
                _servicesLoadedAt = DateTime.UtcNow;
            }
            return _servicesByPid.TryGetValue(pid, out var s) ? s : [];
        }
    }

    private static int? FindRunning(string path)
    {
        var name = Path.GetFileNameWithoutExtension(path);
        foreach (var p in Process.GetProcessesByName(name))
        {
            using (p)
            {
                var img = ImagePath(p.Id);
                if (img != null && img.Equals(path, StringComparison.OrdinalIgnoreCase)) return p.Id;
            }
        }
        return null;
    }

    private static string? SafeName(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName + ".exe";
        }
        catch { return null; }
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr h, uint flags, StringBuilder buffer, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);

    public static string? ImagePath(int pid)
    {
        var h = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally { CloseHandle(h); }
    }

    private static long StartTime(int pid)
    {
        var h = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (h == IntPtr.Zero) return 0;
        try { return GetProcessTimes(h, out var c, out _, out _, out _) ? c : 0; }
        finally { CloseHandle(h); }
    }
}
