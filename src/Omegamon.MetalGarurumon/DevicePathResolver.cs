using System.Runtime.InteropServices;
using System.Text;

namespace Omegamon.MetalGarurumon;

public static class DevicePathResolver
{
    private static readonly object Gate = new();
    private static List<(string Device, string Drive)> _map = [];
    private static DateTime _loadedAt;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    public static string ToDosPath(string devicePath)
    {
        if (string.IsNullOrEmpty(devicePath)) return devicePath;
        if (devicePath.Equals("System", StringComparison.OrdinalIgnoreCase)) return "System";
        if (devicePath.Length > 2 && devicePath[1] == ':') return devicePath;
        foreach (var (device, drive) in Map())
            if (devicePath.StartsWith(device + "\\", StringComparison.OrdinalIgnoreCase))
                return drive + devicePath[device.Length..];
        return devicePath;
    }

    private static List<(string, string)> Map()
    {
        lock (Gate)
        {
            if (_map.Count > 0 && DateTime.UtcNow - _loadedAt < TimeSpan.FromMinutes(5)) return _map;
            var list = new List<(string, string)>();
            var sb = new StringBuilder(1024);
            foreach (var d in DriveInfo.GetDrives())
            {
                var drive = d.Name.TrimEnd('\\');
                sb.Clear();
                if (QueryDosDevice(drive, sb, sb.Capacity) == 0) continue;
                var target = sb.ToString().Split('\0')[0];
                if (target.Length > 0) list.Add((target, drive));
            }
            _map = list;
            _loadedAt = DateTime.UtcNow;
            return _map;
        }
    }
}
