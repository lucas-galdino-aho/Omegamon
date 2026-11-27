using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace Omegamon.Analyzer;

public static class PtrLookup
{
    private const ushort DnsTypePtr = 12;
    private const uint DnsQueryNoNetbt = 0x00080000;
    private const uint DnsQueryNoMulticast = 0x00000800;
    private const int DnsFreeRecordList = 1;
    private const int RecordTypeOffset = 16;
    private const int RecordDataOffset = 32;

    public static string ArpaName(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return $"{bytes[3]}.{bytes[2]}.{bytes[1]}.{bytes[0]}.in-addr.arpa";
        var sb = new StringBuilder(72);
        for (var i = bytes.Length - 1; i >= 0; i--)
            sb.Append("0123456789abcdef"[bytes[i] & 0xF]).Append('.').Append("0123456789abcdef"[bytes[i] >> 4]).Append('.');
        return sb.Append("ip6.arpa").ToString();
    }

    public static Task<string?> QueryAsync(IPAddress ip, TimeSpan timeout)
    {
        var lookup = Task.Run(() => Query(ip));
        return Task.WhenAny(lookup, Task.Delay(timeout)).ContinueWith(t => t.Result == lookup ? lookup.Result : null);
    }

    public static string? Query(IPAddress ip)
    {
        if (DnsQuery_W(ArpaName(ip), DnsTypePtr, DnsQueryNoNetbt | DnsQueryNoMulticast, IntPtr.Zero, out var records, IntPtr.Zero) != 0 || records == IntPtr.Zero)
            return null;
        try
        {
            for (var r = records; r != IntPtr.Zero; r = Marshal.ReadIntPtr(r))
            {
                if ((ushort)Marshal.ReadInt16(r, RecordTypeOffset) != DnsTypePtr) continue;
                var name = Marshal.PtrToStringUni(Marshal.ReadIntPtr(r, RecordDataOffset));
                if (!string.IsNullOrWhiteSpace(name)) return name.TrimEnd('.');
            }
            return null;
        }
        finally
        {
            DnsRecordListFree(records, DnsFreeRecordList);
        }
    }

    [DllImport("dnsapi.dll", CharSet = CharSet.Unicode)]
    private static extern int DnsQuery_W(string name, ushort type, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);

    [DllImport("dnsapi.dll")]
    private static extern void DnsRecordListFree(IntPtr records, int freeType);
}
