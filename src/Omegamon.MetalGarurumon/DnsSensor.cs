using System.Management;
using System.Net;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace Omegamon.MetalGarurumon;

public sealed class DnsSensor(DnsMap map) : IDisposable
{
    private const string SessionName = "Omegamon-MetalGarurumon-Dns";
    private static readonly Guid DnsClientProvider = new("1C95126E-7EEA-49A9-A3FE-A378B03DDB4D");

    private TraceEventSession? _session;
    private Thread? _thread;

    public bool Running { get; private set; }
    public string? Error { get; private set; }

    public void Start()
    {
        Task.Run(PrimeFromCache);
        try
        {
            _session = new TraceEventSession(SessionName) { StopOnDispose = true };
            _session.EnableProvider(DnsClientProvider, TraceEventLevel.Verbose, ulong.MaxValue);
            var parser = new RegisteredTraceEventParser(_session.Source);
            parser.All += OnEvent;
            _thread = new Thread(() =>
            {
                try { _session.Source.Process(); }
                catch (Exception ex) { Error = ex.Message; }
                Running = false;
            }) { IsBackground = true, Name = "MetalGarurumon-Dns" };
            _thread.Start();
            Running = true;
        }
        catch (Exception ex)
        {
            Error = ex.Message;
            Running = false;
        }
    }

    private void OnEvent(TraceEvent e)
    {
        var id = (int)e.ID;
        if (id != 3008 && id != 3020) return;
        if (e.PayloadIndex("QueryName") < 0 || e.PayloadIndex("QueryResults") < 0) return;
        if (e.PayloadByName("QueryName") is not string name || string.IsNullOrWhiteSpace(name)) return;
        if (e.PayloadByName("QueryResults") is not string results || string.IsNullOrWhiteSpace(results)) return;
        var (names, ips) = ParseResults(name, results);
        map.Record(names, ips);
    }

    public static (List<string> Names, List<IPAddress> Addresses) ParseResults(string query, string results)
    {
        var names = new List<string> { query.TrimEnd('.') };
        var ips = new List<IPAddress>();
        foreach (var raw in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.StartsWith("type:", StringComparison.OrdinalIgnoreCase))
            {
                var parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 3 && parts[1] == "5") names.Add(parts[^1].TrimEnd('.'));
                continue;
            }
            if (IPAddress.TryParse(raw, out var ip)) ips.Add(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
        }
        return (names, ips);
    }

    private void PrimeFromCache()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT Entry, Name, Data, Type FROM MSFT_DNSClientCache");
            foreach (var o in searcher.Get())
            {
                using (o)
                {
                    var type = Convert.ToInt32(o["Type"] ?? 0);
                    if (type != 1 && type != 28) continue;
                    if (o["Data"] is not string data || !IPAddress.TryParse(data, out var ip)) continue;
                    var names = new List<string>();
                    if (o["Entry"] is string entry && entry.Length > 0) names.Add(entry);
                    if (o["Name"] is string n && n.Length > 0 && !names.Contains(n, StringComparer.OrdinalIgnoreCase)) names.Add(n);
                    map.Record(names, [ip]);
                }
            }
        }
        catch
        {
        }
    }

    public void Dispose()
    {
        try { _session?.Dispose(); } catch { }
        Running = false;
    }
}
