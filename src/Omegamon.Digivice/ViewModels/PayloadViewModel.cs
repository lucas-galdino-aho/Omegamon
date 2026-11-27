using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Jogress;

namespace Omegamon.Digivice.ViewModels;

public sealed class PayloadLine
{
    public string Time { get; init; } = "";
    public bool Outbound { get; init; }
    public string Text { get; init; } = "";
    public string? Detail { get; init; }
}

public sealed partial class PayloadViewModel : ObservableObject
{
    private static readonly HashSet<string> Groupable = ["tls-data", "binary", "quic", "tcp-ack"];
    private readonly DigiviceLink _link;
    private PayloadRequest? _target;
    private Guid _requestId;
    private PayloadResult? _last;

    public ObservableCollection<PayloadLine> Lines { get; } = [];

    [ObservableProperty] private bool _running;
    [ObservableProperty] private string _status = "";
    [ObservableProperty] private string _summary = "";

    public PayloadViewModel(DigiviceLink link)
    {
        _link = link;
        _link.PayloadReceived += OnResult;
        UiResources.LanguageChanged += () =>
        {
            if (_last != null) Render(_last);
        };
    }

    public bool HasLines => Lines.Count > 0;

    public void Target(string? remoteAddress, int remotePort, int localPort, Transport transport, DateTime? around = null)
    {
        var next = remoteAddress == null ? null : new PayloadRequest { RemoteAddress = remoteAddress, RemotePort = remotePort, LocalPort = localPort, Transport = transport, Around = around };
        if (_target != null && next != null && _target.RemoteAddress == next.RemoteAddress && _target.RemotePort == next.RemotePort && _target.LocalPort == next.LocalPort) return;
        _target = next;
        _requestId = Guid.Empty;
        _last = null;
        Lines.Clear();
        Running = false;
        Status = "";
        Summary = "";
        OnPropertyChanged(nameof(HasLines));
        CaptureCommand.NotifyCanExecuteChanged();
        if (next != null) _ = Lookup(next);
    }

    private Task Lookup(PayloadRequest target)
    {
        var request = new PayloadRequest { RemoteAddress = target.RemoteAddress, RemotePort = target.RemotePort, LocalPort = target.LocalPort, Transport = target.Transport, Around = target.Around };
        _requestId = request.RequestId;
        Status = UiResources.T("Payload.Looking");
        return _link.Send(JogressProtocol.Client.LookupPayload, request);
    }

    private bool CanCapture() => _target != null && !Running;

    [RelayCommand(CanExecute = nameof(CanCapture))]
    private Task Capture()
    {
        var t = _target!;
        var request = new PayloadRequest { RemoteAddress = t.RemoteAddress, RemotePort = t.RemotePort, LocalPort = t.LocalPort, Transport = t.Transport, Seconds = 15 };
        _requestId = request.RequestId;
        Lines.Clear();
        Running = true;
        Status = UiResources.T("Payload.Capturing");
        Summary = "";
        OnPropertyChanged(nameof(HasLines));
        CaptureCommand.NotifyCanExecuteChanged();
        return _link.Send(JogressProtocol.Client.CapturePayload, request);
    }

    private void OnResult(PayloadResult r)
    {
        if (r.RequestId != _requestId) return;
        _last = r;
        Render(r);
    }

    private void Render(PayloadResult r)
    {
        Running = r.Running;
        CaptureCommand.NotifyCanExecuteChanged();
        Lines.Clear();
        var culture = CultureInfo.GetCultureInfo(UiResources.Language);
        var packets = r.Packets.OrderBy(p => p.Time).ToList();
        for (var i = 0; i < packets.Count; i++)
        {
            var p = packets[i];
            var count = 1;
            var bytes = p.Length;
            while (Groupable.Contains(p.Kind) && i + 1 < packets.Count && packets[i + 1].Kind == p.Kind && packets[i + 1].Outbound == p.Outbound)
            {
                i++;
                count++;
                bytes += packets[i].Length;
            }
            var (text, detail) = Humanize(p, count, bytes);
            Lines.Add(new PayloadLine { Time = p.Time.ToString("HH:mm:ss.fff", culture), Outbound = p.Outbound, Text = text, Detail = detail });
        }
        var sent = r.Packets.Where(p => p.Outbound).Sum(p => p.Length);
        var received = r.Packets.Where(p => !p.Outbound).Sum(p => p.Length);
        var sni = r.Packets.Select(p => p.Fields.GetValueOrDefault("sni")).FirstOrDefault(s => s != null);
        Summary = r.Packets.Count == 0 ? "" : UiResources.F("Payload.Summary", Bytes(sent), Bytes(received)) + (sni == null ? "" : " · " + UiResources.F("Payload.RealTarget", sni));
        var culture2 = CultureInfo.GetCultureInfo(UiResources.Language);
        Status = r.Recorded && r.Error != null ? UiResources.T("Payload.RecorderOff")
            : r.Recorded ? (r.Packets.Count > 0 ? UiResources.F("Payload.Recorded", r.RecordedAt?.ToString("T", culture2) ?? "?", r.Packets.Count) : UiResources.T("Payload.NotRecorded"))
            : r.Error != null ? UiResources.F("Payload.Error", ErrorText(r.Error))
            : r.Running ? UiResources.F("Payload.Running", r.Packets.Count)
            : r.Packets.Count == 0 ? UiResources.T("Payload.Nothing")
            : UiResources.F("Payload.Done", r.Packets.Count, r.Devices);
        OnPropertyChanged(nameof(HasLines));
    }

    private static string ErrorText(string error) => error switch
    {
        "busy" => UiResources.T("Payload.Busy"),
        "no-devices" => UiResources.T("Payload.NoDevices"),
        "no-filter" => UiResources.T("Payload.NoFilter"),
        _ when error.StartsWith("npcap", StringComparison.Ordinal) => UiResources.T("Payload.NoNpcap"),
        _ => error
    };

    private static (string Text, string? Detail) Humanize(PayloadPacket p, int count, int bytes)
    {
        string F(string key) => p.Fields.GetValueOrDefault(key) ?? "?";
        var times = count > 1 ? $" ×{count}" : "";
        return p.Kind switch
        {
            "tcp-syn" => (UiResources.T(p.Outbound ? "Payload.SynOut" : "Payload.SynIn"), null),
            "tcp-synack" => (UiResources.T(p.Outbound ? "Payload.SynAckOut" : "Payload.SynAckIn"), null),
            "tcp-fin" => (UiResources.T("Payload.Fin"), null),
            "tcp-rst" => (UiResources.T("Payload.Rst"), null),
            "tcp-ack" => (UiResources.T("Payload.Ack") + times, null),
            "tls-client-hello" => (UiResources.F("Payload.TlsHello", F("sni")),
                string.Join(" · ", new[] { p.Fields.TryGetValue("alpn", out var alpn) ? UiResources.F("Payload.Alpn", alpn) : null, p.Fields.ContainsKey("tls13") ? "TLS 1.3" : null }.Where(s => s != null))),
            "tls-server-hello" => (UiResources.T("Payload.TlsServerHello"), null),
            "tls-certificate" => (UiResources.T("Payload.TlsCertificate"), null),
            "tls-handshake" or "tls-ccs" => (UiResources.T("Payload.TlsHandshake"), null),
            "tls-alert" => (UiResources.T("Payload.TlsAlert"), null),
            "tls-data" => (UiResources.F("Payload.TlsData", Bytes(bytes)) + times, null),
            "http-request" => (UiResources.F("Payload.HttpRequest", F("method"), F("path")),
                string.Join(" · ", new[] { p.Fields.TryGetValue("host", out var h) ? "Host: " + h : null, p.Fields.TryGetValue("user-agent", out var ua) ? UiResources.F("Payload.UserAgent", ua) : null, p.Fields.TryGetValue("content-type", out var ct) ? ct : null }.Where(s => s != null))),
            "http-response" => (UiResources.F("Payload.HttpResponse", F("status")),
                string.Join(" · ", new[] { p.Fields.TryGetValue("content-type", out var rct) ? rct : null, p.Fields.TryGetValue("server", out var sv) ? UiResources.F("Payload.Server", sv) : null, p.Fields.TryGetValue("location", out var loc) ? "→ " + loc : null }.Where(s => s != null))),
            "dns-query" => (UiResources.F("Payload.DnsQuery", F("name"), F("type")), null),
            "dns-response" => (UiResources.F("Payload.DnsResponse", F("name"), F("answers")), null),
            "netbios-query" => (F("type") == "NBSTAT" ? UiResources.T("Payload.NetBiosStatus") : UiResources.F("Payload.NetBiosQuery", F("name")), null),
            "netbios-response" => (UiResources.F("Payload.NetBiosResponse", F("name")), null),
            "ssh" => (UiResources.F("Payload.Ssh", F("banner")), null),
            "quic" => (UiResources.T("Payload.Quic") + times, Bytes(bytes)),
            "text" => (UiResources.F("Payload.Text", Bytes(p.Length)), F("text")),
            _ => (UiResources.F("Payload.Binary", Bytes(bytes)) + times, p.Fields.GetValueOrDefault("hex"))
        };
    }

    private static string Bytes(int b) => b >= 1024 * 1024 ? $"{b / 1048576.0:0.0} MB" : b >= 1024 ? $"{b / 1024.0:0.0} KB" : $"{b} B";
}
