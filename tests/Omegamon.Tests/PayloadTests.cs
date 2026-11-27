using System.Text;
using Omegamon.Core;
using Omegamon.MetalGarurumon;
using Omegamon.Service;
using Omegamon.WarGreymon;

namespace Omegamon.Tests;

public class PayloadTests
{
    private static byte[] ClientHello(string sni, params string[] alpn)
    {
        var ext = new List<byte>();
        var name = Encoding.ASCII.GetBytes(sni);
        var sniBody = new List<byte>();
        sniBody.AddRange(U16(name.Length + 3));
        sniBody.Add(0);
        sniBody.AddRange(U16(name.Length));
        sniBody.AddRange(name);
        ext.AddRange(U16(0x0000));
        ext.AddRange(U16(sniBody.Count));
        ext.AddRange(sniBody);
        var list = new List<byte>();
        foreach (var a in alpn)
        {
            list.Add((byte)a.Length);
            list.AddRange(Encoding.ASCII.GetBytes(a));
        }
        ext.AddRange(U16(0x0010));
        ext.AddRange(U16(list.Count + 2));
        ext.AddRange(U16(list.Count));
        ext.AddRange(list);
        ext.AddRange(U16(0x002b));
        ext.AddRange(U16(5));
        ext.AddRange([4, 0x03, 0x04, 0x03, 0x03]);

        var hello = new List<byte>();
        hello.AddRange([0x03, 0x03]);
        hello.AddRange(new byte[32]);
        hello.Add(0);
        hello.AddRange(U16(2));
        hello.AddRange([0x13, 0x01]);
        hello.AddRange([1, 0]);
        hello.AddRange(U16(ext.Count));
        hello.AddRange(ext);

        var hs = new List<byte> { 0x01, 0, (byte)(hello.Count >> 8), (byte)hello.Count };
        hs.AddRange(hello);
        var record = new List<byte> { 0x16, 0x03, 0x01 };
        record.AddRange(U16(hs.Count));
        record.AddRange(hs);
        return [.. record];
    }

    private static byte[] U16(int v) => [(byte)(v >> 8), (byte)v];

    [Fact]
    public void Reads_tls_server_name_and_protocols()
    {
        var p = PayloadDecoder.Describe(Transport.Tcp, 50123, 443, false, true, false, false, ClientHello("na206.epm.cyberark.com", "h2", "http/1.1"));
        Assert.Equal("tls-client-hello", p.Kind);
        Assert.Equal("na206.epm.cyberark.com", p.Fields["sni"]);
        Assert.Equal("h2, http/1.1", p.Fields["alpn"]);
        Assert.True(p.Fields.ContainsKey("tls13"));
    }

    [Fact]
    public void Truncated_tls_does_not_throw()
    {
        var full = ClientHello("example.com", "h2");
        var p = PayloadDecoder.Describe(Transport.Tcp, 1, 443, false, true, false, false, full.AsSpan(0, 60));
        Assert.Equal("tls-client-hello", p.Kind);
    }

    [Fact]
    public void Reads_tls_application_data()
    {
        var p = PayloadDecoder.Describe(Transport.Tcp, 443, 50123, false, true, false, false, [0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3]);
        Assert.Equal("tls-data", p.Kind);
    }

    [Fact]
    public void Reads_http_request_headers()
    {
        var http = Encoding.ASCII.GetBytes("POST /api/login HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.4\r\nContent-Type: application/json\r\n\r\n{\"user\":\"x\"}");
        var p = PayloadDecoder.Describe(Transport.Tcp, 50000, 80, false, true, false, false, http);
        Assert.Equal("http-request", p.Kind);
        Assert.Equal("POST", p.Fields["method"]);
        Assert.Equal("/api/login", p.Fields["path"]);
        Assert.Equal("example.com", p.Fields["host"]);
        Assert.Equal("curl/8.4", p.Fields["user-agent"]);
    }

    [Fact]
    public void Reads_http_response_status()
    {
        var p = PayloadDecoder.Describe(Transport.Tcp, 80, 50000, false, true, false, false, Encoding.ASCII.GetBytes("HTTP/1.1 301 Moved Permanently\r\nLocation: https://x.com/\r\n\r\n"));
        Assert.Equal("http-response", p.Kind);
        Assert.Equal("301 Moved Permanently", p.Fields["status"]);
        Assert.Equal("https://x.com/", p.Fields["location"]);
    }

    [Fact]
    public void Reads_dns_question()
    {
        byte[] query = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, (byte)'w', (byte)'w', (byte)'w', 6, (byte)'g', (byte)'o', (byte)'o', (byte)'g', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0, 0, 28, 0, 1];
        var p = PayloadDecoder.Describe(Transport.Udp, 55000, 53, false, false, false, false, query);
        Assert.Equal("dns-query", p.Kind);
        Assert.Equal("www.google.com", p.Fields["name"]);
        Assert.Equal("AAAA", p.Fields["type"]);
    }

    [Fact]
    public void Reads_netbios_node_status_query()
    {
        var packet = Convert.FromHexString("92CF00000001000000000000" + "20434B" + string.Concat(Enumerable.Repeat("41", 30)) + "00" + "00210001");
        var p = PayloadDecoder.Describe(Transport.Udp, 137, 137, false, false, false, false, packet);
        Assert.Equal("netbios-query", p.Kind);
        Assert.Equal("*", p.Fields["name"]);
        Assert.Equal("NBSTAT", p.Fields["type"]);
    }

    [Theory]
    [InlineData(true, false, false, false, "tcp-syn")]
    [InlineData(true, true, false, false, "tcp-synack")]
    [InlineData(false, true, true, false, "tcp-fin")]
    [InlineData(false, true, false, true, "tcp-rst")]
    [InlineData(false, true, false, false, "tcp-ack")]
    public void Describes_empty_tcp_segments(bool syn, bool ack, bool fin, bool rst, string kind) =>
        Assert.Equal(kind, PayloadDecoder.Describe(Transport.Tcp, 1, 2, syn, ack, fin, rst, []).Kind);

    [Fact]
    public void Text_and_binary_fallbacks()
    {
        Assert.Equal("ssh", PayloadDecoder.Describe(Transport.Tcp, 1, 22, false, true, false, false, Encoding.ASCII.GetBytes("SSH-2.0-OpenSSH_9.6\r\n")).Kind);
        var text = PayloadDecoder.Describe(Transport.Tcp, 1, 9999, false, true, false, false, Encoding.ASCII.GetBytes("hello from a plain protocol"));
        Assert.Equal("text", text.Kind);
        Assert.Equal("hello from a plain protocol", text.Fields["text"]);
        var bin = PayloadDecoder.Describe(Transport.Tcp, 1, 9999, false, true, false, false, [0, 1, 2, 3, 250, 251, 252]);
        Assert.Equal("binary", bin.Kind);
        Assert.Equal("00010203FAFBFC", bin.Fields["hex"]);
    }

    [Fact]
    public void Capture_filter_includes_local_port_for_proxied_flows()
    {
        var f = PacketProbe.BuildFilter(new PayloadRequest { RemoteAddress = "104.17.236.16", RemotePort = 443, LocalPort = 52734, Transport = Transport.Tcp });
        Assert.Equal("tcp and ((host 104.17.236.16 and port 443) or (port 52734))", f);
        Assert.Equal("udp and ((host 8.8.8.8 and port 53))", PacketProbe.BuildFilter(new PayloadRequest { RemoteAddress = "8.8.8.8", RemotePort = 53, LocalPort = 53, Transport = Transport.Udp }));
    }

    [Fact]
    public void Responses_and_redirects_are_not_suspicious()
    {
        var w = new InboundWatch();
        ConnectionEvent In(string ip, int remotePort, int localPort) => new()
        {
            Direction = Direction.Inbound, RemoteAddress = ip, RemotePort = remotePort, LocalPort = localPort, Verdict = Verdict.Unknown, Timestamp = DateTime.Now, AppName = "ZSATunnel.exe",
            Intel = new IpIntel { Address = ip, Category = AddressCategory.Public, Asn = 28649, AsnOrg = "Desktop Sigmanet" }
        };
        for (var i = 0; i < 10; i++) Assert.False(w.Record(In("143.255.225.200", 53, 52000 + i)));
        w.Record(new ConnectionEvent { Direction = Direction.Outbound, RemoteAddress = "104.17.236.16", RemotePort = 443, Timestamp = DateTime.Now });
        for (var i = 0; i < 10; i++) Assert.False(w.Record(In("104.17.236.16", 52700 + i, 9000)));
        Assert.Empty(w.Snapshot());
    }

    [Fact]
    public void Trusted_owner_never_alerts_and_alert_keeps_context()
    {
        var w = new InboundWatch();
        ConnectionEvent In(string ip) => new()
        {
            Direction = Direction.Inbound, RemoteAddress = ip, RemotePort = 41000, LocalPort = 3389, Verdict = Verdict.Deny, Timestamp = DateTime.Now, AppName = "svchost.exe",
            Intel = new IpIntel { Address = ip, Category = AddressCategory.Public, Asn = 64500, AsnOrg = "Hosting LLC", ReverseDns = "scan.example.net" }
        };
        for (var i = 0; i < 3; i++) w.Record(In("45.9.20.1"));
        var alert = Assert.Single(w.Snapshot(), a => !a.ByOwner);
        Assert.Equal(InboundWatch.ReasonIp, alert.Reason);
        Assert.Equal(["svchost.exe"], alert.Apps);
        Assert.Equal([3389], alert.Ports);
        Assert.Equal([41000], alert.RemotePorts);
        Assert.Equal("scan.example.net", alert.ReverseDns);

        w.SetTrusted([InboundWatch.OwnerKey(64500), InboundWatch.IpKey("45.9.20.2")]);
        for (var i = 0; i < 10; i++) w.Record(In("45.9.20.2"));
        Assert.DoesNotContain(w.Snapshot(), a => a.Key == InboundWatch.OwnerKey(64500) || a.Key == InboundWatch.IpKey("45.9.20.2"));
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\Zscaler\\ZSATunnel\\ZSATunnel.exe\"", @"C:\Program Files\Zscaler\ZSATunnel\ZSATunnel.exe")]
    [InlineData("\"C:\\Program Files\\CrowdStrike\\CSFalconService.exe\" -k", @"C:\Program Files\CrowdStrike\CSFalconService.exe")]
    [InlineData(@"C:\Program Files (x86)\Cisco\vpnagent.exe -service", @"C:\Program Files (x86)\Cisco\vpnagent.exe")]
    [InlineData(@"\??\C:\Windows\system32\drivers\x.sys", null)]
    public void Parses_service_image_paths(string raw, string? expected) => Assert.Equal(expected, ManagedDeviceGuard.ParseImagePath(raw));
}

public class FlowRecorderTests
{
    [Fact]
    public void Records_connection_start_and_finds_it_later_by_local_port()
    {
        var rec = new FlowRecorder();
        var app = System.Net.IPAddress.Parse("192.168.1.19");
        var zscaler = System.Net.IPAddress.Loopback;
        var t0 = DateTime.Now.AddMinutes(-5);
        rec.Record(Transport.Tcp, app, 52734, zscaler, 9000, true, false, false, false, [], t0);
        rec.Record(Transport.Tcp, zscaler, 9000, app, 52734, true, true, false, false, [], t0.AddMilliseconds(1));
        rec.Record(Transport.Tcp, app, 52734, zscaler, 9000, false, true, false, false, System.Text.Encoding.ASCII.GetBytes("GET /health HTTP/1.1\r\nHost: na206.epm.cyberark.com\r\n\r\n"), t0.AddMilliseconds(2));
        for (var i = 0; i < 50; i++)
            rec.Record(Transport.Tcp, zscaler, 9000, app, 52734, false, true, false, false, [0x17, 3, 3, 0, 1, 9], t0.AddMilliseconds(3 + i));

        var result = rec.Lookup(new PayloadRequest { RemoteAddress = "104.17.236.16", RemotePort = 443, LocalPort = 52734, Transport = Transport.Tcp }, t0);
        Assert.Null(result.Error);
        Assert.True(result.Recorded);
        Assert.Equal(FlowRecorder.PacketsPerFlow, result.Packets.Count);
        Assert.Equal("tcp-syn", result.Packets[0].Kind);
        Assert.True(result.Packets[0].Outbound);
        Assert.False(result.Packets[1].Outbound);
        var http = Assert.Single(result.Packets, p => p.Kind == "http-request");
        Assert.Equal("/health", http.Fields["path"]);
    }

    [Fact]
    public void Lookup_outside_window_or_unknown_port_finds_nothing()
    {
        var rec = new FlowRecorder();
        var a = System.Net.IPAddress.Parse("10.0.0.5");
        var b = System.Net.IPAddress.Parse("8.8.8.8");
        rec.Record(Transport.Udp, a, 50000, b, 53, false, false, false, false, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], DateTime.Now.AddMinutes(-20));
        Assert.Empty(rec.Lookup(new PayloadRequest { RemoteAddress = "8.8.8.8", RemotePort = 53, LocalPort = 50000, Transport = Transport.Udp }, DateTime.Now).Packets);
        Assert.Empty(rec.Lookup(new PayloadRequest { RemoteAddress = "1.1.1.1", RemotePort = 53, LocalPort = 50001, Transport = Transport.Udp }, DateTime.Now.AddMinutes(-20)).Packets);
        rec.Prune(DateTime.Now);
        Assert.Equal(0, rec.Count);
    }
}
