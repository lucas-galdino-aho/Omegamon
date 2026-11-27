using System.Text;
using Omegamon.Core;

namespace Omegamon.MetalGarurumon;

public static class PayloadDecoder
{
    public const int MaxPreview = 512;
    private static readonly string[] HttpMethods = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "];

    public static PayloadPacket Describe(Transport transport, int sourcePort, int destinationPort, bool syn, bool ack, bool fin, bool rst, ReadOnlySpan<byte> data)
    {
        var p = new PayloadPacket { Length = data.Length };
        if (transport == Transport.Tcp && data.Length == 0)
        {
            p.Kind = rst ? "tcp-rst" : syn && ack ? "tcp-synack" : syn ? "tcp-syn" : fin ? "tcp-fin" : "tcp-ack";
            return p;
        }
        if (transport == Transport.Udp && (sourcePort == 53 || destinationPort == 53) && TryDns(data, p)) return p;
        if (transport == Transport.Udp && (sourcePort == 137 || destinationPort == 137) && TryNetBios(data, p)) return p;
        if (TryTls(data, p)) return p;
        if (TryHttp(data, p)) return p;
        if (data.Length > 4 && data[..4].SequenceEqual("SSH-"u8))
        {
            p.Kind = "ssh";
            p.Fields["banner"] = Line(data);
            return p;
        }
        if (transport == Transport.Udp && (sourcePort == 443 || destinationPort == 443) && data.Length > 0 && (data[0] & 0x80) != 0)
        {
            p.Kind = "quic";
            return p;
        }
        var preview = data[..Math.Min(data.Length, MaxPreview)];
        if (Printable(preview) >= 0.8)
        {
            p.Kind = "text";
            p.Fields["text"] = Clean(Encoding.UTF8.GetString(preview));
            return p;
        }
        p.Kind = "binary";
        p.Fields["hex"] = Convert.ToHexString(data[..Math.Min(data.Length, 32)]);
        return p;
    }

    public static bool TryTls(ReadOnlySpan<byte> d, PayloadPacket p)
    {
        if (d.Length < 5 || d[1] != 0x03 || d[2] > 0x04) return false;
        switch (d[0])
        {
            case 0x17:
                p.Kind = "tls-data";
                return true;
            case 0x15:
                p.Kind = "tls-alert";
                return true;
            case 0x14:
                p.Kind = "tls-ccs";
                return true;
            case 0x16:
                break;
            default:
                return false;
        }
        if (d.Length < 9) return false;
        var type = d[5];
        if (type == 0x02)
        {
            p.Kind = "tls-server-hello";
            return true;
        }
        if (type == 0x0b)
        {
            p.Kind = "tls-certificate";
            return true;
        }
        if (type != 0x01)
        {
            p.Kind = "tls-handshake";
            return true;
        }
        p.Kind = "tls-client-hello";
        try
        {
            var i = 9 + 2 + 32;
            if (i >= d.Length) return true;
            i += 1 + d[i];
            if (i + 2 > d.Length) return true;
            i += 2 + (d[i] << 8 | d[i + 1]);
            if (i >= d.Length) return true;
            i += 1 + d[i];
            if (i + 2 > d.Length) return true;
            var end = Math.Min(d.Length, i + 2 + (d[i] << 8 | d[i + 1]));
            i += 2;
            while (i + 4 <= end)
            {
                var ext = d[i] << 8 | d[i + 1];
                var len = d[i + 2] << 8 | d[i + 3];
                var body = d.Slice(i + 4, Math.Min(len, end - i - 4));
                if (ext == 0x0000 && body.Length > 5)
                {
                    var nameLen = body[3] << 8 | body[4];
                    if (5 + nameLen <= body.Length) p.Fields["sni"] = Encoding.ASCII.GetString(body.Slice(5, nameLen));
                }
                else if (ext == 0x0010 && body.Length > 2)
                {
                    var protocols = new List<string>();
                    var j = 2;
                    while (j < body.Length)
                    {
                        var l = body[j];
                        if (j + 1 + l > body.Length) break;
                        protocols.Add(Encoding.ASCII.GetString(body.Slice(j + 1, l)));
                        j += 1 + l;
                    }
                    if (protocols.Count > 0) p.Fields["alpn"] = string.Join(", ", protocols);
                }
                else if (ext == 0x002b && body.Length > 1)
                {
                    for (var j = 1; j + 1 < body.Length; j += 2)
                        if (body[j] == 0x03 && body[j + 1] == 0x04) p.Fields["tls13"] = "1";
                }
                i += 4 + len;
            }
        }
        catch (ArgumentOutOfRangeException)
        {
        }
        return true;
    }

    public static bool TryHttp(ReadOnlySpan<byte> d, PayloadPacket p)
    {
        var head = Encoding.ASCII.GetString(d[..Math.Min(d.Length, 2048)]);
        var isRequest = HttpMethods.Any(m => head.StartsWith(m, StringComparison.Ordinal));
        var isResponse = head.StartsWith("HTTP/1.", StringComparison.Ordinal);
        if (!isRequest && !isResponse) return false;
        var lines = head.Split("\r\n");
        p.Kind = isRequest ? "http-request" : "http-response";
        var first = lines[0].Split(' ', 3);
        if (isRequest)
        {
            p.Fields["method"] = first[0];
            if (first.Length > 1) p.Fields["path"] = first[1].Length > 200 ? first[1][..200] + "…" : first[1];
        }
        else if (first.Length > 1)
        {
            p.Fields["status"] = first.Length > 2 ? $"{first[1]} {first[2]}" : first[1];
        }
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            var name = line[..colon].Trim().ToLowerInvariant();
            var value = line[(colon + 1)..].Trim();
            if (name is "host" or "user-agent" or "content-type" or "server" or "location" or "content-length")
                p.Fields[name] = value.Length > 160 ? value[..160] + "…" : value;
        }
        return true;
    }

    public static bool TryDns(ReadOnlySpan<byte> d, PayloadPacket p)
    {
        if (d.Length < 12) return false;
        var response = (d[2] & 0x80) != 0;
        var questions = d[4] << 8 | d[5];
        var answers = d[6] << 8 | d[7];
        if (questions == 0) return false;
        var i = 12;
        var labels = new List<string>();
        while (i < d.Length && d[i] != 0)
        {
            var len = d[i];
            if ((len & 0xC0) != 0 || i + 1 + len > d.Length) return false;
            labels.Add(Encoding.ASCII.GetString(d.Slice(i + 1, len)));
            i += 1 + len;
        }
        if (i + 3 > d.Length) return false;
        var qtype = d[i + 1] << 8 | d[i + 2];
        p.Kind = response ? "dns-response" : "dns-query";
        p.Fields["name"] = string.Join('.', labels);
        p.Fields["type"] = qtype switch { 1 => "A", 28 => "AAAA", 5 => "CNAME", 15 => "MX", 16 => "TXT", 65 => "HTTPS", 12 => "PTR", 33 => "SRV", _ => qtype.ToString() };
        if (response) p.Fields["answers"] = answers.ToString();
        return true;
    }

    public static bool TryNetBios(ReadOnlySpan<byte> d, PayloadPacket p)
    {
        if (d.Length < 50 || d[12] != 0x20 || d[45] != 0) return false;
        var raw = new byte[16];
        for (var i = 0; i < 16; i++)
        {
            int hi = d[13 + i * 2] - 'A', lo = d[14 + i * 2] - 'A';
            if (hi is < 0 or > 15 || lo is < 0 or > 15) return false;
            raw[i] = (byte)(hi << 4 | lo);
        }
        var name = new string(Encoding.ASCII.GetString(raw, 0, 15).TrimEnd(' ', '\0').Select(c => c is >= ' ' and < '\x7f' ? c : '·').ToArray());
        var qtype = d[46] << 8 | d[47];
        p.Kind = (d[2] & 0x80) != 0 ? "netbios-response" : "netbios-query";
        p.Fields["name"] = name.Length == 0 ? "?" : name;
        p.Fields["type"] = qtype == 0x21 ? "NBSTAT" : "NB";
        return true;
    }

    private static double Printable(ReadOnlySpan<byte> d)
    {
        if (d.Length == 0) return 0;
        var ok = 0;
        foreach (var b in d)
            if (b is >= 0x20 and < 0x7F or (byte)'\r' or (byte)'\n' or (byte)'\t') ok++;
        return ok / (double)d.Length;
    }

    private static string Line(ReadOnlySpan<byte> d)
    {
        var s = Encoding.ASCII.GetString(d[..Math.Min(d.Length, 200)]);
        var nl = s.IndexOfAny(['\r', '\n']);
        return nl > 0 ? s[..nl] : s;
    }

    private static string Clean(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var ch in s) sb.Append(char.IsControl(ch) && ch is not '\n' and not '\t' ? '·' : ch);
        return sb.ToString().Trim();
    }
}
