using System.Net;
using Omegamon.Analyzer;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.MetalGarurumon;
using Omegamon.Service;

namespace Omegamon.Tests;

public class IntelTests
{
    [Theory]
    [InlineData("10.20.30.40", AddressCategory.Private)]
    [InlineData("172.20.1.1", AddressCategory.Private)]
    [InlineData("192.168.1.1", AddressCategory.Private)]
    [InlineData("100.64.0.1", AddressCategory.Cgnat)]
    [InlineData("169.254.10.10", AddressCategory.LinkLocal)]
    [InlineData("224.0.0.251", AddressCategory.Multicast)]
    [InlineData("255.255.255.255", AddressCategory.Broadcast)]
    [InlineData("127.0.0.1", AddressCategory.Loopback)]
    [InlineData("8.8.8.8", AddressCategory.Public)]
    [InlineData("fe80::1", AddressCategory.LinkLocal)]
    [InlineData("ff02::fb", AddressCategory.Multicast)]
    [InlineData("fd00::1", AddressCategory.Private)]
    [InlineData("2606:4700::1111", AddressCategory.Public)]
    [InlineData("::ffff:10.0.0.1", AddressCategory.Private)]
    [InlineData("0.0.0.0", AddressCategory.Unspecified)]
    public void Classifies_addresses(string ip, AddressCategory expected) =>
        Assert.Equal(expected, AddressClassifier.Classify(IPAddress.Parse(ip)));

    [Fact]
    public void Parses_dns_client_results()
    {
        var (names, ips) = DnsSensor.ParseResults("www.google.com", "type:  5 www.l.google.com;142.250.79.36;::ffff:142.250.79.37;2800:3f0:4001:810::2004;");
        Assert.Equal(["www.google.com", "www.l.google.com"], names);
        Assert.Equal(3, ips.Count);
        Assert.Contains(IPAddress.Parse("142.250.79.37"), ips);
    }

    [Fact]
    public void Dns_map_resolves_names_and_patterns()
    {
        var map = new DnsMap();
        string? resolved = null;
        map.Resolved += (n, _) => resolved = n;
        map.Record(["api.github.com"], [IPAddress.Parse("140.82.112.5")]);
        Assert.Equal("api.github.com", resolved);
        Assert.Contains("api.github.com", map.NamesFor(IPAddress.Parse("::ffff:140.82.112.5")));
        Assert.Single(map.AddressesMatching("*.github.com"));
        Assert.Empty(map.AddressesMatching("*.gitlab.com"));
    }

    [Theory]
    [InlineData("www.google.com", "*.google.com")]
    [InlineData("a.b.c.example.org", "*.example.org")]
    [InlineData("foo.bar.com.br", "*.bar.com.br")]
    [InlineData("x.co.uk", "*.x.co.uk")]
    [InlineData("github.com", "*.github.com")]
    [InlineData("co.uk", "co.uk")]
    [InlineData("localhost", "localhost")]
    public void Suggests_wildcards(string fqdn, string expected) => Assert.Equal(expected, HostPattern.SuggestWildcard(fqdn));

    [Fact]
    public void Stats_count_verdicts_and_timeline()
    {
        var s = new StatsTracker();
        s.Record(new ConnectionEvent { Verdict = Verdict.Allow, AppName = "a.exe", RemoteAddress = "1.1.1.1", Timestamp = DateTime.Now });
        s.Record(new ConnectionEvent { Verdict = Verdict.Deny, AppName = "a.exe", RemoteAddress = "2.2.2.2", Timestamp = DateTime.Now, Direction = Direction.Inbound });
        s.Record(new ConnectionEvent { Verdict = Verdict.Unknown, AppName = "b.exe", RemoteAddress = "2.2.2.2", Timestamp = DateTime.Now });
        var snap = s.Snapshot(1, 5);
        Assert.Equal(3, snap.Total);
        Assert.Equal(1, snap.Allowed);
        Assert.Equal(1, snap.Denied);
        Assert.Equal(1, snap.Unknown);
        Assert.Equal(1, snap.Inbound);
        Assert.Equal(2, snap.UniqueApps);
        Assert.Equal(60, snap.Timeline.Count);
        Assert.Equal(3, snap.Timeline[^1].Allowed + snap.Timeline[^1].Denied + snap.Timeline[^1].Unknown);
        Assert.Equal("a.exe", snap.TopApps[0].Label);
    }
}
