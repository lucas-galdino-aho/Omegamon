using System.IO;
using System.Net;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.Service;
using Omegamon.WarGreymon;
using Omegamon.AlterS;

namespace Omegamon.Tests;

public class ThreatTests
{
    private static ConnectionEvent Inbound(string ip, long? asn, int localPort = 445, Verdict verdict = Verdict.Deny, AddressCategory category = AddressCategory.Public, int? abuse = null) => new()
    {
        Direction = Direction.Inbound,
        RemoteAddress = ip,
        LocalPort = localPort,
        Verdict = verdict,
        Timestamp = DateTime.Now,
        Intel = new IpIntel { Address = ip, Category = category, Asn = asn, AsnOrg = asn == null ? null : "Snap Inc", CountryCode = "US", AbuseScore = abuse }
    };

    [Theory]
    [InlineData("AS15169", 15169L, true)]
    [InlineData("as15169", 15169L, true)]
    [InlineData("AS15169", 13335L, false)]
    [InlineData("AS15169", null, false)]
    public void Asn_pattern_matches_owner(string pattern, long? asn, bool expected) =>
        Assert.Equal(expected, HostPattern.Matches(pattern, IPAddress.Parse("142.250.79.36"), [], asn));

    [Fact]
    public void Asn_is_not_a_name_pattern()
    {
        Assert.True(HostPattern.TryParseAsn("AS396982", out var asn));
        Assert.Equal(396982, asn);
        Assert.False(HostPattern.IsNamePattern("AS396982"));
        Assert.True(HostPattern.IsNamePattern("*.snapchat.com"));
        Assert.False(HostPattern.TryParseAsn("ASX", out _));
        Assert.False(HostPattern.TryParseAsn("as.example.com", out _));
    }

    [Fact]
    public void Crest_book_denies_by_owner()
    {
        var file = Path.Combine(Path.GetTempPath(), $"omegamon-asn-{Guid.NewGuid():N}.json");
        try
        {
            var book = new CrestBook(file, null);
            book.Add(new Crest { Action = Verdict.Deny, Direction = Direction.Inbound, Host = "AS396982" });
            Assert.Equal(Verdict.Deny, book.Match(Direction.Inbound, Transport.Tcp, null, IPAddress.Parse("35.190.0.1"), 443, 50000, [], 396982)!.Action);
            Assert.Null(book.Match(Direction.Inbound, Transport.Tcp, null, IPAddress.Parse("35.190.0.1"), 443, 50000, [], 15169));
        }
        finally
        {
            if (File.Exists(file)) File.Delete(file);
        }
    }

    [Fact]
    public void Alert_raised_after_three_attempts_from_same_ip()
    {
        var w = new InboundWatch();
        Assert.False(w.Record(Inbound("35.190.0.1", null)));
        Assert.False(w.Record(Inbound("35.190.0.1", null)));
        Assert.True(w.Record(Inbound("35.190.0.1", null, 3389)));
        var a = Assert.Single(w.Snapshot());
        Assert.False(a.ByOwner);
        Assert.Equal(3, a.Attempts);
        Assert.Equal([445, 3389], a.Ports);
    }

    [Fact]
    public void Owner_alert_aggregates_many_ips()
    {
        var w = new InboundWatch();
        for (var i = 1; i <= 5; i++) w.Record(Inbound($"35.190.0.{i}", 396982));
        var owner = Assert.Single(w.Snapshot(), x => x.ByOwner);
        Assert.Equal(396982, owner.Asn);
        Assert.Equal(5, owner.Addresses.Length);
        Assert.Equal("Snap Inc", owner.Org);
    }

    [Fact]
    public void Bad_reputation_alerts_on_first_attempt()
    {
        var w = new InboundWatch();
        Assert.True(w.Record(Inbound("45.9.20.1", null, abuse: 90)));
    }

    [Fact]
    public void Allowed_outbound_and_private_traffic_never_alert()
    {
        var w = new InboundWatch();
        for (var i = 0; i < 10; i++)
        {
            w.Record(Inbound("35.190.0.1", 1, verdict: Verdict.Allow));
            w.Record(Inbound("192.168.0.5", null, category: AddressCategory.Private));
            var outbound = Inbound("35.190.0.2", 1);
            outbound.Direction = Direction.Outbound;
            w.Record(outbound);
        }
        Assert.Empty(w.Snapshot());
    }

    [Fact]
    public void Dismissed_alert_stays_quiet()
    {
        var w = new InboundWatch();
        for (var i = 0; i < 3; i++) w.Record(Inbound("35.190.0.1", null));
        var key = Assert.Single(w.Snapshot()).Key;
        Assert.True(w.Dismiss(key));
        for (var i = 0; i < 5; i++) Assert.False(w.Record(Inbound("35.190.0.1", null)));
        Assert.Empty(w.Snapshot());
    }

    [Theory]
    [InlineData("35.190.17.200", 16, "35.190.0.0")]
    [InlineData("35.190.17.200", 20, "35.190.16.0")]
    [InlineData("35.190.17.200", 32, "35.190.17.200")]
    [InlineData("2600:1900:4000:1234::1", 32, "2600:1900::")]
    public void Prefix_mask_zeroes_host_bits(string ip, int prefix, string expected) =>
        Assert.Equal(IPAddress.Parse(expected), WarGreymonEngine.Mask(IPAddress.Parse(ip), prefix));

    [Theory]
    [InlineData("00000001000000.000000:000", 1440)]
    [InlineData("00000000010000.000000:000", 60)]
    [InlineData("1.00:00:00", 1440)]
    public void Reads_wmi_lifetimes(string value, int minutes) => Assert.Equal(minutes, AlterSEngine.Minutes(value));

    [Fact]
    public void Reads_numeric_lifetimes() => Assert.Equal(60, AlterSEngine.Minutes(3600u));
}

public class LocalAddressTests
{
    [Fact]
    public void Own_ipv6_is_this_machine_and_never_alerts()
    {
        Omegamon.Analyzer.LocalAddresses.Load([(System.Net.IPAddress.Parse("2804:868:d061:7570:a8a8:764f:e729:86b3"), 128), (System.Net.IPAddress.Parse("2804:868:d061:7570:5cfa:5ef9:8cd1:ea10"), 64)]);
        Assert.Equal(AddressCategory.Self, Omegamon.Analyzer.AddressClassifier.Classify(System.Net.IPAddress.Parse("2804:868:d061:7570:a8a8:764f:e729:86b3")));
        Assert.Equal(AddressCategory.Private, Omegamon.Analyzer.AddressClassifier.Classify(System.Net.IPAddress.Parse("2804:868:d061:7570::42")));
        Assert.Equal(AddressCategory.Public, Omegamon.Analyzer.AddressClassifier.Classify(System.Net.IPAddress.Parse("2804:868:d061:9999::1")));

        var w = new InboundWatch();
        for (var i = 0; i < 20; i++)
            w.Record(new ConnectionEvent
            {
                Direction = Direction.Inbound, RemoteAddress = "2804:868:d061:7570:a8a8:764f:e729:86b3", RemotePort = 49160 + i, LocalPort = 53, Verdict = Verdict.Unknown, Timestamp = DateTime.Now,
                Intel = new IpIntel { Category = Omegamon.Analyzer.AddressClassifier.Classify(System.Net.IPAddress.Parse("2804:868:d061:7570:a8a8:764f:e729:86b3")) }
            });
        Assert.Empty(w.Snapshot());
    }
}
