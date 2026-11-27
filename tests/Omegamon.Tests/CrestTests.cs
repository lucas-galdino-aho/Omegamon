using System.IO;
using System.Net;
using Omegamon.Core;
using Omegamon.Core.Crests;
using Omegamon.Service;

namespace Omegamon.Tests;

public class CrestTests : IDisposable
{
    private const string Chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
    private readonly string _file = Path.Combine(Path.GetTempPath(), $"omegamon-test-{Guid.NewGuid():N}.json");
    private readonly CrestBook _book;

    public CrestTests()
    {
        _book = new CrestBook(_file, @"C:\Omegamon\omegamon-service.exe");
        _book.Load();
    }

    public void Dispose()
    {
        if (File.Exists(_file)) File.Delete(_file);
    }

    private Crest? Match(Direction d, Transport t, string? app, string ip, int rport, int lport = 50000, params string[] names) =>
        _book.Match(d, t, app, IPAddress.Parse(ip), rport, lport, names);

    [Fact]
    public void Baseline_allows_dns_for_any_app()
    {
        var c = Match(Direction.Outbound, Transport.Udp, @"C:\evil.exe", "1.1.1.1", 53);
        Assert.NotNull(c);
        Assert.True(c!.IsBaseline);
        Assert.Equal(Verdict.Allow, c.Action);
    }

    [Fact]
    public void Baseline_allows_loopback_both_directions()
    {
        Assert.NotNull(Match(Direction.Outbound, Transport.Tcp, Chrome, "127.0.0.1", 9222));
        Assert.NotNull(Match(Direction.Inbound, Transport.Tcp, Chrome, "::1", 50123));
    }

    [Fact]
    public void Baseline_dhcp_requires_ports()
    {
        Assert.NotNull(Match(Direction.Outbound, Transport.Udp, "System", "255.255.255.255", 67, 68));
        Assert.Null(Match(Direction.Outbound, Transport.Udp, "System", "255.255.255.255", 67, 5000));
    }

    [Fact]
    public void Baseline_allows_self_only()
    {
        Assert.NotNull(Match(Direction.Outbound, Transport.Tcp, @"C:\Omegamon\omegamon-service.exe", "8.8.8.8", 443));
        Assert.Null(Match(Direction.Outbound, Transport.Tcp, @"C:\Omegamon\other.exe", "8.8.8.8", 443));
    }

    [Fact]
    public void Baseline_blocks_netbios_to_internet_only()
    {
        var c = Match(Direction.Outbound, Transport.Udp, "System", "142.251.154.4", 137);
        Assert.NotNull(c);
        Assert.Equal(Baseline.NetBiosInternet, c!.Id);
        Assert.Equal(Verdict.Deny, c.Action);
        Assert.Null(Match(Direction.Outbound, Transport.Udp, "System", "192.168.1.20", 137));
        Assert.Null(Match(Direction.Outbound, Transport.Udp, "System", "fe80::1", 137));
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("1.0.0.1", true)]
    [InlineData("11.0.0.1", true)]
    [InlineData("100.63.255.255", true)]
    [InlineData("100.128.0.0", true)]
    [InlineData("172.15.255.255", true)]
    [InlineData("172.32.0.0", true)]
    [InlineData("192.167.255.255", true)]
    [InlineData("192.169.0.0", true)]
    [InlineData("223.255.255.255", true)]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("0.1.2.3", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("169.254.1.1", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("172.31.255.255", false)]
    [InlineData("192.168.0.1", false)]
    [InlineData("224.0.0.251", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("::1", false)]
    public void Internet_pattern_covers_public_space_only(string ip, bool expected) =>
        Assert.Equal(expected, HostPattern.Matches(HostPattern.Internet, IPAddress.Parse(ip), []));

    [Fact]
    public void Internet_networks_are_disjoint_cidrs()
    {
        var v4 = HostPattern.InternetNetworks.Where(n => n.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToList();
        Assert.Equal(51, v4.Count);
        foreach (var a in v4)
            foreach (var b in v4)
                if (!ReferenceEquals(a, b) && a != b) Assert.False(a.Contains(b.BaseAddress));
        Assert.False(HostPattern.IsNamePattern(HostPattern.Internet));
        Assert.False(HostPattern.IsAddressPattern(HostPattern.Internet));
    }

    [Theory]
    [InlineData("142.251.154.4", "4.154.251.142.in-addr.arpa")]
    [InlineData("2001:db8::1", "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")]
    public void Ptr_query_name(string ip, string expected) =>
        Assert.Equal(expected, Omegamon.Analyzer.PtrLookup.ArpaName(IPAddress.Parse(ip)));

    [Fact]
    public void Unknown_connection_has_no_match()
    {
        Assert.Null(Match(Direction.Outbound, Transport.Tcp, Chrome, "142.250.79.36", 443, 50000, "www.google.com"));
    }

    [Fact]
    public void Wildcard_host_matches_subdomains_and_root()
    {
        _book.Add(new Crest { Action = Verdict.Allow, AppPath = Chrome, Host = "*.google.com" });
        Assert.NotNull(Match(Direction.Outbound, Transport.Tcp, Chrome, "142.250.79.36", 443, 50000, "www.google.com"));
        Assert.NotNull(Match(Direction.Outbound, Transport.Tcp, Chrome, "142.250.79.36", 443, 50000, "google.com"));
        Assert.Null(Match(Direction.Outbound, Transport.Tcp, Chrome, "142.250.79.36", 443, 50000, "notgoogle.com"));
    }

    [Fact]
    public void App_path_is_case_insensitive()
    {
        _book.Add(new Crest { Action = Verdict.Allow, AppPath = Chrome });
        Assert.NotNull(Match(Direction.Outbound, Transport.Tcp, Chrome.ToLowerInvariant(), "8.8.8.8", 443));
    }

    [Fact]
    public void Deny_wins_over_allow()
    {
        _book.Add(new Crest { Action = Verdict.Allow, AppPath = Chrome });
        _book.Add(new Crest { Action = Verdict.Deny, AppPath = Chrome, Host = "10.0.0.0/8" });
        Assert.Equal(Verdict.Deny, Match(Direction.Outbound, Transport.Tcp, Chrome, "10.1.2.3", 443)!.Action);
        Assert.Equal(Verdict.Allow, Match(Direction.Outbound, Transport.Tcp, Chrome, "8.8.8.8", 443)!.Action);
    }

    [Fact]
    public void Direction_is_respected()
    {
        _book.Add(new Crest { Action = Verdict.Allow, Direction = Direction.Outbound, AppPath = Chrome });
        Assert.Null(Match(Direction.Inbound, Transport.Tcp, Chrome, "8.8.8.8", 443));
    }

    [Fact]
    public void Disabled_and_expired_crests_do_not_match()
    {
        var c = new Crest { Action = Verdict.Allow, AppPath = Chrome };
        _book.Add(c);
        _book.SetEnabled(c.Id, false);
        Assert.Null(Match(Direction.Outbound, Transport.Tcp, Chrome, "8.8.8.8", 443));
        _book.Add(new Crest { Action = Verdict.Allow, AppPath = Chrome, Duration = CrestDuration.Once, ExpiresAt = DateTime.Now.AddSeconds(-1) });
        Assert.Null(Match(Direction.Outbound, Transport.Tcp, Chrome, "8.8.8.8", 443));
    }

    [Fact]
    public void Once_crests_are_not_persisted()
    {
        _book.Add(new Crest { Action = Verdict.Allow, AppPath = Chrome, Duration = CrestDuration.Once, ExpiresAt = DateTime.Now.AddMinutes(1) });
        _book.Add(new Crest { Action = Verdict.Deny, AppPath = Chrome });
        var reloaded = new CrestBook(_file, null);
        reloaded.Load();
        var only = Assert.Single(reloaded.UserCrests());
        Assert.Equal(Verdict.Deny, only.Action);
    }

    [Fact]
    public void RemoveMany_removes_only_user_crests_and_persists_once()
    {
        var a = new Crest { Action = Verdict.Allow, AppPath = Chrome };
        var b = new Crest { Action = Verdict.Deny, AppPath = Chrome, Host = "1.2.3.4" };
        var keep = new Crest { Action = Verdict.Deny, AppPath = Chrome, Host = "5.6.7.8" };
        _book.Add(a);
        _book.Add(b);
        _book.Add(keep);
        var baseline = _book.BaselineCrests[0].Id;
        var removed = _book.RemoveMany([a.Id, b.Id, baseline, Guid.NewGuid()]);
        Assert.Equal(new[] { a.Id, b.Id }.Order(), removed.Order());
        Assert.NotNull(_book.Find(baseline));
        var reloaded = new CrestBook(_file, null);
        reloaded.Load();
        Assert.Equal(keep.Id, Assert.Single(reloaded.UserCrests()).Id);
    }

    [Fact]
    public void Factory_inbound_port_scope_uses_local_port()
    {
        var c = CrestFactory.FromFlow(Direction.Inbound, Transport.Tcp, Chrome, "chrome.exe", "192.168.0.10", 51000, 8080, null,
            Verdict.Allow, CrestScope.AppDestinationPort, CrestDuration.Permanent, null, 30);
        Assert.Equal(8080, c.LocalPort);
        Assert.Null(c.Port);
        Assert.Equal("192.168.0.10", c.Host);
        Assert.Equal(Transport.Tcp, c.Transport);
    }

    [Fact]
    public void Factory_app_scope_has_no_host()
    {
        var c = CrestFactory.FromFlow(Direction.Outbound, Transport.Tcp, Chrome, "chrome.exe", "8.8.8.8", 443, 50000, "dns.google",
            Verdict.Deny, CrestScope.App, CrestDuration.Once, "dns.google", 30);
        Assert.Null(c.Host);
        Assert.Null(c.Port);
        Assert.NotNull(c.ExpiresAt);
    }

    [Fact]
    public void Pending_key_uses_local_port_for_inbound()
    {
        var a = new ConnectionEvent { Direction = Direction.Inbound, AppPath = Chrome, RemoteAddress = "1.2.3.4", RemotePort = 50001, LocalPort = 8080, Transport = Transport.Tcp };
        var b = new ConnectionEvent { Direction = Direction.Inbound, AppPath = Chrome, RemoteAddress = "1.2.3.4", RemotePort = 50002, LocalPort = 8080, Transport = Transport.Tcp };
        Assert.Equal(PendingBook.KeyFor(a), PendingBook.KeyFor(b));
    }
}
