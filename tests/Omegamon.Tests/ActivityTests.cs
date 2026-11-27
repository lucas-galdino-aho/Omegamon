using System.IO;
using Omegamon.Core;
using Omegamon.Core.Crests;

namespace Omegamon.Tests;

public class ActivityTests
{
    private static ConnectionEvent Event(Verdict verdict, Guid? crest = null, bool enforced = true, string remote = "203.0.113.5", int port = 137, DateTime? at = null) => new()
    {
        Timestamp = at ?? DateTime.Now, Direction = Direction.Outbound, Transport = Transport.Udp, AppName = "System", AppPath = "System", RemoteAddress = remote,
        RemotePort = port, LocalPort = 137, Verdict = verdict, CrestId = crest, CrestName = crest == null ? null : "rule", Enforced = enforced,
        Intel = new IpIntel { CountryCode = "US", Asn = 8075, AsnOrg = "Microsoft Corporation" }
    };

    [Fact]
    public void Repeated_blocks_are_aggregated_with_first_last_and_count()
    {
        var book = new ActivityBook(null);
        var t0 = DateTime.Now.AddMinutes(-5);
        book.Add(Event(Verdict.Deny, at: t0));
        book.Add(Event(Verdict.Deny, at: t0.AddMinutes(2)));
        book.Add(Event(Verdict.Deny, at: t0.AddMinutes(1)));
        var e = Assert.Single(book.Blocked());
        Assert.Equal(3, e.Count);
        Assert.Equal(t0, e.First);
        Assert.Equal(t0.AddMinutes(2), e.Last);
        Assert.Equal(ActivityReason.DefaultDeny, e.Reason);
        Assert.Equal("Microsoft Corporation", e.AsnOrg);
    }

    [Fact]
    public void Real_and_would_block_and_allows_stay_apart()
    {
        var book = new ActivityBook(null);
        var rule = Guid.NewGuid();
        book.Add(Event(Verdict.Deny, rule));
        book.Add(Event(Verdict.Deny, rule, enforced: false));
        book.Add(Event(Verdict.Allow, rule, port: 443));
        book.Add(Event(Verdict.Allow));
        book.Add(Event(Verdict.Unknown));
        Assert.Equal(2, book.Blocked().Count);
        Assert.Equal(3, book.ForCrest(rule).Count);
        Assert.Contains(book.ForCrest(rule), e => e.Verdict == Verdict.Deny && !e.Enforced);
        Assert.Equal(3, book.Count);
    }

    [Fact]
    public void Expired_holds_and_external_drops_get_their_own_reason()
    {
        var book = new ActivityBook(null);
        book.AddExpiredHold(new PendingFlow { Direction = Direction.Outbound, Transport = Transport.Tcp, AppName = "x.exe", RemoteAddress = "198.51.100.1", RemotePort = 443 }, DateTime.Now);
        var external = Event(Verdict.Deny, remote: "198.51.100.9");
        external.BlockedExternally = true;
        book.Add(external);
        var reasons = book.Blocked().Select(e => e.Reason).ToHashSet();
        Assert.Contains(ActivityReason.HoldExpired, reasons);
        Assert.Contains(ActivityReason.External, reasons);
    }

    [Fact]
    public void Old_entries_are_pruned_and_history_survives_a_restart()
    {
        var file = Path.Combine(Path.GetTempPath(), $"omegamon-activity-{Guid.NewGuid():N}.json");
        try
        {
            var book = new ActivityBook(file, retentionDays: 7);
            book.Add(Event(Verdict.Deny, at: DateTime.Now.AddDays(-8)));
            book.Add(Event(Verdict.Deny, remote: "198.51.100.2"));
            book.Prune(DateTime.Now);
            book.Save();
            var reloaded = new ActivityBook(file, retentionDays: 7);
            reloaded.Load();
            var e = Assert.Single(reloaded.Blocked());
            Assert.Equal("198.51.100.2", e.RemoteAddress);
            reloaded.Add(Event(Verdict.Deny, remote: "198.51.100.2"));
            Assert.Equal(2, Assert.Single(reloaded.Blocked()).Count);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void Book_stays_bounded()
    {
        var book = new ActivityBook(null, maxEntries: 100);
        for (var i = 0; i < 250; i++) book.Add(Event(Verdict.Deny, port: 1000 + i, at: DateTime.Now.AddSeconds(i)));
        Assert.True(book.Count <= 100);
        Assert.Contains(book.Blocked(), e => e.RemotePort == 1249);
    }

    [Fact]
    public void Decided_crest_keeps_the_analyzed_flow_and_ui_copy_drops_it()
    {
        var p = new PendingFlow
        {
            Key = "k", Direction = Direction.Outbound, Transport = Transport.Udp, AppName = "System", AppPath = "System", RemoteAddress = "4.150.223.106",
            RemotePort = 137, LocalPort = 137, Hits = 118, Blocked = true, Suspicion = ["raw-ip"], Intel = new IpIntel { AsnOrg = "Microsoft Corporation" }
        };
        var crest = CrestFactory.FromPending(p, new DecideRequest { PendingKey = "k", Action = Verdict.Deny, Source = CrestSource.Gabumon }, 30);
        Assert.Equal(CrestSource.Gabumon, crest.Source);
        Assert.NotNull(crest.Origin);
        Assert.Equal(118, crest.Origin!.Attempts);
        Assert.True(crest.Origin.WasBlocked);
        Assert.Equal(["raw-ip"], crest.Origin.Suspicion!);
        var ui = crest.Summary();
        Assert.Null(ui.Origin);
        Assert.Equal(CrestSource.Gabumon, ui.Source);
        Assert.NotNull(crest.Origin);
    }

    [Fact]
    public void Touch_counts_hits_for_drops_matched_by_filter()
    {
        var file = Path.Combine(Path.GetTempPath(), $"omegamon-crests-{Guid.NewGuid():N}.json");
        var book = new CrestBook(file, null);
        var crest = new Crest { Action = Verdict.Deny, Host = "203.0.113.5" };
        try
        {
            book.Add(crest);
            var before = book.HitVersion;
            book.Touch(crest.Id);
            book.Touch(crest.Id);
            Assert.Equal(2, book.Find(crest.Id)!.Hits);
            Assert.NotNull(book.Find(crest.Id)!.LastHit);
            Assert.True(book.HitVersion > before);
        }
        finally
        {
            File.Delete(file);
        }
    }
}
