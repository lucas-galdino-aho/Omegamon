using System.Windows.Data;
using Omegamon.Core;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Tests;

public class ConnectionGroupingTests
{
    private static ConnectionEvent Event(int port, string app, IpIntel? intel = null, string? fqdn = null) =>
        new() { RemoteAddress = "10.0.0." + port % 250, RemotePort = port, AppName = app, Intel = intel, Fqdn = fqdn, Verdict = Verdict.Allow };

    private static List<object> Groups(ConnectionGrouping mode, IEnumerable<ConnectionEvent> events)
    {
        var view = new ListCollectionView(events.ToList());
        view.GroupDescriptions.Add(new PropertyGroupDescription(null, new ConnectionGroupKey(mode)) { CustomSort = GroupNameComparer.Instance });
        return view.Groups.OfType<CollectionViewGroup>().Select(g => g.Name).ToList();
    }

    [Fact]
    public void Ports_sort_numerically()
    {
        var names = Groups(ConnectionGrouping.Port, [Event(8080, "a"), Event(443, "a"), Event(80, "a"), Event(443, "b")]);
        Assert.Equal(new object[] { 80, 443, 8080 }, names);
    }

    [Fact]
    public void Unknown_owner_goes_last_and_owner_includes_asn()
    {
        var google = new IpIntel { Asn = 15169, AsnOrg = "Google LLC" };
        var bare = new IpIntel { Asn = 13335 };
        var names = Groups(ConnectionGrouping.Owner, [Event(1, "a"), Event(2, "a", google), Event(3, "a", bare)]);
        Assert.Equal(new object[] { "AS13335", "Google LLC · AS15169", "" }, names);
    }

    [Fact]
    public void Destination_prefers_name_over_address()
    {
        var names = Groups(ConnectionGrouping.Destination, [Event(443, "a", fqdn: "www.google.com"), Event(443, "a")]);
        Assert.Contains("www.google.com", names);
        Assert.Contains("10.0.0.193", names);
    }

    [Fact]
    public void Apps_group_case_insensitively_ordered()
    {
        var names = Groups(ConnectionGrouping.App, [Event(1, "zoom.exe"), Event(2, "Chrome.exe"), Event(3, "chrome.exe"), Event(4, "")]);
        Assert.Equal("", names[^1]);
        Assert.Equal("zoom.exe", names[^2]);
    }
}
