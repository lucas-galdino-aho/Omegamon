using Omegamon.Core;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Tests;

public class PendingViewModelTests
{
    private static PendingFlow Flow(string key, int minute, long hits = 1) => new()
    {
        Key = key,
        AppName = key,
        RemoteAddress = "10.0.0.1",
        Hits = hits,
        FirstSeen = new DateTime(2026, 11, 24, 16, minute, 0),
        LastSeen = new DateTime(2026, 11, 24, 16, minute, 0),
    };

    [Fact]
    public void New_and_updated_items_in_same_batch_do_not_duplicate_keys()
    {
        var vm = new PendingViewModel(new DigiviceLink());
        vm.Update([Flow("a", 1), Flow("b", 2)]);

        vm.Update([Flow("x", 0), Flow("a", 3, hits: 2), Flow("b", 2)]);
        vm.Update([Flow("x", 0), Flow("a", 3, hits: 2), Flow("b", 2)]);

        var keys = vm.Items.Select(p => p.Key).ToList();
        Assert.Equal(keys.Count, keys.Distinct().Count());
        Assert.Equal(["a", "b", "x"], keys.Order());
        Assert.Equal(2, vm.Items.Single(p => p.Key == "a").Hits);
    }

    [Fact]
    public void Duplicate_keys_from_service_are_tolerated()
    {
        var vm = new PendingViewModel(new DigiviceLink());
        vm.Update([Flow("a", 1), Flow("a", 2)]);
        Assert.Single(vm.Items);
    }
}
