using System.Runtime.InteropServices;
using Omegamon.WarGreymon.Interop;

namespace Omegamon.Tests;

public class WfpLayoutTests
{
    [Fact]
    public void Process_is_64_bit() => Assert.Equal(8, IntPtr.Size);

    [Theory]
    [InlineData(typeof(FWP_VALUE0), 16)]
    [InlineData(typeof(FWP_BYTE_BLOB), 16)]
    [InlineData(typeof(FWPM_DISPLAY_DATA0), 16)]
    [InlineData(typeof(FWPM_FILTER_CONDITION0), 40)]
    [InlineData(typeof(FWPM_ACTION0), 20)]
    [InlineData(typeof(FWPM_FILTER0), 200)]
    [InlineData(typeof(FWPM_SESSION0), 72)]
    [InlineData(typeof(FWPM_PROVIDER0), 64)]
    [InlineData(typeof(FWPM_SUBLAYER0), 72)]
    [InlineData(typeof(FWPM_NET_EVENT_SUBSCRIPTION0), 32)]
    [InlineData(typeof(FWP_V4_ADDR_AND_MASK), 8)]
    [InlineData(typeof(FWP_V6_ADDR_AND_MASK), 17)]
    public void Struct_sizes_match_sdk_x64(Type type, int size) => Assert.Equal(size, Marshal.SizeOf(type));

    [Theory]
    [InlineData("flags", 32)]
    [InlineData("providerKey", 40)]
    [InlineData("providerData", 48)]
    [InlineData("layerKey", 64)]
    [InlineData("subLayerKey", 80)]
    [InlineData("weight", 96)]
    [InlineData("numFilterConditions", 112)]
    [InlineData("filterCondition", 120)]
    [InlineData("action", 128)]
    [InlineData("providerContextLo", 152)]
    [InlineData("reserved", 168)]
    [InlineData("filterId", 176)]
    [InlineData("effectiveWeight", 184)]
    public void Filter_offsets_match_sdk_x64(string field, int offset) =>
        Assert.Equal(offset, (int)Marshal.OffsetOf<FWPM_FILTER0>(field));

    [Fact]
    public void Condition_value_offset() => Assert.Equal(24, (int)Marshal.OffsetOf<FWPM_FILTER_CONDITION0>("conditionValue"));

    [Fact]
    public void Value_union_offset() => Assert.Equal(8, (int)Marshal.OffsetOf<FWP_VALUE0>("value"));

    [Fact]
    public void Sublayer_weight_offset() => Assert.Equal(64, (int)Marshal.OffsetOf<FWPM_SUBLAYER0>("weight"));

    [Fact]
    public void Net_event3_layout_constants()
    {
        Assert.Equal(64, NetEvent3Layout.AppIdSize);
        Assert.Equal(72, NetEvent3Layout.AppIdData);
        Assert.Equal(136, NetEvent3Layout.Type);
        Assert.Equal(144, NetEvent3Layout.Union);
    }
}
