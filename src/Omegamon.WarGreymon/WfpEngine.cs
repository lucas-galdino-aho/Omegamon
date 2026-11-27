using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Omegamon.WarGreymon.Interop;

namespace Omegamon.WarGreymon;

public enum WfpLayer { ConnectV4, ConnectV6, AcceptV4, AcceptV6 }

public enum FilterAction { Permit, Block, Callout }

public sealed class FilterSpec
{
    public string Name { get; init; } = "Omegamon";
    public WfpLayer Layer { get; init; }
    public byte Weight { get; init; }
    public FilterAction Action { get; init; }
    public byte[]? AppId { get; init; }
    public IPNetwork? Remote { get; init; }
    public ushort? RemotePort { get; init; }
    public ushort? LocalPort { get; init; }
    public byte? Protocol { get; init; }
    public bool LoopbackOnly { get; init; }
    public Guid? CalloutKey { get; init; }
}

public sealed class DropEvent
{
    public DateTime Timestamp { get; init; }
    public byte Protocol { get; init; }
    public IPAddress Local { get; init; } = IPAddress.None;
    public IPAddress Remote { get; init; } = IPAddress.None;
    public ushort LocalPort { get; init; }
    public ushort RemotePort { get; init; }
    public string? AppId { get; init; }
    public ulong FilterId { get; init; }
    public WfpLayer? Layer { get; init; }
}

public sealed class WfpEngine : IDisposable
{
    public static readonly Guid ProviderKey = new("6f6d6567-616d-6f6e-0000-000000000001");
    public static readonly Guid SubLayerKey = new("6f6d6567-616d-6f6e-0000-000000000002");

    private IntPtr _handle;
    private IntPtr _eventsHandle;
    private FwpmNetEventCallback2? _callback;
    private readonly Dictionary<ushort, WfpLayer> _layerById = [];

    public event Action<DropEvent>? Dropped;

    public static Guid LayerKey(WfpLayer layer) => layer switch
    {
        WfpLayer.ConnectV4 => FwpLayers.AleAuthConnectV4,
        WfpLayer.ConnectV6 => FwpLayers.AleAuthConnectV6,
        WfpLayer.AcceptV4 => FwpLayers.AleAuthRecvAcceptV4,
        _ => FwpLayers.AleAuthRecvAcceptV6
    };

    public void Open()
    {
        if (_handle != IntPtr.Zero) return;
        var name = Marshal.StringToHGlobalUni("Omegamon WarGreymon");
        try
        {
            var session = new FWPM_SESSION0 { displayData = new FWPM_DISPLAY_DATA0 { name = name }, txnWaitTimeoutInMSec = 5000 };
            Check("FwpmEngineOpen0", FwpNative.FwpmEngineOpen0(null, FwpConst.RpcCAuthnWinNt, IntPtr.Zero, ref session, out _handle));
        }
        finally { Marshal.FreeHGlobal(name); }
    }

    public void InTransaction(Action body)
    {
        Check("FwpmTransactionBegin0", FwpNative.FwpmTransactionBegin0(_handle, 0));
        try
        {
            body();
            Check("FwpmTransactionCommit0", FwpNative.FwpmTransactionCommit0(_handle));
        }
        catch
        {
            FwpNative.FwpmTransactionAbort0(_handle);
            throw;
        }
    }

    public void EnsureProviderAndSublayer()
    {
        var name = Marshal.StringToHGlobalUni("Omegamon");
        var desc = Marshal.StringToHGlobalUni("Omegamon firewall");
        var providerKeyPtr = Marshal.AllocHGlobal(16);
        try
        {
            var provider = new FWPM_PROVIDER0
            {
                providerKey = ProviderKey,
                displayData = new FWPM_DISPLAY_DATA0 { name = name, description = desc },
                flags = FwpConst.ProviderFlagPersistent
            };
            Tolerate("FwpmProviderAdd0", FwpNative.FwpmProviderAdd0(_handle, ref provider, IntPtr.Zero), FwpConst.ErrAlreadyExists);
            Marshal.StructureToPtr(ProviderKey, providerKeyPtr, false);
            var sub = new FWPM_SUBLAYER0
            {
                subLayerKey = SubLayerKey,
                displayData = new FWPM_DISPLAY_DATA0 { name = name, description = desc },
                flags = FwpConst.SubLayerFlagPersistent,
                providerKey = providerKeyPtr,
                weight = 0x8000
            };
            Tolerate("FwpmSubLayerAdd0", FwpNative.FwpmSubLayerAdd0(_handle, ref sub, IntPtr.Zero), FwpConst.ErrAlreadyExists);
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(desc);
            Marshal.FreeHGlobal(providerKeyPtr);
        }
    }

    public ulong AddFilter(FilterSpec spec)
    {
        var allocs = new List<IntPtr>();
        IntPtr Alloc(int size)
        {
            var p = Marshal.AllocHGlobal(size);
            allocs.Add(p);
            return p;
        }
        try
        {
            var conditions = new List<FWPM_FILTER_CONDITION0>();
            if (spec.AppId is { Length: > 0 } appId)
            {
                var data = Alloc(appId.Length);
                Marshal.Copy(appId, 0, data, appId.Length);
                var blob = Alloc(Marshal.SizeOf<FWP_BYTE_BLOB>());
                Marshal.StructureToPtr(new FWP_BYTE_BLOB { size = (uint)appId.Length, data = data }, blob, false);
                conditions.Add(Cond(FwpConditions.AleAppId, FwpMatchType.Equal, FwpDataType.ByteBlob, (ulong)blob));
            }
            if (spec.Remote is { } net)
            {
                var bytes = net.BaseAddress.GetAddressBytes();
                if (net.BaseAddress.AddressFamily == AddressFamily.InterNetwork)
                {
                    var addr = (uint)(bytes[0] << 24 | bytes[1] << 16 | bytes[2] << 8 | bytes[3]);
                    if (net.PrefixLength >= 32)
                        conditions.Add(Cond(FwpConditions.IpRemoteAddress, FwpMatchType.Equal, FwpDataType.UInt32, addr));
                    else
                    {
                        var mask = net.PrefixLength == 0 ? 0u : uint.MaxValue << (32 - net.PrefixLength);
                        var p = Alloc(Marshal.SizeOf<FWP_V4_ADDR_AND_MASK>());
                        Marshal.StructureToPtr(new FWP_V4_ADDR_AND_MASK { addr = addr & mask, mask = mask }, p, false);
                        conditions.Add(Cond(FwpConditions.IpRemoteAddress, FwpMatchType.Equal, FwpDataType.V4AddrMask, (ulong)p));
                    }
                }
                else if (net.PrefixLength >= 128)
                {
                    var p = Alloc(16);
                    Marshal.Copy(bytes, 0, p, 16);
                    conditions.Add(Cond(FwpConditions.IpRemoteAddress, FwpMatchType.Equal, FwpDataType.ByteArray16, (ulong)p));
                }
                else
                {
                    var p = Alloc(17);
                    Marshal.Copy(bytes, 0, p, 16);
                    Marshal.WriteByte(p, 16, (byte)net.PrefixLength);
                    conditions.Add(Cond(FwpConditions.IpRemoteAddress, FwpMatchType.Equal, FwpDataType.V6AddrMask, (ulong)p));
                }
            }
            if (spec.RemotePort is { } rp) conditions.Add(Cond(FwpConditions.IpRemotePort, FwpMatchType.Equal, FwpDataType.UInt16, rp));
            if (spec.LocalPort is { } lp) conditions.Add(Cond(FwpConditions.IpLocalPort, FwpMatchType.Equal, FwpDataType.UInt16, lp));
            if (spec.Protocol is { } proto) conditions.Add(Cond(FwpConditions.IpProtocol, FwpMatchType.Equal, FwpDataType.UInt8, proto));
            if (spec.LoopbackOnly) conditions.Add(Cond(FwpConditions.Flags, FwpMatchType.FlagsAllSet, FwpDataType.UInt32, FwpConst.ConditionFlagIsLoopback));

            var condSize = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
            var condPtr = IntPtr.Zero;
            if (conditions.Count > 0)
            {
                condPtr = Alloc(condSize * conditions.Count);
                for (var i = 0; i < conditions.Count; i++)
                    Marshal.StructureToPtr(conditions[i], condPtr + i * condSize, false);
            }

            var providerKeyPtr = Alloc(16);
            Marshal.StructureToPtr(ProviderKey, providerKeyPtr, false);
            var name = Marshal.StringToHGlobalUni(spec.Name);
            allocs.Add(name);

            var filter = new FWPM_FILTER0
            {
                filterKey = Guid.NewGuid(),
                displayData = new FWPM_DISPLAY_DATA0 { name = name },
                flags = FwpConst.FilterFlagPersistent,
                providerKey = providerKeyPtr,
                layerKey = LayerKey(spec.Layer),
                subLayerKey = SubLayerKey,
                weight = new FWP_VALUE0 { type = FwpDataType.UInt8, value = Math.Min(spec.Weight, (byte)15) },
                numFilterConditions = (uint)conditions.Count,
                filterCondition = condPtr,
                action = spec.Action switch
                {
                    FilterAction.Block => new FWPM_ACTION0 { type = FwpConst.ActionBlock },
                    FilterAction.Callout => new FWPM_ACTION0 { type = FwpConst.ActionCalloutTerminating, filterType = spec.CalloutKey ?? throw new ArgumentException("callout key required") },
                    _ => new FWPM_ACTION0 { type = FwpConst.ActionPermit }
                }
            };
            Check("FwpmFilterAdd0", FwpNative.FwpmFilterAdd0(_handle, ref filter, IntPtr.Zero, out var id));
            return id;
        }
        finally
        {
            foreach (var p in allocs) Marshal.FreeHGlobal(p);
        }
    }

    public void EnsureCallout(Guid key, WfpLayer layer, string name)
    {
        var display = Marshal.StringToHGlobalUni(name);
        var providerKeyPtr = Marshal.AllocHGlobal(16);
        try
        {
            Marshal.StructureToPtr(ProviderKey, providerKeyPtr, false);
            var callout = new FWPM_CALLOUT0
            {
                calloutKey = key,
                displayData = new FWPM_DISPLAY_DATA0 { name = display },
                flags = FwpConst.CalloutFlagPersistent,
                providerKey = providerKeyPtr,
                applicableLayer = LayerKey(layer)
            };
            Tolerate("FwpmCalloutAdd0", FwpNative.FwpmCalloutAdd0(_handle, ref callout, IntPtr.Zero, out _), FwpConst.ErrAlreadyExists);
        }
        finally
        {
            Marshal.FreeHGlobal(display);
            Marshal.FreeHGlobal(providerKeyPtr);
        }
    }

    public void DeleteCallout(Guid key) =>
        Tolerate("FwpmCalloutDeleteByKey0", FwpNative.FwpmCalloutDeleteByKey0(_handle, ref key), FwpConst.ErrCalloutNotFound);

    public void DeleteFilter(ulong id) =>
        Tolerate("FwpmFilterDeleteById0", FwpNative.FwpmFilterDeleteById0(_handle, id), FwpConst.ErrFilterNotFound);

    public List<ulong> EnumerateOwnFilters()
    {
        var result = new List<ulong>();
        Check("FwpmFilterCreateEnumHandle0", FwpNative.FwpmFilterCreateEnumHandle0(_handle, IntPtr.Zero, out var enumHandle));
        try
        {
            while (true)
            {
                Check("FwpmFilterEnum0", FwpNative.FwpmFilterEnum0(_handle, enumHandle, 512, out var entries, out var count));
                if (count == 0 || entries == IntPtr.Zero)
                {
                    if (entries != IntPtr.Zero) FwpNative.FwpmFreeMemory0(ref entries);
                    break;
                }
                for (var i = 0; i < count; i++)
                {
                    var fp = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                    var f = Marshal.PtrToStructure<FWPM_FILTER0>(fp);
                    if (f.providerKey != IntPtr.Zero && Marshal.PtrToStructure<Guid>(f.providerKey) == ProviderKey)
                        result.Add(f.filterId);
                }
                FwpNative.FwpmFreeMemory0(ref entries);
            }
        }
        finally { FwpNative.FwpmFilterDestroyEnumHandle0(_handle, enumHandle); }
        return result;
    }

    public void DeleteOwnFilters()
    {
        foreach (var id in EnumerateOwnFilters()) DeleteFilter(id);
    }

    public void RemoveAll(IEnumerable<Guid>? callouts = null)
    {
        InTransaction(() =>
        {
            DeleteOwnFilters();
            foreach (var key in callouts ?? []) DeleteCallout(key);
            var sub = SubLayerKey;
            Tolerate("FwpmSubLayerDeleteByKey0", FwpNative.FwpmSubLayerDeleteByKey0(_handle, ref sub), FwpConst.ErrSubLayerNotFound);
            var prov = ProviderKey;
            Tolerate("FwpmProviderDeleteByKey0", FwpNative.FwpmProviderDeleteByKey0(_handle, ref prov), FwpConst.ErrProviderNotFound);
        });
    }

    public static byte[]? GetAppId(string path)
    {
        if (path.Equals("System", StringComparison.OrdinalIgnoreCase))
            return Encoding.Unicode.GetBytes("System\0");
        if (FwpNative.FwpmGetAppIdFromFileName0(path, out var blobPtr) != FwpConst.ErrorSuccess || blobPtr == IntPtr.Zero) return null;
        try
        {
            var blob = Marshal.PtrToStructure<FWP_BYTE_BLOB>(blobPtr);
            var bytes = new byte[blob.size];
            Marshal.Copy(blob.data, bytes, 0, (int)blob.size);
            return bytes;
        }
        finally { FwpNative.FwpmFreeMemory0(ref blobPtr); }
    }

    public bool DropsSubscribed => _eventsHandle != IntPtr.Zero;

    public void SubscribeDrops(bool enableCollection = true)
    {
        if (enableCollection)
        {
            var on = new FWP_VALUE0 { type = FwpDataType.UInt32, value = 1 };
            Check("FwpmEngineSetOption0", FwpNative.FwpmEngineSetOption0(_handle, FwpConst.EngineCollectNetEvents, ref on));
        }
        if (_eventsHandle != IntPtr.Zero) return;
        if (_layerById.Count == 0) LoadLayerIds();
        _callback = OnNetEvent;
        var sub = new FWPM_NET_EVENT_SUBSCRIPTION0 { sessionKey = Guid.Empty };
        Check("FwpmNetEventSubscribe2", FwpNative.FwpmNetEventSubscribe2(_handle, ref sub, _callback, IntPtr.Zero, out _eventsHandle));
    }

    public void UnsubscribeDrops()
    {
        if (_eventsHandle == IntPtr.Zero) return;
        FwpNative.FwpmNetEventUnsubscribe0(_handle, _eventsHandle);
        _eventsHandle = IntPtr.Zero;
    }

    private void LoadLayerIds()
    {
        var wanted = Enum.GetValues<WfpLayer>().ToDictionary(LayerKey);
        for (ushort id = 0; id < 512 && _layerById.Count < wanted.Count; id++)
        {
            if (FwpNative.FwpmLayerGetById0(_handle, id, out var layerPtr) != FwpConst.ErrorSuccess || layerPtr == IntPtr.Zero) continue;
            var key = Marshal.PtrToStructure<Guid>(layerPtr);
            FwpNative.FwpmFreeMemory0(ref layerPtr);
            if (wanted.TryGetValue(key, out var layer)) _layerById[id] = layer;
        }
    }

    private void OnNetEvent(IntPtr context, IntPtr ev)
    {
        try
        {
            if (ev == IntPtr.Zero || (uint)Marshal.ReadInt32(ev, NetEvent3Layout.Type) != FwpConst.NetEventTypeClassifyDrop) return;
            var drop = Marshal.ReadIntPtr(ev, NetEvent3Layout.Union);
            if (drop == IntPtr.Zero) return;
            var flags = (uint)Marshal.ReadInt32(ev, NetEvent3Layout.Flags);
            var isV6 = Marshal.ReadInt32(ev, NetEvent3Layout.IpVersion) == 1;
            string? app = null;
            if ((flags & FwpConst.NetEventFlagAppIdSet) != 0)
            {
                var size = Marshal.ReadInt32(ev, NetEvent3Layout.AppIdSize);
                var data = Marshal.ReadIntPtr(ev, NetEvent3Layout.AppIdData);
                if (size > 1 && data != IntPtr.Zero) app = Marshal.PtrToStringUni(data, size / 2).TrimEnd('\0');
            }
            var layerId = (ushort)Marshal.ReadInt16(drop, NetEvent3Layout.DropLayerId);
            var e = new DropEvent
            {
                Timestamp = DateTime.FromFileTime(Marshal.ReadInt64(ev, 0)),
                Protocol = (flags & FwpConst.NetEventFlagIpProtocolSet) != 0 ? Marshal.ReadByte(ev, NetEvent3Layout.IpProtocol) : (byte)0,
                Local = (flags & FwpConst.NetEventFlagLocalAddrSet) != 0 ? ReadAddress(ev, NetEvent3Layout.LocalAddr, isV6) : IPAddress.None,
                Remote = (flags & FwpConst.NetEventFlagRemoteAddrSet) != 0 ? ReadAddress(ev, NetEvent3Layout.RemoteAddr, isV6) : IPAddress.None,
                LocalPort = (flags & FwpConst.NetEventFlagLocalPortSet) != 0 ? (ushort)Marshal.ReadInt16(ev, NetEvent3Layout.LocalPort) : (ushort)0,
                RemotePort = (flags & FwpConst.NetEventFlagRemotePortSet) != 0 ? (ushort)Marshal.ReadInt16(ev, NetEvent3Layout.RemotePort) : (ushort)0,
                AppId = app,
                FilterId = (ulong)Marshal.ReadInt64(drop, NetEvent3Layout.DropFilterId),
                Layer = _layerById.TryGetValue(layerId, out var l) ? l : null
            };
            Dropped?.Invoke(e);
        }
        catch
        {
        }
    }

    private static IPAddress ReadAddress(IntPtr ev, int offset, bool v6)
    {
        if (v6)
        {
            var b = new byte[16];
            Marshal.Copy(ev + offset, b, 0, 16);
            return new IPAddress(b);
        }
        var v = (uint)Marshal.ReadInt32(ev, offset);
        return new IPAddress(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
    }

    private static FWPM_FILTER_CONDITION0 Cond(Guid field, FwpMatchType match, FwpDataType type, ulong value) => new()
    {
        fieldKey = field,
        matchType = match,
        conditionValue = new FWP_VALUE0 { type = type, value = value }
    };

    private static void Check(string op, uint code)
    {
        if (code != FwpConst.ErrorSuccess) throw new WfpException(op, code);
    }

    private static void Tolerate(string op, uint code, uint tolerated)
    {
        if (code != FwpConst.ErrorSuccess && code != tolerated) throw new WfpException(op, code);
    }

    public void Dispose()
    {
        UnsubscribeDrops();
        if (_handle != IntPtr.Zero)
        {
            FwpNative.FwpmEngineClose0(_handle);
            _handle = IntPtr.Zero;
        }
    }
}
