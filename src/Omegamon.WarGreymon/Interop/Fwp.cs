using System.Runtime.InteropServices;

namespace Omegamon.WarGreymon.Interop;

internal static class FwpLayers
{
    public static readonly Guid AleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid AleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid AleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid AleAuthRecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");
}

internal static class FwpConditions
{
    public static readonly Guid AleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid IpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid IpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid IpLocalPort = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid IpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid Flags = new("632ce23b-5167-435c-86d7-e903684aa80c");
}

internal static class FwpConst
{
    public const uint RpcCAuthnWinNt = 10;
    public const uint ActionFlagTerminating = 0x00001000;
    public const uint ActionBlock = 0x1 | ActionFlagTerminating;
    public const uint ActionPermit = 0x2 | ActionFlagTerminating;
    public const uint ActionFlagCallout = 0x00004000;
    public const uint ActionCalloutTerminating = 0x3 | ActionFlagCallout | ActionFlagTerminating;
    public const uint CalloutFlagPersistent = 0x00010000;
    public const uint ErrCalloutNotFound = 0x80320001;
    public const uint FilterFlagPersistent = 0x1;
    public const uint SubLayerFlagPersistent = 0x1;
    public const uint ProviderFlagPersistent = 0x1;
    public const uint ConditionFlagIsLoopback = 0x1;
    public const uint EngineCollectNetEvents = 0;
    public const uint EngineNetEventMatchAnyKeywords = 1;
    public const uint NetEventTypeClassifyDrop = 3;
    public const uint NetEventFlagIpProtocolSet = 0x1;
    public const uint NetEventFlagLocalAddrSet = 0x2;
    public const uint NetEventFlagRemoteAddrSet = 0x4;
    public const uint NetEventFlagLocalPortSet = 0x8;
    public const uint NetEventFlagRemotePortSet = 0x10;
    public const uint NetEventFlagAppIdSet = 0x20;
    public const uint NetEventFlagIpVersionSet = 0x100;
    public const uint ErrorSuccess = 0;
    public const uint ErrAlreadyExists = 0x80320009;
    public const uint ErrNotFound = 0x80320008;
    public const uint ErrFilterNotFound = 0x80320003;
    public const uint ErrSubLayerNotFound = 0x80320007;
    public const uint ErrProviderNotFound = 0x80320005;
}

internal enum FwpDataType : uint
{
    Empty = 0,
    UInt8 = 1,
    UInt16 = 2,
    UInt32 = 3,
    UInt64 = 4,
    ByteArray16 = 11,
    ByteBlob = 12,
    V4AddrMask = 0x100,
    V6AddrMask = 0x101
}

internal enum FwpMatchType : uint
{
    Equal = 0,
    FlagsAllSet = 6
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_DISPLAY_DATA0
{
    public IntPtr name;
    public IntPtr description;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWP_BYTE_BLOB
{
    public uint size;
    public IntPtr data;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWP_VALUE0
{
    public FwpDataType type;
    public ulong value;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWP_V4_ADDR_AND_MASK
{
    public uint addr;
    public uint mask;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWP_V6_ADDR_AND_MASK
{
    public fixed byte addr[16];
    public byte prefixLength;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_FILTER_CONDITION0
{
    public Guid fieldKey;
    public FwpMatchType matchType;
    public FWP_VALUE0 conditionValue;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_ACTION0
{
    public uint type;
    public Guid filterType;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_FILTER0
{
    public Guid filterKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public IntPtr providerKey;
    public FWP_BYTE_BLOB providerData;
    public Guid layerKey;
    public Guid subLayerKey;
    public FWP_VALUE0 weight;
    public uint numFilterConditions;
    public IntPtr filterCondition;
    public FWPM_ACTION0 action;
    public ulong providerContextLo;
    public ulong providerContextHi;
    public IntPtr reserved;
    public ulong filterId;
    public FWP_VALUE0 effectiveWeight;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_SESSION0
{
    public Guid sessionKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public uint txnWaitTimeoutInMSec;
    public uint processId;
    public IntPtr sid;
    public IntPtr username;
    public int kernelMode;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_PROVIDER0
{
    public Guid providerKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public FWP_BYTE_BLOB providerData;
    public IntPtr serviceName;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_SUBLAYER0
{
    public Guid subLayerKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public IntPtr providerKey;
    public FWP_BYTE_BLOB providerData;
    public ushort weight;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_CALLOUT0
{
    public Guid calloutKey;
    public FWPM_DISPLAY_DATA0 displayData;
    public uint flags;
    public IntPtr providerKey;
    public FWP_BYTE_BLOB providerData;
    public Guid applicableLayer;
    public uint calloutId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_FILTER_ENUM_TEMPLATE0
{
    public IntPtr providerKey;
    public Guid layerKey;
    public uint enumType;
    public uint flags;
    public IntPtr providerContextTemplate;
    public uint numFilterConditions;
    public IntPtr filterCondition;
    public uint actionMask;
    public IntPtr calloutKey;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_NET_EVENT_SUBSCRIPTION0
{
    public IntPtr enumTemplate;
    public uint flags;
    public Guid sessionKey;
}

internal static class NetEvent3Layout
{
    public const int Flags = 8;
    public const int IpVersion = 12;
    public const int IpProtocol = 16;
    public const int LocalAddr = 20;
    public const int RemoteAddr = 36;
    public const int LocalPort = 52;
    public const int RemotePort = 54;
    public const int AppIdSize = 64;
    public const int AppIdData = 72;
    public const int Type = 104;
    public const int Union = 112;
    public const int DropFilterId = 0;
    public const int DropLayerId = 8;
}

[UnmanagedFunctionPointer(CallingConvention.StdCall)]
internal delegate void FwpmNetEventCallback2(IntPtr context, IntPtr netEvent);

internal static class FwpNative
{
    private const string Lib = "fwpuclnt.dll";

    [DllImport(Lib)]
    public static extern uint FwpmEngineOpen0([MarshalAs(UnmanagedType.LPWStr)] string? serverName, uint authnService, IntPtr authIdentity, ref FWPM_SESSION0 session, out IntPtr engineHandle);

    [DllImport(Lib)]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    [DllImport(Lib)]
    public static extern uint FwpmEngineSetOption0(IntPtr engineHandle, uint option, ref FWP_VALUE0 newValue);

    [DllImport(Lib)]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    [DllImport(Lib)]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    [DllImport(Lib)]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    [DllImport(Lib)]
    public static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);

    [DllImport(Lib)]
    public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport(Lib)]
    public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);

    [DllImport(Lib)]
    public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport(Lib)]
    public static extern uint FwpmCalloutAdd0(IntPtr engineHandle, ref FWPM_CALLOUT0 callout, IntPtr sd, out uint id);

    [DllImport(Lib)]
    public static extern uint FwpmCalloutDeleteByKey0(IntPtr engineHandle, ref Guid key);

    [DllImport(Lib)]
    public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);

    [DllImport(Lib)]
    public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);

    [DllImport(Lib)]
    public static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);

    [DllImport(Lib)]
    public static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);

    [DllImport(Lib)]
    public static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);

    [DllImport(Lib)]
    public static extern uint FwpmGetAppIdFromFileName0([MarshalAs(UnmanagedType.LPWStr)] string fileName, out IntPtr appId);

    [DllImport(Lib)]
    public static extern void FwpmFreeMemory0(ref IntPtr p);

    [DllImport(Lib)]
    public static extern uint FwpmLayerGetById0(IntPtr engineHandle, ushort id, out IntPtr layer);

    [DllImport(Lib)]
    public static extern uint FwpmNetEventSubscribe2(IntPtr engineHandle, ref FWPM_NET_EVENT_SUBSCRIPTION0 subscription, FwpmNetEventCallback2 callback, IntPtr context, out IntPtr eventsHandle);

    [DllImport(Lib)]
    public static extern uint FwpmNetEventUnsubscribe0(IntPtr engineHandle, IntPtr eventsHandle);
}

public sealed class WfpException(string operation, uint code) : Exception($"{operation} failed: 0x{code:X8}")
{
    public uint Code { get; } = code;
}
