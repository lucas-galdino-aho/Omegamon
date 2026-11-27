using System.Buffers.Binary;
using System.Net;
using System.Text;
using Omegamon.Core;

namespace Omegamon.Cocytus;

public static class CocytusProtocol
{
    public const string DevicePath = @"\\.\OmegamonCocytus";
    public const string ServiceName = "OmegamonCocytus";
    public const string DriverFile = "omegamon-cocytus.sys";

    public static readonly Guid CalloutConnectV4 = new("6f6d6567-636f-6379-7475-730000000004");
    public static readonly Guid CalloutConnectV6 = new("6f6d6567-636f-6379-7475-730000000006");

    private const uint FileDeviceNetwork = 0x12;
    public static readonly uint IoctlGetEvent = CtlCode(FileDeviceNetwork, 0x801);
    public static readonly uint IoctlVerdict = CtlCode(FileDeviceNetwork, 0x802);
    public static readonly uint IoctlConfig = CtlCode(FileDeviceNetwork, 0x803);

    public const uint VerdictPermit = 1;
    public const uint VerdictBlock = 2;

    public const int EventSize = 600;
    public const int VerdictSize = 16;
    public const int ConfigSize = 8;
    private const int AppPathOffset = 80;
    private const int AppPathMaxBytes = 520;

    private static uint CtlCode(uint deviceType, uint function) => deviceType << 16 | function << 2;

    public static CocytusEvent ParseEvent(ReadOnlySpan<byte> b)
    {
        if (b.Length < EventSize) throw new ArgumentException("short event buffer");
        var ipVersion = BinaryPrimitives.ReadUInt32LittleEndian(b[28..]);
        var pathBytes = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(b[76..]), AppPathMaxBytes);
        return new CocytusEvent
        {
            Id = BinaryPrimitives.ReadUInt64LittleEndian(b),
            ProcessId = (int)BinaryPrimitives.ReadUInt64LittleEndian(b[8..]),
            Timestamp = DateTime.FromFileTime(BinaryPrimitives.ReadInt64LittleEndian(b[16..])),
            Direction = BinaryPrimitives.ReadUInt32LittleEndian(b[24..]) == 0 ? Direction.Outbound : Direction.Inbound,
            Protocol = (byte)BinaryPrimitives.ReadUInt32LittleEndian(b[32..]),
            LocalPort = BinaryPrimitives.ReadUInt16LittleEndian(b[36..]),
            RemotePort = BinaryPrimitives.ReadUInt16LittleEndian(b[38..]),
            Local = Address(b.Slice(40, 16), ipVersion),
            Remote = Address(b.Slice(56, 16), ipVersion),
            Held = BinaryPrimitives.ReadUInt32LittleEndian(b[72..]) != 0,
            AppDevicePath = pathBytes > 0 ? Encoding.Unicode.GetString(b.Slice(AppPathOffset, pathBytes)).TrimEnd('\0') : null
        };
    }

    public static byte[] EncodeVerdict(ulong id, bool permit)
    {
        var b = new byte[VerdictSize];
        BinaryPrimitives.WriteUInt64LittleEndian(b, id);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), permit ? VerdictPermit : VerdictBlock);
        return b;
    }

    public static byte[] EncodeConfig(bool holdEnabled, int timeoutMs)
    {
        var b = new byte[ConfigSize];
        BinaryPrimitives.WriteUInt32LittleEndian(b, holdEnabled ? 1u : 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), (uint)Math.Max(0, timeoutMs));
        return b;
    }

    private static IPAddress Address(ReadOnlySpan<byte> raw, uint ipVersion) =>
        ipVersion == 6 ? new IPAddress(raw) : new IPAddress(raw[..4]);
}

public sealed class CocytusEvent
{
    public ulong Id { get; init; }
    public int ProcessId { get; init; }
    public DateTime Timestamp { get; init; }
    public Direction Direction { get; init; }
    public byte Protocol { get; init; }
    public IPAddress Local { get; init; } = IPAddress.None;
    public IPAddress Remote { get; init; } = IPAddress.None;
    public ushort LocalPort { get; init; }
    public ushort RemotePort { get; init; }
    public bool Held { get; init; }
    public string? AppDevicePath { get; init; }
}
