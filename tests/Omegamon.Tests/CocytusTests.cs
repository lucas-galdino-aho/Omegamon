using System.IO;
using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Omegamon.Cocytus;
using Omegamon.Core;
using Omegamon.Service;
using Omegamon.WarGreymon.Interop;

namespace Omegamon.Tests;

public class CocytusTests
{
    [Fact]
    public void Ioctl_codes_match_ctl_code_macro()
    {
        Assert.Equal(0x00122004u, CocytusProtocol.IoctlGetEvent);
        Assert.Equal(0x00122008u, CocytusProtocol.IoctlVerdict);
        Assert.Equal(0x0012200Cu, CocytusProtocol.IoctlConfig);
    }

    [Fact]
    public void Callout_struct_matches_sdk_x64()
    {
        Assert.Equal(88, Marshal.SizeOf<FWPM_CALLOUT0>());
        Assert.Equal(40, (int)Marshal.OffsetOf<FWPM_CALLOUT0>("providerKey"));
        Assert.Equal(64, (int)Marshal.OffsetOf<FWPM_CALLOUT0>("applicableLayer"));
        Assert.Equal(80, (int)Marshal.OffsetOf<FWPM_CALLOUT0>("calloutId"));
        Assert.Equal(0x5003u, FwpConst.ActionCalloutTerminating);
    }

    [Fact]
    public void Driver_header_and_managed_guids_agree()
    {
        var header = File.ReadAllText(Path.Combine(RepoRoot(), "drivers", "Cocytus", "cocytus.c"));
        Assert.Contains("0x6f6d6567, 0x636f, 0x6379, 0x74, 0x75, 0x73, 0x00, 0x00, 0x00, 0x00, 0x04", header);
        Assert.Contains("0x6f6d6567, 0x636f, 0x6379, 0x74, 0x75, 0x73, 0x00, 0x00, 0x00, 0x00, 0x06", header);
        Assert.Equal(new Guid("6f6d6567-636f-6379-7475-730000000004"), CocytusProtocol.CalloutConnectV4);
        var shared = File.ReadAllText(Path.Combine(RepoRoot(), "drivers", "Cocytus", "cocytus_shared.h"));
        Assert.Contains("sizeof(COCYTUS_EVENT) == 600", shared);
        Assert.Equal(600, CocytusProtocol.EventSize);
    }

    [Fact]
    public void Parses_event_with_c_layout_v4()
    {
        var b = new byte[600];
        BinaryPrimitives.WriteUInt64LittleEndian(b, 42);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), 4321);
        BinaryPrimitives.WriteInt64LittleEndian(b.AsSpan(16), new DateTime(2026, 11, 24, 12, 0, 0, DateTimeKind.Local).ToFileTime());
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(24), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(28), 4);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(32), 6);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(36), 50123);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(38), 443);
        new byte[] { 192, 168, 0, 10 }.CopyTo(b, 40);
        new byte[] { 142, 250, 79, 36 }.CopyTo(b, 56);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(72), 1);
        var path = Encoding.Unicode.GetBytes(@"\device\harddiskvolume3\app.exe" + "\0");
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(76), (uint)path.Length);
        path.CopyTo(b, 80);

        var e = CocytusProtocol.ParseEvent(b);
        Assert.Equal(42ul, e.Id);
        Assert.Equal(4321, e.ProcessId);
        Assert.Equal(Direction.Outbound, e.Direction);
        Assert.Equal((byte)6, e.Protocol);
        Assert.Equal(50123, e.LocalPort);
        Assert.Equal(443, e.RemotePort);
        Assert.Equal(IPAddress.Parse("192.168.0.10"), e.Local);
        Assert.Equal(IPAddress.Parse("142.250.79.36"), e.Remote);
        Assert.True(e.Held);
        Assert.Equal(@"\device\harddiskvolume3\app.exe", e.AppDevicePath);
        Assert.Equal(new DateTime(2026, 11, 24, 12, 0, 0), e.Timestamp);
    }

    [Fact]
    public void Parses_event_v6_and_encodes_commands()
    {
        var b = new byte[600];
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(28), 6);
        IPAddress.Parse("2606:4700::1111").GetAddressBytes().CopyTo(b, 56);
        Assert.Equal(IPAddress.Parse("2606:4700::1111"), CocytusProtocol.ParseEvent(b).Remote);
        Assert.Null(CocytusProtocol.ParseEvent(b).AppDevicePath);

        var v = CocytusProtocol.EncodeVerdict(7, true);
        Assert.Equal(16, v.Length);
        Assert.Equal(7ul, BinaryPrimitives.ReadUInt64LittleEndian(v));
        Assert.Equal(CocytusProtocol.VerdictPermit, BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(8)));
        var c = CocytusProtocol.EncodeConfig(true, 33000);
        Assert.Equal(1u, BinaryPrimitives.ReadUInt32LittleEndian(c));
        Assert.Equal(33000u, BinaryPrimitives.ReadUInt32LittleEndian(c.AsSpan(4)));
    }

    [Fact]
    public void Pending_book_tracks_held_connections()
    {
        var book = new PendingBook();
        var e = new ConnectionEvent { Direction = Direction.Outbound, AppPath = @"C:\a.exe", AppName = "a.exe", RemoteAddress = "1.2.3.4", RemotePort = 443, Transport = Transport.Tcp, Timestamp = DateTime.Now };
        var key = PendingBook.KeyFor(e);
        book.Upsert(e);
        book.AddHeld(key, 1, DateTime.Now.AddSeconds(30));
        book.AddHeld(key, 2, DateTime.Now.AddSeconds(-1));
        var p = book.Get(key)!;
        Assert.Equal(2, p.HeldCount);
        Assert.NotNull(p.HoldDeadline);

        Assert.Equal([2ul], book.ExpireHeld(DateTime.Now));
        Assert.Equal(1, p.HeldCount);
        Assert.True(p.Blocked);

        var removed = book.RemoveWhere(x => x.Key == key);
        var (_, held) = Assert.Single(removed);
        Assert.Equal([1ul], held);
        Assert.Equal(0, book.Count);
    }

    [Fact]
    public void Take_all_held_clears_everything()
    {
        var book = new PendingBook();
        var e = new ConnectionEvent { AppName = "a.exe", RemoteAddress = "1.2.3.4", RemotePort = 80, Timestamp = DateTime.Now };
        book.Upsert(e);
        book.AddHeld(PendingBook.KeyFor(e), 9, DateTime.Now.AddSeconds(30));
        Assert.Equal([9ul], book.TakeAllHeld());
        Assert.Empty(book.ExpireHeld(DateTime.MaxValue));
        Assert.Equal(0, book.Get(PendingBook.KeyFor(e))!.HeldCount);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Omegamon.sln"))) dir = dir.Parent;
        return dir?.FullName ?? throw new DirectoryNotFoundException("Omegamon.sln");
    }
}
