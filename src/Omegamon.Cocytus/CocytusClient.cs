using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Omegamon.Cocytus;

public sealed class CocytusClient : IDisposable
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint OpenExisting = 3;
    private const int ErrorOperationAborted = 995;
    private const int ErrorNotFound = 1168;

    private SafeFileHandle? _events;
    private SafeFileHandle? _commands;
    private Thread? _reader;
    private volatile bool _running;

    public event Action<CocytusEvent>? Received;

    public bool Connected => _running && _events is { IsInvalid: false, IsClosed: false };
    public string? LastError { get; private set; }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, byte[]? inBuffer, int inSize, byte[]? outBuffer, int outSize, out int returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CancelIoEx(SafeFileHandle handle, IntPtr overlapped);

    public static bool DeviceAvailable()
    {
        using var h = Open();
        return !h.IsInvalid;
    }

    public bool Start()
    {
        if (_running) return true;
        _events = Open();
        _commands = Open();
        if (_events.IsInvalid || _commands.IsInvalid)
        {
            LastError = new Win32Exception(Marshal.GetLastWin32Error()).Message;
            Close();
            return false;
        }
        _running = true;
        LastError = null;
        _reader = new Thread(ReadLoop) { IsBackground = true, Name = "Cocytus-Reader" };
        _reader.Start();
        return true;
    }

    public bool Verdict(ulong id, bool permit)
    {
        var h = _commands;
        if (h == null || h.IsInvalid || h.IsClosed) return false;
        var payload = CocytusProtocol.EncodeVerdict(id, permit);
        if (DeviceIoControl(h, CocytusProtocol.IoctlVerdict, payload, payload.Length, null, 0, out _, IntPtr.Zero)) return true;
        var err = Marshal.GetLastWin32Error();
        if (err != ErrorNotFound) LastError = new Win32Exception(err).Message;
        return false;
    }

    public bool Configure(bool holdEnabled, int timeoutMs)
    {
        var h = _commands;
        if (h == null || h.IsInvalid || h.IsClosed) return false;
        var payload = CocytusProtocol.EncodeConfig(holdEnabled, timeoutMs);
        if (DeviceIoControl(h, CocytusProtocol.IoctlConfig, payload, payload.Length, null, 0, out _, IntPtr.Zero)) return true;
        LastError = new Win32Exception(Marshal.GetLastWin32Error()).Message;
        return false;
    }

    private void ReadLoop()
    {
        var buffer = new byte[CocytusProtocol.EventSize];
        while (_running)
        {
            var h = _events;
            if (h == null || h.IsClosed) break;
            if (!DeviceIoControl(h, CocytusProtocol.IoctlGetEvent, null, 0, buffer, buffer.Length, out var returned, IntPtr.Zero))
            {
                var err = Marshal.GetLastWin32Error();
                if (!_running || err == ErrorOperationAborted) break;
                LastError = new Win32Exception(err).Message;
                Thread.Sleep(250);
                continue;
            }
            if (returned < CocytusProtocol.EventSize) continue;
            try { Received?.Invoke(CocytusProtocol.ParseEvent(buffer)); }
            catch { }
        }
        _running = false;
    }

    private static SafeFileHandle Open() =>
        CreateFile(CocytusProtocol.DevicePath, GenericRead | GenericWrite, 0, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);

    private void Close()
    {
        _running = false;
        var reader = _reader;
        if (reader != null && _events is { IsInvalid: false, IsClosed: false })
        {
            for (var i = 0; i < 100 && reader.IsAlive; i++)
            {
                CancelIoEx(_events, IntPtr.Zero);
                reader.Join(50);
            }
        }
        _events?.Dispose();
        _commands?.Dispose();
        _events = null;
        _commands = null;
    }

    public void Stop()
    {
        Close();
        _reader = null;
    }

    public void Dispose() => Stop();
}
