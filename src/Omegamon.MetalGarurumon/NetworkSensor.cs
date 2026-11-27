using System.Collections.Concurrent;
using System.Net;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Omegamon.Core;

namespace Omegamon.MetalGarurumon;

public sealed class NetworkSensor : IDisposable
{
    private const string SessionName = "Omegamon-MetalGarurumon-Net";
    private static readonly TimeSpan UdpWindow = TimeSpan.FromSeconds(120);
    private static readonly TimeSpan TcpWindow = TimeSpan.FromSeconds(2);

    private readonly ConcurrentDictionary<(int, int, IPAddress, int, Transport), (long Ticks, Direction Dir)> _seen = new();
    private TraceEventSession? _session;
    private Thread? _thread;
    private Timer? _janitor;

    public event Action<RawFlow>? Flow;

    public bool Running { get; private set; }
    public string? Error { get; private set; }

    public void Start()
    {
        try
        {
            _session = OpenSession();
            var k = _session.Source.Kernel;
            k.TcpIpConnect += d => Tcp(Direction.Outbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.TcpIpConnectIPV6 += d => Tcp(Direction.Outbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.TcpIpAccept += d => Tcp(Direction.Inbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.TcpIpAcceptIPV6 += d => Tcp(Direction.Inbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.UdpIpSend += d => Udp(Direction.Outbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.UdpIpSendIPV6 += d => Udp(Direction.Outbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.UdpIpRecv += d => Udp(Direction.Inbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            k.UdpIpRecvIPV6 += d => Udp(Direction.Inbound, d.ProcessID, d.saddr, d.sport, d.daddr, d.dport);
            _thread = new Thread(() =>
            {
                try { _session.Source.Process(); }
                catch (Exception ex) { Error = ex.Message; }
                Running = false;
            }) { IsBackground = true, Name = "MetalGarurumon-Net" };
            _thread.Start();
            _janitor = new Timer(_ => Sweep(), null, 30000, 30000);
            Running = true;
            Error = null;
        }
        catch (Exception ex)
        {
            Error = ex.Message;
            Running = false;
        }
    }

    private static TraceEventSession OpenSession()
    {
        try
        {
            var s = new TraceEventSession(SessionName) { StopOnDispose = true };
            s.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
            return s;
        }
        catch (Exception)
        {
            var s = new TraceEventSession(KernelTraceEventParser.KernelSessionName) { StopOnDispose = true };
            s.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
            return s;
        }
    }

    private void Tcp(Direction dir, int pid, IPAddress local, int lport, IPAddress remote, int rport)
    {
        var key = (pid, lport, remote, rport, Transport.Tcp);
        var now = DateTime.UtcNow.Ticks;
        if (_seen.TryGetValue(key, out var prev) && now - prev.Ticks < TcpWindow.Ticks) return;
        _seen[key] = (now, dir);
        Emit(dir, Transport.Tcp, pid, local, lport, remote, rport);
    }

    private void Udp(Direction dir, int pid, IPAddress local, int lport, IPAddress remote, int rport)
    {
        var key = (pid, lport, remote, rport, Transport.Udp);
        var now = DateTime.UtcNow.Ticks;
        if (_seen.TryGetValue(key, out var prev) && now - prev.Ticks < UdpWindow.Ticks)
        {
            _seen[key] = (now, prev.Dir);
            return;
        }
        _seen[key] = (now, dir);
        Emit(dir, Transport.Udp, pid, local, lport, remote, rport);
    }

    private void Emit(Direction dir, Transport t, int pid, IPAddress local, int lport, IPAddress remote, int rport)
    {
        Flow?.Invoke(new RawFlow
        {
            Direction = dir,
            Transport = t,
            Pid = pid,
            Local = local,
            LocalPort = lport,
            Remote = remote,
            RemotePort = rport,
            Source = EventSource.Etw
        });
    }

    private void Sweep()
    {
        var cutoff = DateTime.UtcNow.Ticks - UdpWindow.Ticks;
        foreach (var kv in _seen)
            if (kv.Value.Ticks < cutoff) _seen.TryRemove(kv.Key, out _);
    }

    public void Dispose()
    {
        _janitor?.Dispose();
        try { _session?.Dispose(); } catch { }
        Running = false;
    }
}
