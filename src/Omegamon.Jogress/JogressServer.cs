using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Channels;

namespace Omegamon.Jogress;

public sealed class JogressServer : IAsyncDisposable
{
    private readonly ConcurrentDictionary<Guid, ClientLink> _clients = new();
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptLoop;

    public event Func<JogressMessage, Func<string, object?, Task>, Task>? MessageReceived;
    public event Func<Func<string, object?, Task>, Task>? ClientConnected;
    public event Action<int>? ClientCountChanged;

    public int ClientCount => _clients.Count;
    public string? LastError { get; private set; }

    public void Start() => _acceptLoop = Task.Run(() => AcceptLoop(_cts.Token));

    public void Broadcast(string type, object? payload)
    {
        if (_clients.IsEmpty) return;
        var line = JogressMessage.Encode(type, payload);
        foreach (var c in _clients.Values) c.Enqueue(line);
    }

    private static PipeSecurity CreateSecurity()
    {
        var s = new PipeSecurity();
        s.SetAccessRuleProtection(true, false);
        s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        s.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        return s;
    }

    private async Task AcceptLoop(CancellationToken ct)
    {
        var security = CreateSecurity();
        var first = true;
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                var options = PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None);
                pipe = NamedPipeServerStreamAcl.Create(JogressProtocol.PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte, options, 1 << 16, 1 << 16, security);
                first = false;
                await pipe.WaitForConnectionAsync(ct);
                var link = new ClientLink(pipe);
                _clients[link.Id] = link;
                ClientCountChanged?.Invoke(_clients.Count);
                _ = Task.Run(() => Serve(link, ct), ct);
            }
            catch (OperationCanceledException)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                pipe?.Dispose();
                LastError = ex.Message;
                await Task.Delay(1000, ct).ContinueWith(_ => { });
            }
        }
    }

    private async Task Serve(ClientLink link, CancellationToken ct)
    {
        var writer = link.RunWriter(ct);
        Task Reply(string type, object? payload)
        {
            link.Enqueue(JogressMessage.Encode(type, payload));
            return Task.CompletedTask;
        }
        try
        {
            if (ClientConnected != null) await ClientConnected(Reply);
            using var reader = new StreamReader(link.Pipe, new UTF8Encoding(false), false, 1 << 16, true);
            while (!ct.IsCancellationRequested && link.Pipe.IsConnected)
            {
                var line = await reader.ReadLineAsync(ct);
                if (line == null) break;
                var msg = JogressMessage.Decode(line);
                if (msg == null || MessageReceived == null) continue;
                try { await MessageReceived(msg, Reply); }
                catch (Exception ex) { await Reply(JogressProtocol.Server.Error, ex.Message); }
            }
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        finally
        {
            _clients.TryRemove(link.Id, out _);
            ClientCountChanged?.Invoke(_clients.Count);
            link.Close();
            await writer.ContinueWith(_ => { });
            link.Pipe.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        foreach (var c in _clients.Values) c.Close();
        if (_acceptLoop != null) await _acceptLoop.ContinueWith(_ => { });
        _cts.Dispose();
    }

    private sealed class ClientLink(NamedPipeServerStream pipe)
    {
        private readonly Channel<string> _out = Channel.CreateBounded<string>(new BoundedChannelOptions(4096) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
        public Guid Id { get; } = Guid.NewGuid();
        public NamedPipeServerStream Pipe { get; } = pipe;

        public void Enqueue(string line) => _out.Writer.TryWrite(line);

        public void Close() => _out.Writer.TryComplete();

        public async Task RunWriter(CancellationToken ct)
        {
            var encoding = new UTF8Encoding(false);
            try
            {
                await foreach (var line in _out.Reader.ReadAllAsync(ct))
                {
                    var bytes = encoding.GetBytes(line + "\n");
                    await Pipe.WriteAsync(bytes, ct);
                    await Pipe.FlushAsync(ct);
                }
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }
    }
}
