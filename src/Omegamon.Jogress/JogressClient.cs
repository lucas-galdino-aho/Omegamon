using System.IO.Pipes;
using System.Text;

namespace Omegamon.Jogress;

public sealed class JogressClient : IAsyncDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private NamedPipeClientStream? _pipe;
    private Task? _loop;

    public event Action<JogressMessage>? MessageReceived;
    public event Action<bool>? ConnectionChanged;
    public event Action<Exception>? Dropped;

    public bool IsConnected => _pipe?.IsConnected == true;

    public void Start() => _loop = Task.Run(() => Loop(_cts.Token));

    public async Task SendAsync(string type, object? payload = null)
    {
        var pipe = _pipe;
        if (pipe == null || !pipe.IsConnected) return;
        var bytes = new UTF8Encoding(false).GetBytes(JogressMessage.Encode(type, payload) + "\n");
        await _writeGate.WaitAsync();
        try
        {
            await pipe.WriteAsync(bytes);
            await pipe.FlushAsync();
        }
        catch (IOException) { }
        catch (ObjectDisposedException) { }
        finally { _writeGate.Release(); }
    }

    private async Task Loop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var pipe = new NamedPipeClientStream(".", JogressProtocol.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                await pipe.ConnectAsync(2000, ct);
                _pipe = pipe;
                ConnectionChanged?.Invoke(true);
                using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 1 << 16, true);
                while (!ct.IsCancellationRequested)
                {
                    var line = await reader.ReadLineAsync(ct);
                    if (line == null) break;
                    var msg = JogressMessage.Decode(line);
                    if (msg != null) MessageReceived?.Invoke(msg);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (TimeoutException) { }
            catch (IOException ex) { if (_pipe != null) Dropped?.Invoke(ex); }
            catch (UnauthorizedAccessException) { }
            catch (Exception ex) { Dropped?.Invoke(ex); }
            if (_pipe != null)
            {
                _pipe = null;
                ConnectionChanged?.Invoke(false);
            }
            try { await Task.Delay(1500, ct); } catch (OperationCanceledException) { break; }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        if (_loop != null) await _loop.ContinueWith(_ => { });
        _cts.Dispose();
    }
}
