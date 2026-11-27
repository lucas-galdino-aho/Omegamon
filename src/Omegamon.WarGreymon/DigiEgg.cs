namespace Omegamon.WarGreymon;

public sealed class DigiEgg : IDisposable
{
    private readonly object _gate = new();
    private Timer? _timer;
    private DateTime? _deadline;
    private Action? _revert;

    public event Action? Tick;

    public bool Armed
    {
        get { lock (_gate) return _deadline != null; }
    }

    public int? SecondsLeft
    {
        get
        {
            lock (_gate)
                return _deadline is { } d ? Math.Max(0, (int)Math.Ceiling((d - DateTime.UtcNow).TotalSeconds)) : null;
        }
    }

    public void Arm(int seconds, Action revert)
    {
        lock (_gate)
        {
            _deadline = DateTime.UtcNow.AddSeconds(seconds);
            _revert = revert;
            _timer?.Dispose();
            _timer = new Timer(_ => OnTick(), null, 1000, 1000);
        }
    }

    public bool Confirm()
    {
        lock (_gate)
        {
            if (_deadline == null) return false;
            Stop();
            return true;
        }
    }

    private void OnTick()
    {
        Action? revert = null;
        lock (_gate)
        {
            if (_deadline is { } d && DateTime.UtcNow >= d)
            {
                revert = _revert;
                Stop();
            }
        }
        if (revert != null)
        {
            try { revert(); } catch { }
        }
        Tick?.Invoke();
    }

    private void Stop()
    {
        _timer?.Dispose();
        _timer = null;
        _deadline = null;
        _revert = null;
    }

    public void Dispose()
    {
        lock (_gate) Stop();
    }
}
