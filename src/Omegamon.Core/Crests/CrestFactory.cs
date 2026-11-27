namespace Omegamon.Core.Crests;

public static class CrestFactory
{
    public static Crest FromFlow(Direction direction, Transport transport, string? appPath, string appName, string remoteAddress,
        int remotePort, int localPort, string? fqdn, Verdict action, CrestScope scope, CrestDuration duration, string? host, int onceSeconds)
    {
        var crest = new Crest
        {
            Name = appName,
            Action = action,
            Direction = direction,
            AppPath = appPath,
            Duration = duration,
            ExpiresAt = duration == CrestDuration.Once ? DateTime.Now.AddSeconds(onceSeconds) : null
        };
        var target = string.IsNullOrWhiteSpace(host) ? fqdn ?? remoteAddress : host.Trim();
        switch (scope)
        {
            case CrestScope.AppDestination:
                crest.Host = target;
                break;
            case CrestScope.AppDestinationPort:
                crest.Host = target;
                crest.Transport = transport;
                if (direction == Direction.Outbound) crest.Port = remotePort;
                else crest.LocalPort = localPort;
                break;
        }
        return crest;
    }

    public static Crest FromPending(PendingFlow p, DecideRequest d, int onceSeconds)
    {
        var crest = FromFlow(p.Direction, p.Transport, p.AppPath, p.AppName, p.RemoteAddress, p.RemotePort, p.LocalPort, p.Fqdn, d.Action, d.Scope, d.Duration, d.Host, onceSeconds);
        crest.Source = d.Source;
        crest.Origin = new CrestOrigin
        {
            FlowKey = p.Key, Direction = p.Direction, Transport = p.Transport, AppName = p.AppName, AppPath = p.AppPath, RemoteAddress = p.RemoteAddress,
            RemotePort = p.RemotePort, LocalPort = p.LocalPort, Fqdn = p.Fqdn, Attempts = p.Hits, WasBlocked = p.Blocked, WasHeld = p.HeldCount > 0,
            Suspicion = p.Suspicion, Process = p.Process, Intel = p.Intel
        };
        return crest;
    }

    public static Crest FromEvent(ConnectionEvent e, Verdict action, CrestScope scope, CrestDuration duration, string? host, int onceSeconds)
    {
        var crest = FromFlow(e.Direction, e.Transport, e.AppPath, e.AppName, e.RemoteAddress, e.RemotePort, e.LocalPort, e.Fqdn, action, scope, duration, host, onceSeconds);
        crest.Source = CrestSource.Connections;
        crest.Origin = new CrestOrigin
        {
            FlowKey = e.FlowKey, Direction = e.Direction, Transport = e.Transport, AppName = e.AppName, AppPath = e.AppPath, RemoteAddress = e.RemoteAddress,
            RemotePort = e.RemotePort, LocalPort = e.LocalPort, Fqdn = e.Fqdn, Attempts = 1, WasBlocked = e.Verdict == Verdict.Deny && e.Enforced, WasHeld = e.Held,
            Suspicion = e.Suspicion, Process = e.Process, Intel = e.Intel
        };
        return crest;
    }
}
