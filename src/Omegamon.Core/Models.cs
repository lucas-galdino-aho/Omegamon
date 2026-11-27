namespace Omegamon.Core;

public enum Direction { Outbound, Inbound }

public enum Transport { Any = 0, Icmp = 1, Tcp = 6, Udp = 17, IcmpV6 = 58, Other = 255 }

public enum Verdict { Unknown, Allow, Deny }

public enum OperatingMode { Monitor, Enforce }

public enum CrestScope { App, AppDestination, AppDestinationPort }

public enum CrestDuration { Permanent, Once }

public enum AddressCategory { Unknown, Unspecified, Loopback, Private, LinkLocal, Multicast, Broadcast, Cgnat, Public, Self }

public enum EventSource { Etw, Wfp }

public enum SignatureState { Unknown, Valid, Invalid, NotEmbedded }

public sealed class ProcessInfo
{
    public int? Pid { get; set; }
    public string Name { get; set; } = "";
    public string? Path { get; set; }
    public string? Description { get; set; }
    public string? Company { get; set; }
    public string? Product { get; set; }
    public string? Version { get; set; }
    public SignatureState Signature { get; set; }
    public string? Signer { get; set; }
    public string[] Services { get; set; } = [];
    public string? CommandLine { get; set; }
    public int? ParentPid { get; set; }
    public string? ParentName { get; set; }
    public string? Role { get; set; }
}

public sealed class IpIntel
{
    public string Address { get; set; } = "";
    public AddressCategory Category { get; set; }
    public string[] Names { get; set; } = [];
    public string? ReverseDns { get; set; }
    public string? CountryCode { get; set; }
    public string? Country { get; set; }
    public string? City { get; set; }
    public long? Asn { get; set; }
    public string? AsnOrg { get; set; }
    public int? AbuseScore { get; set; }
    public int? AbuseReports { get; set; }
    public string? Isp { get; set; }
    public string? UsageType { get; set; }
    public bool? IsTor { get; set; }
    public DateTime? ReputationCheckedAt { get; set; }
}

public sealed class ConnectionEvent : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;

    public void MarkDecided(Verdict verdict, Guid crestId, string? crestName)
    {
        Verdict = verdict;
        CrestId = crestId;
        CrestName = crestName;
        foreach (var name in new[] { nameof(Verdict), nameof(CrestId), nameof(CrestName) })
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(name));
    }

    public List<string>? Suspicion { get; set; }
    public Guid Id { get; set; } = Guid.NewGuid();
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public Direction Direction { get; set; }
    public Transport Transport { get; set; }
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string? AppPath { get; set; }
    public string AppName { get; set; } = "";
    public int? ProcessId { get; set; }
    public string? Fqdn { get; set; }
    public Verdict Verdict { get; set; }
    public bool Enforced { get; set; }
    public bool BlockedExternally { get; set; }
    public bool Held { get; set; }
    public Guid? CrestId { get; set; }
    public string? CrestName { get; set; }
    public EventSource Source { get; set; }
    public string FlowKey { get; set; } = "";
    public ProcessInfo? Process { get; set; }
    public IpIntel? Intel { get; set; }
}

public sealed class Crest
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string? Name { get; set; }
    public Verdict Action { get; set; } = Verdict.Allow;
    public Direction Direction { get; set; } = Direction.Outbound;
    public string? AppPath { get; set; }
    public string? Host { get; set; }
    public int? Port { get; set; }
    public int? LocalPort { get; set; }
    public Transport Transport { get; set; } = Transport.Any;
    public CrestDuration Duration { get; set; } = CrestDuration.Permanent;
    public DateTime CreatedAt { get; set; } = DateTime.Now;
    public DateTime? ExpiresAt { get; set; }
    public bool Enabled { get; set; } = true;
    public bool IsBaseline { get; set; }
    public long Hits { get; set; }
    public DateTime? LastHit { get; set; }
    public CrestSource Source { get; set; }
    public CrestOrigin? Origin { get; set; }

    public bool IsExpired(DateTime now) => ExpiresAt is { } e && e <= now;

    public Crest Summary()
    {
        var copy = (Crest)MemberwiseClone();
        copy.Origin = null;
        return copy;
    }
}

public enum CrestSource { Unknown, Gabumon, Pending, Connections, Alert, Corporate, Manual }

public sealed class CrestOrigin
{
    public DateTime At { get; set; } = DateTime.Now;
    public string? FlowKey { get; set; }
    public Direction Direction { get; set; }
    public Transport Transport { get; set; }
    public string? AppName { get; set; }
    public string? AppPath { get; set; }
    public string? RemoteAddress { get; set; }
    public int RemotePort { get; set; }
    public int LocalPort { get; set; }
    public string? Fqdn { get; set; }
    public long Attempts { get; set; }
    public bool WasBlocked { get; set; }
    public bool WasHeld { get; set; }
    public List<string>? Suspicion { get; set; }
    public ProcessInfo? Process { get; set; }
    public IpIntel? Intel { get; set; }
    public AiAdvice? Advice { get; set; }
    public string? Note { get; set; }
}

public enum ActivityReason { Crest, DefaultDeny, HoldExpired, External }

public sealed class ActivityEntry
{
    public Guid? CrestId { get; set; }
    public string? CrestName { get; set; }
    public Verdict Verdict { get; set; }
    public bool Enforced { get; set; }
    public ActivityReason Reason { get; set; }
    public Direction Direction { get; set; }
    public Transport Transport { get; set; }
    public string AppName { get; set; } = "";
    public string? AppPath { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public int LocalPort { get; set; }
    public string? Fqdn { get; set; }
    public string? CountryCode { get; set; }
    public string? Country { get; set; }
    public long? Asn { get; set; }
    public string? AsnOrg { get; set; }
    public DateTime First { get; set; }
    public DateTime Last { get; set; }
    public long Count { get; set; }
}

public sealed class CrestDetails
{
    public Guid CrestId { get; set; }
    public bool Found { get; set; }
    public CrestOrigin? Origin { get; set; }
    public List<ActivityEntry> Activity { get; set; } = [];
}

public sealed class PendingFlow : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;

    public bool Apply(PendingFlow latest)
    {
        var changed = new List<string>(6);
        if (Hits != latest.Hits) { Hits = latest.Hits; changed.Add(nameof(Hits)); }
        if (LastSeen != latest.LastSeen) { LastSeen = latest.LastSeen; changed.Add(nameof(LastSeen)); }
        if (Blocked != latest.Blocked) { Blocked = latest.Blocked; changed.Add(nameof(Blocked)); }
        if (HeldCount != latest.HeldCount) { HeldCount = latest.HeldCount; changed.Add(nameof(HeldCount)); }
        if (HoldDeadline != latest.HoldDeadline) { HoldDeadline = latest.HoldDeadline; changed.Add(nameof(HoldDeadline)); }
        if (latest.Fqdn != null && Fqdn != latest.Fqdn) { Fqdn = latest.Fqdn; changed.Add(nameof(Fqdn)); }
        if (Process == null && latest.Process != null) { Process = latest.Process; changed.Add(nameof(Process)); }
        if (latest.Intel != null && IntelDiffers(Intel, latest.Intel)) { Intel = latest.Intel; changed.Add(nameof(Intel)); }
        if (latest.Suspicion != null && !latest.Suspicion.SequenceEqual(Suspicion ?? [])) { Suspicion = latest.Suspicion; changed.Add(nameof(Suspicion)); changed.Add(nameof(IsSuspicious)); }
        foreach (var name in changed) PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(name));
        return changed.Count > 0;
    }

    private static bool IntelDiffers(IpIntel? a, IpIntel b) =>
        a == null || a.ReverseDns != b.ReverseDns || a.AbuseScore != b.AbuseScore || a.AbuseReports != b.AbuseReports || a.CountryCode != b.CountryCode
        || a.AsnOrg != b.AsnOrg || a.Asn != b.Asn || a.Names.Length != b.Names.Length;

    public List<string>? Suspicion { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsSuspicious => Suspicion is { Count: > 0 };

    public string Key { get; set; } = "";
    public Direction Direction { get; set; }
    public Transport Transport { get; set; }
    public string? AppPath { get; set; }
    public string AppName { get; set; } = "";
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public int LocalPort { get; set; }
    public string? Fqdn { get; set; }
    public long Hits { get; set; }
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public bool Blocked { get; set; }
    public int HeldCount { get; set; }
    public DateTime? HoldDeadline { get; set; }
    public ProcessInfo? Process { get; set; }
    public IpIntel? Intel { get; set; }
}

public sealed class DecideRequest
{
    public string PendingKey { get; set; } = "";
    public Verdict Action { get; set; }
    public CrestScope Scope { get; set; } = CrestScope.AppDestination;
    public CrestDuration Duration { get; set; } = CrestDuration.Permanent;
    public string? Host { get; set; }
    public Guid? CrestId { get; set; }
    public CrestSource Source { get; set; } = CrestSource.Pending;
}

public sealed class CountItem
{
    public string Label { get; set; } = "";
    public string? Detail { get; set; }
    public long Count { get; set; }
    public long Denied { get; set; }
}

public sealed class TimeBucket
{
    public DateTime Minute { get; set; }
    public int Allowed { get; set; }
    public int Denied { get; set; }
    public int Unknown { get; set; }
}

public sealed class StatsSnapshot
{
    public DateTime Since { get; set; }
    public long Total { get; set; }
    public long Allowed { get; set; }
    public long Denied { get; set; }
    public long Unknown { get; set; }
    public long Inbound { get; set; }
    public long Outbound { get; set; }
    public int UniqueApps { get; set; }
    public int UniqueDestinations { get; set; }
    public int PendingCount { get; set; }
    public int ActiveCrests { get; set; }
    public List<CountItem> TopApps { get; set; } = [];
    public List<CountItem> TopDestinations { get; set; } = [];
    public List<CountItem> TopCountries { get; set; } = [];
    public List<TimeBucket> Timeline { get; set; } = [];
}

public sealed class IntelStatus
{
    public bool GeoDb { get; set; }
    public bool AsnDb { get; set; }
    public DateTime? GeoDbDate { get; set; }
    public bool Updating { get; set; }
    public string? LastUpdateError { get; set; }
}

public sealed class ServiceStatus
{
    public int AiUsedToday { get; set; }
    public bool AiReady { get; set; }
    public string Version { get; set; } = "";
    public DateTime StartedAt { get; set; }
    public OperatingMode Mode { get; set; }
    public bool EnforceArmed { get; set; }
    public int? DigiEggSecondsLeft { get; set; }
    public string? LastRevertReason { get; set; }
    public bool ManagedDevice { get; set; }
    public string[] ManagedAgents { get; set; } = [];
    public List<CorporateAgent> CorporateExecutables { get; set; } = [];
    public bool EnforceAllowedOnThisDevice { get; set; }
    public bool SensorRunning { get; set; }
    public string? SensorError { get; set; }
    public bool DnsSensorRunning { get; set; }
    public bool WfpReady { get; set; }
    public string? WfpError { get; set; }
    public bool WatchingDrops { get; set; }
    public bool PayloadRecording { get; set; }
    public string? PayloadRecorderError { get; set; }
    public int RecordedFlows { get; set; }
    public bool HoldAvailable { get; set; }
    public bool HoldActive { get; set; }
    public string? HoldError { get; set; }
    public IntelStatus Intel { get; set; } = new();
}

public sealed class SettingsView
{
    public OperatingMode Mode { get; set; }
    public int DigiEggTimeoutSeconds { get; set; }
    public int OnceDurationSeconds { get; set; }
    public int HoldTimeoutSeconds { get; set; }
    public bool ShowLoopback { get; set; }
    public bool ReverseDnsEnabled { get; set; }
    public bool ReputationEnabled { get; set; }
    public bool ReputationKeySet { get; set; }
    public bool AllowEnforceOnManagedDevice { get; set; }
    public bool AllowAlterSOnManagedDevice { get; set; }
    public bool AutoPayload { get; set; }
    public bool AiEnabled { get; set; }
    public AiProvider AiProvider { get; set; }
    public string AiModel { get; set; } = "";
    public string? AiBaseUrl { get; set; }
    public bool AiKeySet { get; set; }
    public bool AiAuto { get; set; }
    public int AiDailyLimit { get; set; }
    public Dictionary<string, string> TrustedAlerts { get; set; } = [];
}

public sealed class SettingsUpdate
{
    public int? DigiEggTimeoutSeconds { get; set; }
    public int? OnceDurationSeconds { get; set; }
    public int? HoldTimeoutSeconds { get; set; }
    public bool? ShowLoopback { get; set; }
    public bool? ReverseDnsEnabled { get; set; }
    public bool? ReputationEnabled { get; set; }
    public string? AbuseIpDbKey { get; set; }
    public bool ClearAbuseIpDbKey { get; set; }
    public bool? AllowEnforceOnManagedDevice { get; set; }
    public bool? AllowAlterSOnManagedDevice { get; set; }
    public bool? AutoPayload { get; set; }
    public bool? AiEnabled { get; set; }
    public AiProvider? AiProvider { get; set; }
    public string? AiModel { get; set; }
    public string? AiBaseUrl { get; set; }
    public string? AiApiKey { get; set; }
    public bool ClearAiApiKey { get; set; }
    public bool? AiAuto { get; set; }
    public int? AiDailyLimit { get; set; }
    public string? AiLanguage { get; set; }
}

public sealed class CorporateAgent
{
    public string Label { get; set; } = "";
    public string Service { get; set; } = "";
    public string? Executable { get; set; }
}

public sealed class CrestToggle
{
    public Guid Id { get; set; }
    public bool Enabled { get; set; }
}

public sealed class ModeRequest
{
    public OperatingMode Mode { get; set; }
}

public sealed class Snapshot
{
    public ServiceStatus Status { get; set; } = new();
    public SettingsView Settings { get; set; } = new();
    public List<Crest> Crests { get; set; } = [];
    public List<PendingFlow> Pending { get; set; } = [];
    public List<ConnectionEvent> Recent { get; set; } = [];
    public StatsSnapshot Stats { get; set; } = new();
    public List<InboundAlert> Alerts { get; set; } = [];
    public AlterSState AlterS { get; set; } = new();
    public List<AiAdvice> Advice { get; set; } = [];
}

public sealed class InboundAlert
{
    public string Key { get; set; } = "";
    public bool ByOwner { get; set; }
    public string RemoteAddress { get; set; } = "";
    public string[] Addresses { get; set; } = [];
    public long? Asn { get; set; }
    public string? Org { get; set; }
    public string? CountryCode { get; set; }
    public int? AbuseScore { get; set; }
    public int Attempts { get; set; }
    public int[] Ports { get; set; } = [];
    public int[] RemotePorts { get; set; } = [];
    public string[] Apps { get; set; } = [];
    public string[] Names { get; set; } = [];
    public string? ReverseDns { get; set; }
    public string Reason { get; set; } = "";
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
}

public sealed class AlertAction
{
    public string Key { get; set; } = "";
    public bool BlockOwner { get; set; }
}

public sealed class TemporaryAddress
{
    public string Interface { get; set; } = "";
    public string Address { get; set; } = "";
    public bool Temporary { get; set; }
    public int PreferredSecondsLeft { get; set; }
    public int ValidSecondsLeft { get; set; }
}

public sealed class AlterSState
{
    public bool ChangesAllowed { get; set; }
    public string? BlockedReason { get; set; }
    public bool Ipv6PrivacyEnabled { get; set; }
    public int? PreferredLifetimeMinutes { get; set; }
    public int? ValidLifetimeMinutes { get; set; }
    public List<TemporaryAddress> Addresses { get; set; } = [];
    public bool WireGuardInstalled { get; set; }
    public string ProfilesFolder { get; set; } = "";
    public string[] Profiles { get; set; } = [];
    public string? ActiveProfile { get; set; }
    public bool VpnAutoRotate { get; set; }
    public int VpnIntervalMinutes { get; set; }
    public DateTime? LastVpnRotation { get; set; }
    public DateTime? LastIpv6Rotation { get; set; }
    public string? PublicIp { get; set; }
    public DateTime? PublicIpCheckedAt { get; set; }
    public string? LastError { get; set; }
}

public sealed class AlterSLifetime
{
    public int PreferredMinutes { get; set; }
}

public sealed class AlterSVpnConfig
{
    public bool AutoRotate { get; set; }
    public int IntervalMinutes { get; set; }
}

public sealed class PayloadRequest
{
    public Guid RequestId { get; set; } = Guid.NewGuid();
    public DateTime? Around { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public int LocalPort { get; set; }
    public Transport Transport { get; set; }
    public int Seconds { get; set; } = 15;
}

public sealed class PayloadPacket
{
    public DateTime Time { get; set; }
    public bool Outbound { get; set; }
    public int Length { get; set; }
    public string Kind { get; set; } = "";
    public Dictionary<string, string> Fields { get; set; } = [];
}

public sealed class PayloadResult
{
    public Guid RequestId { get; set; }
    public bool Running { get; set; }
    public bool Recorded { get; set; }
    public DateTime? RecordedAt { get; set; }
    public int Devices { get; set; }
    public string? Filter { get; set; }
    public List<PayloadPacket> Packets { get; set; } = [];
    public string? Error { get; set; }
}
