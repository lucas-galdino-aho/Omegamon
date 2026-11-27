using System.Text.Json;
using Omegamon.Core;

namespace Omegamon.Jogress;

public static class JogressProtocol
{
    public const string PipeName = "Omegamon.Jogress";

    public static class Server
    {
        public const string Snapshot = "snapshot";
        public const string Events = "events";
        public const string Pending = "pending";
        public const string Crests = "crests";
        public const string Stats = "stats";
        public const string Status = "status";
        public const string Settings = "settings";
        public const string Intel = "intel";
        public const string Error = "error";
        public const string Alerts = "alerts";
        public const string AlterS = "alter-s";
        public const string Payload = "payload";
        public const string Advice = "advice";
        public const string CrestDetails = "crest.details";
        public const string BlockHistory = "blocks.history";
    }

    public static class Client
    {
        public const string Decide = "decide";
        public const string DismissPending = "pending.dismiss";
        public const string AddCrest = "crest.add";
        public const string RemoveCrest = "crest.remove";
        public const string RemoveCrests = "crest.removeMany";
        public const string RestoreCrests = "crest.restore";
        public const string ToggleCrest = "crest.toggle";
        public const string SetMode = "mode.set";
        public const string ConfirmEnforce = "enforce.confirm";
        public const string SetSettings = "settings.set";
        public const string UpdateIntelDb = "intel.update";
        public const string LookupIntel = "intel.lookup";
        public const string ResetStats = "stats.reset";
        public const string StopService = "service.stop";
        public const string DismissAlert = "alert.dismiss";
        public const string BlockAlert = "alert.block";
        public const string TrustAlert = "alert.trust";
        public const string UntrustAlert = "alert.untrust";
        public const string CreateCorporateCrests = "managed.crests";
        public const string CapturePayload = "payload.capture";
        public const string LookupPayload = "payload.lookup";
        public const string AnalyzeAi = "ai.analyze";
        public const string RotateIpv6 = "alter-s.rotate6";
        public const string SetIpv6Lifetime = "alter-s.lifetime";
        public const string RotateVpn = "alter-s.vpn.rotate";
        public const string SetVpnConfig = "alter-s.vpn.config";
        public const string CheckPublicIp = "alter-s.publicip";
        public const string RefreshAlterS = "alter-s.refresh";
        public const string GetCrestDetails = "crest.details";
        public const string GetBlockHistory = "blocks.history";
    }
}

public sealed class JogressMessage
{
    public string Type { get; set; } = "";
    public JsonElement? Payload { get; set; }

    public T? As<T>() => Payload is { } p ? p.Deserialize<T>(JsonDefaults.Options) : default;

    public static string Encode(string type, object? payload) =>
        JsonSerializer.Serialize(new { type, payload }, JsonDefaults.Options);

    public static JogressMessage? Decode(string line)
    {
        try { return JsonSerializer.Deserialize<JogressMessage>(line, JsonDefaults.Options); }
        catch (JsonException) { return null; }
    }
}
