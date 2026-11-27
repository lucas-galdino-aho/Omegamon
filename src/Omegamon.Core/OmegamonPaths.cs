using System.Security.AccessControl;
using System.Security.Principal;

namespace Omegamon.Core;

public static class OmegamonPaths
{
    public static string DataRoot { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Omegamon");
    public static string CrestsFile => Path.Combine(DataRoot, "crests.json");
    public static string SettingsFile => Path.Combine(DataRoot, "settings.json");
    public static string ActivityFile => Path.Combine(DataRoot, "activity.json");
    public static string IntelDir => Path.Combine(DataRoot, "intel");
    public static string LogDir => Path.Combine(DataRoot, "logs");

    public static void EnsureSecured()
    {
        var info = Directory.CreateDirectory(DataRoot);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
        info.SetAccessControl(security);
        Directory.CreateDirectory(IntelDir);
        Directory.CreateDirectory(LogDir);
    }
}
