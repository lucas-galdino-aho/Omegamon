using Omegamon.Core;

namespace Omegamon.Analyzer;

public static class KnownRoles
{
    private static readonly Dictionary<string, string> ByName = new(StringComparer.OrdinalIgnoreCase)
    {
        ["svchost.exe"] = "service-host",
        ["lsass.exe"] = "auth",
        ["services.exe"] = "scm",
        ["spoolsv.exe"] = "print",
        ["msedge.exe"] = "browser",
        ["chrome.exe"] = "browser",
        ["firefox.exe"] = "browser",
        ["brave.exe"] = "browser",
        ["opera.exe"] = "browser",
        ["iexplore.exe"] = "browser",
        ["msedgewebview2.exe"] = "webview",
        ["ms-teams.exe"] = "collab",
        ["teams.exe"] = "collab",
        ["outlook.exe"] = "mail",
        ["olk.exe"] = "mail",
        ["onedrive.exe"] = "sync",
        ["dropbox.exe"] = "sync",
        ["code.exe"] = "dev",
        ["devenv.exe"] = "dev",
        ["git.exe"] = "dev",
        ["git-remote-https.exe"] = "dev",
        ["node.exe"] = "runtime",
        ["python.exe"] = "runtime",
        ["pythonw.exe"] = "runtime",
        ["dotnet.exe"] = "runtime",
        ["java.exe"] = "runtime",
        ["javaw.exe"] = "runtime",
        ["powershell.exe"] = "shell",
        ["pwsh.exe"] = "shell",
        ["cmd.exe"] = "shell",
        ["wsl.exe"] = "shell",
        ["curl.exe"] = "transfer",
        ["wget.exe"] = "transfer",
        ["bitsadmin.exe"] = "transfer",
        ["certutil.exe"] = "lolbin",
        ["mshta.exe"] = "lolbin",
        ["rundll32.exe"] = "lolbin",
        ["regsvr32.exe"] = "lolbin",
        ["wscript.exe"] = "lolbin",
        ["cscript.exe"] = "lolbin",
        ["msiexec.exe"] = "installer",
        ["mousocoreworker.exe"] = "update",
        ["usoclient.exe"] = "update",
        ["wuauclt.exe"] = "update",
        ["msmpeng.exe"] = "security",
        ["mssense.exe"] = "security",
        ["csfalconservice.exe"] = "security",
        ["searchhost.exe"] = "shell-ui",
        ["explorer.exe"] = "shell-ui",
        ["smartscreen.exe"] = "security",
        ["backgroundtaskhost.exe"] = "background",
        ["runtimebroker.exe"] = "background",
        ["taskhostw.exe"] = "background"
    };

    public static string? For(ProcessInfo info)
    {
        if (info.Name.Equals("System", StringComparison.OrdinalIgnoreCase) && (info.Path == null || info.Path == "System")) return "system";
        return ByName.TryGetValue(info.Name, out var role) ? role : null;
    }
}
