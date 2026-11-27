using System.Diagnostics;
using Omegamon.Cocytus;
using Omegamon.Core;
using Omegamon.Service;
using Omegamon.WarGreymon;

const string ServiceName = "Omegamon";
const int ServiceAlreadyRunning = 1056;
const int ServiceExists = 1073;
const int ServiceDoesNotExist = 1060;

var verb = args.Length > 0 ? args[0].ToLowerInvariant() : "run";
switch (verb)
{
    case "install":
        return Install(args.Skip(1).Any(a => a.Equals("--cocytus", StringComparison.OrdinalIgnoreCase)));
    case "uninstall":
        return Uninstall();
    case "digiegg":
        return DigiEggReset();
    case "help":
    case "--help":
    case "-h":
        Console.WriteLine("omegamon-service [run|install [--cocytus]|uninstall|digiegg]");
        Console.WriteLine("  run        start the service in this console (default)");
        Console.WriteLine("  install    register and start the Windows service (and the Cocytus driver if omegamon-cocytus.sys is next to this exe)");
        Console.WriteLine("             --cocytus also installs the driver package from driver/omegamon-cocytus.inf");
        Console.WriteLine("  uninstall  stop service, remove every Omegamon WFP filter, unregister service and driver");
        Console.WriteLine("  digiegg    emergency: remove every Omegamon WFP filter and switch to Monitor mode");
        return 0;
}

using var instance = new Mutex(true, @"Global\Omegamon.Service", out var owned);
if (!owned)
{
    Console.Error.WriteLine("Another Omegamon service instance is already running.");
    return 2;
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = ServiceName);
builder.Services.AddHostedService<OmegamonHost>();
var host = builder.Build();
if (ParentPid(args) is { } parentPid) _ = WatchParent(parentPid, host.Services.GetRequiredService<IHostApplicationLifetime>());
await host.RunAsync();
return 0;

static int? ParentPid(string[] args)
{
    var i = Array.FindIndex(args, a => a.Equals("--parent", StringComparison.OrdinalIgnoreCase));
    return i >= 0 && i + 1 < args.Length && int.TryParse(args[i + 1], out var pid) && pid > 0 ? pid : null;
}

static async Task WatchParent(int pid, IHostApplicationLifetime lifetime)
{
    try
    {
        using var parent = Process.GetProcessById(pid);
        await parent.WaitForExitAsync();
    }
    catch (ArgumentException)
    {
    }
    lifetime.StopApplication();
}

static int Sc(string arguments)
{
    using var p = Process.Start(new ProcessStartInfo("sc.exe", arguments) { UseShellExecute = false, RedirectStandardOutput = true });
    if (p == null) return -1;
    var output = p.StandardOutput.ReadToEnd();
    p.WaitForExit();
    Console.WriteLine(output.Trim());
    return p.ExitCode;
}

static int Install(bool cocytus)
{
    var exe = Environment.ProcessPath!;
    if (cocytus && CocytusDriver.PackageBesideExecutable() is { } inf)
    {
        try
        {
            CocytusDriver.InstallPackage(inf);
            Console.WriteLine("Cocytus driver package installed.");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Cocytus driver package install failed: " + ex.Message);
        }
    }
    else if (CocytusDriver.BesideExecutable() is { } sys && !CocytusDriver.Installed())
    {
        var driverCode = CocytusDriver.Install(sys);
        Console.WriteLine(driverCode == 0 ? "Cocytus driver registered." : $"Cocytus driver registration failed ({driverCode}).");
    }
    var code = Sc($"create {ServiceName} binPath= \"\\\"{exe}\\\"\" start= auto DisplayName= \"Omegamon\"");
    if (code == ServiceExists) code = Sc($"config {ServiceName} binPath= \"\\\"{exe}\\\"\" start= auto");
    if (code != 0) return code;
    Sc($"description {ServiceName} \"Omegamon firewall service (WarGreymon, MetalGarurumon, Analyzer)\"");
    Sc($"failure {ServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000");
    code = Sc($"start {ServiceName}");
    return code == ServiceAlreadyRunning ? 0 : code;
}

static int Uninstall()
{
    Sc($"stop {ServiceName}");
    Thread.Sleep(2000);
    DigiEggReset();
    if (CocytusDriver.PackageBesideExecutable() is { } inf)
    {
        try
        {
            CocytusDriver.UninstallPackage(inf);
            Console.WriteLine("Cocytus driver package removed.");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("Cocytus driver package removal failed: " + ex.Message);
        }
    }
    if (CocytusDriver.Installed()) CocytusDriver.Uninstall();
    var code = Sc($"delete {ServiceName}");
    return code == ServiceDoesNotExist ? 0 : code;
}

static int DigiEggReset()
{
    try
    {
        WarGreymonEngine.EmergencyReset();
        Console.WriteLine("All Omegamon WFP filters and callouts removed.");
        if (CocytusDriver.Installed()) CocytusDriver.Stop();
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine("Filter removal failed: " + ex.Message);
        return 1;
    }
    try
    {
        var settings = OmegamonSettings.Load();
        settings.Mode = OperatingMode.Monitor;
        Directory.CreateDirectory(OmegamonPaths.DataRoot);
        settings.Save();
        Console.WriteLine("Mode set to Monitor.");
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine("Settings update failed: " + ex.Message);
    }
    return 0;
}
