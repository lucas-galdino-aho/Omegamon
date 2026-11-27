using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using Omegamon.Core;
using Omegamon.Digivice;
using Omegamon.Digivice.Services;
using Omegamon.Digivice.ViewModels;

namespace Omegamon.Tests;

public class DigiviceSmokeTests
{
    private sealed class Collector : TraceListener
    {
        public List<string> Messages { get; } = [];
        public override void Write(string? message) { }
        public override void WriteLine(string? message)
        {
            if (message != null) lock (Messages) Messages.Add(message);
        }
    }

    [Fact]
    public void All_views_load_and_bind_in_both_languages_and_themes()
    {
        Exception? failure = null;
        var collector = new Collector();
        var thread = new Thread(() =>
        {
            try
            {
                PresentationTraceSources.Refresh();
                PresentationTraceSources.DataBindingSource.Listeners.Add(collector);
                PresentationTraceSources.DataBindingSource.Switch.Level = SourceLevels.Error;
                var canary = new System.Windows.Controls.TextBlock { DataContext = new object() };
                canary.SetBinding(System.Windows.Controls.TextBlock.TextProperty, new System.Windows.Data.Binding("OmegamonCanaryPath"));
                App.SuppressStartup = true;
                var app = new App();
                app.InitializeComponent();
                app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                UiResources.ApplyTheme("Dark");
                UiResources.ApplyLanguage("pt-BR");
                var vm = new MainViewModel(new DigiviceLink(), new UiPrefs { Persist = false });
                var window = new MainWindow(vm) { WindowStartupLocation = WindowStartupLocation.Manual, Left = -20000, Top = -20000, ShowActivated = false };
                app.MainWindow = window;
                window.Show();
                var overlay = new Omegamon.Digivice.Views.GabumonWindow(vm.Gabumon, 1.0);
                vm.Gabumon.Mode = OverlayMode.AllNew;
                Feed(vm);
                Pump();
                if (!overlay.IsVisible) throw new InvalidOperationException("Gabumon overlay did not show for held connections");
                window.WindowState = WindowState.Minimized;
                Pump();
                if (!overlay.IsVisible) throw new InvalidOperationException("Gabumon overlay hid when the main window was minimized");
                window.WindowState = WindowState.Normal;
                vm.Gabumon.NextCommand.Execute(null);
                vm.Gabumon.LaterCommand.Execute(null);
                overlay.ApplyScale(1.4);
                Pump();
                foreach (var theme in UiResources.Themes)
                    foreach (var lang in UiResources.Languages)
                    {
                        UiResources.ApplyTheme(theme);
                        UiResources.ApplyLanguage(lang);
                        foreach (var page in new[] { "dashboard", "connections", "pending", "crests", "blocks", "alter-s", "settings" })
                        {
                            vm.NavigateCommand.Execute(page);
                            Pump();
                        }
                        vm.Connections.Selected = vm.Connections.Rows.FirstOrDefault();
                        vm.NavigateCommand.Execute("connections");
                        Pump();
                        foreach (var grouping in vm.Connections.GroupOptions)
                        {
                            vm.Connections.Grouping = grouping;
                            Pump();
                            var group = vm.Connections.View.Groups?.OfType<System.Windows.Data.CollectionViewGroup>().FirstOrDefault();
                            if (grouping.Value != ConnectionGrouping.None && group == null) throw new InvalidOperationException($"No groups for {grouping.Value}");
                            if (group != null)
                            {
                                vm.Connections.ToggleGroupCommand.Execute(group.Name);
                                Pump();
                                if (!vm.Connections.IsCollapsed(group.Name)) throw new InvalidOperationException("Group did not collapse");
                                vm.Connections.ExpandAllCommand.Execute(null);
                                vm.Connections.CollapseAllCommand.Execute(null);
                                Pump();
                            }
                        }
                        vm.Connections.Grouping = vm.Connections.GroupOptions[0];
                        var before = vm.Connections.Rows.Count;
                        vm.Connections.Add([new ConnectionEvent { AppName = "late.exe", RemoteAddress = "198.51.100.7", RemotePort = 4444, Suspicion = ["bad-port"], FlowKey = "late" }]);
                        _ = vm.Connections.Flush();
                        Pump();
                        if (vm.Connections.Rows.Count != before + 1) throw new InvalidOperationException("Live flush did not insert while the page was visible");
                        vm.Connections.SuspiciousOnly = true;
                        Pump();
                        vm.Connections.Selected = vm.Connections.Rows[0];
                        vm.AdviceStore.Set(new AiAdvice { Key = "late", Verdict = AiVerdict.Block, Confidence = "high", Summary = "s", Reasons = ["a", "b"], Check = "c", SentJson = "{}", Model = "m" });
                        Pump();
                        vm.Connections.Advice!.ToggleSentCommand.Execute(null);
                        Pump();
                        vm.AdviceStore.Set(new AiAdvice { Key = "late", Error = "unauthorized" });
                        Pump();
                        vm.Connections.SuspiciousOnly = false;
                        vm.NavigateCommand.Execute("pending");
                        foreach (var grouping in vm.Pending.GroupOptions)
                        {
                            vm.Pending.Grouping = grouping;
                            Pump();
                        }
                        vm.Pending.Grouping = vm.Pending.GroupOptions[0];
                        vm.Pending.SuspiciousOnly = true;
                        Pump();
                        vm.Pending.SuspiciousOnly = false;
                        vm.Gabumon.Mode = OverlayMode.Suspicious;
                        Pump();
                        vm.Gabumon.Mode = OverlayMode.AllNew;
                        vm.NavigateCommand.Execute("crests");
                        Pump();
                        vm.Crests.SetSelection(vm.Crests.Items);
                        Pump();
                        if (vm.Crests.RemovableCount != 3 || !vm.Crests.RemoveCommand.CanExecute(null)) throw new InvalidOperationException("Multi-selection not removable");
                        foreach (var kind in Enum.GetValues<Omegamon.Digivice.Views.DialogKind>())
                        {
                            var dialog = Omegamon.Digivice.Views.ConfirmDialog.Create("t", "m", "ok", kind, vm.Crests.Items.Select(CrestsViewModel.Describe).ToList(), "n", kind != Omegamon.Digivice.Views.DialogKind.Info);
                            dialog.WindowStartupLocation = WindowStartupLocation.Manual;
                            dialog.Left = -20000;
                            dialog.Top = -20000;
                            dialog.ShowActivated = false;
                            dialog.Show();
                            Pump();
                            dialog.Close();
                        }
                        vm.Crests.SetSelection([]);
                        foreach (var grouping in vm.Crests.GroupOptions)
                        {
                            vm.Crests.Grouping = grouping;
                            Pump();
                            if (grouping.Value != ConnectionGrouping.None && vm.Crests.View.Groups?.Count is null or 0) throw new InvalidOperationException($"No crest groups for {grouping.Value}");
                        }
                        vm.Crests.Grouping = vm.Crests.GroupOptions[0];
                        if (vm.Crests.Details?.HasFlow != true || !vm.Crests.Details.HasAdvice || !vm.Crests.Details.HasActivity) throw new InvalidOperationException("Crest details not shown");
                        vm.NavigateCommand.Execute("blocks");
                        Pump();
                        foreach (var grouping in vm.Blocks.GroupOptions)
                        {
                            vm.Blocks.Grouping = grouping;
                            Pump();
                        }
                        vm.Blocks.Grouping = vm.Blocks.GroupOptions[0];
                        vm.Blocks.IncludeWouldBlock = false;
                        Pump();
                        vm.Blocks.IncludeWouldBlock = true;
                        vm.Blocks.Selected = vm.Blocks.Items.First(r => r.HasCrest);
                        if (!vm.Blocks.OpenCrestCommand.CanExecute(null)) throw new InvalidOperationException("Cannot open the blocking rule");
                        vm.Blocks.OpenCrestCommand.Execute(null);
                        Pump();
                        if (vm.CurrentKey != "crests" || vm.Crests.Selected?.Model.Id != vm.Blocks.Selected.Model.CrestId) throw new InvalidOperationException("Blocks did not open the rule");
                        vm.Scale = 1.5;
                        Pump();
                        vm.Scale = 1.0;
                    }
                vm.Gabumon.Mode = OverlayMode.Off;
                Pump();
                if (overlay.IsVisible) throw new InvalidOperationException("Gabumon overlay stayed visible when turned off");
                window.Close();
                app.Shutdown();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(180)), "UI thread timed out");
        Assert.Null(failure);
        Assert.Contains(collector.Messages, m => m.Contains("OmegamonCanaryPath"));
        string[] frameworkInternal = ["target element is 'DataGridDetailsPresenter'", "target element is 'DataGridRowHeader'"];
        var errors = collector.Messages.Where(m => !m.Contains("OmegamonCanaryPath") && !frameworkInternal.Any(m.Contains)).Distinct().ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Take(15)));
    }

    private static void Pump()
    {
        var frame = new DispatcherFrame();
        Dispatcher.CurrentDispatcher.BeginInvoke(DispatcherPriority.ContextIdle, () => frame.Continue = false);
        Dispatcher.PushFrame(frame);
    }

    private static void Feed(MainViewModel vm)
    {
        var proc = new ProcessInfo
        {
            Pid = 4242, Name = "chrome.exe", Path = @"C:\Program Files\Google\Chrome\Application\chrome.exe", Description = "Google Chrome",
            Company = "Google LLC", Product = "Google Chrome", Version = "131.0", Signature = SignatureState.Valid, Signer = "Google LLC",
            Services = ["Dnscache"], CommandLine = "chrome.exe --type=utility", ParentPid = 1000, ParentName = "explorer.exe", Role = "browser"
        };
        var intel = new IpIntel
        {
            Address = "142.250.79.36", Category = AddressCategory.Public, Names = ["www.google.com"], ReverseDns = "gru14s01-in-f4.1e100.net",
            CountryCode = "US", Country = "United States", City = "Mountain View", Asn = 15169, AsnOrg = "Google LLC",
            AbuseScore = 0, AbuseReports = 0, ReputationCheckedAt = DateTime.Now
        };
        var events = new List<ConnectionEvent>();
        var verdicts = new[] { Verdict.Allow, Verdict.Deny, Verdict.Unknown };
        for (var i = 0; i < 30; i++)
            events.Add(new ConnectionEvent
            {
                Timestamp = DateTime.Now.AddSeconds(-i), Direction = i % 4 == 0 ? Direction.Inbound : Direction.Outbound, Transport = i % 3 == 0 ? Transport.Udp : Transport.Tcp,
                LocalAddress = "192.168.0.10", LocalPort = 50000 + i, RemoteAddress = "142.250.79.36", RemotePort = 443, AppPath = proc.Path, AppName = proc.Name,
                ProcessId = proc.Pid, Fqdn = "www.google.com", Verdict = verdicts[i % 3], Process = proc, Intel = intel, CrestName = i % 3 == 0 ? "chrome.exe" : null
            });
        var pending = events.Where(e => e.Verdict == Verdict.Unknown).Select((e, i) => new PendingFlow
        {
            Key = "k" + i, Direction = e.Direction, Transport = e.Transport, AppPath = e.AppPath, AppName = e.AppName, RemoteAddress = e.RemoteAddress,
            RemotePort = e.RemotePort, LocalPort = e.LocalPort, Fqdn = e.Fqdn, Hits = i + 1, FirstSeen = e.Timestamp, LastSeen = e.Timestamp,
            Blocked = i % 2 == 0, Process = proc, Intel = intel, Suspicion = i % 3 == 0 ? ["raw-ip", "bad-port"] : null,
            HeldCount = i % 2, HoldDeadline = i % 2 == 1 ? DateTime.Now.AddSeconds(25) : null
        }).ToList();
        var crests = Omegamon.Core.Crests.Baseline.Create(@"C:\Omegamon\omegamon-service.exe");
        crests.Add(new Crest { Name = "chrome.exe", AppPath = proc.Path, Host = "*.google.com", Action = Verdict.Allow });
        crests.Add(new Crest { Name = "bad", AppPath = @"C:\Temp\bad.exe", Action = Verdict.Deny, Duration = CrestDuration.Once, ExpiresAt = DateTime.Now.AddSeconds(30) });
        var decided = new Crest { Name = "System", AppPath = "System", Host = "4.150.223.106", Action = Verdict.Deny, Source = CrestSource.Gabumon };
        crests.Add(decided);
        var activity = new List<ActivityEntry>
        {
            new() { CrestId = decided.Id, CrestName = "System", Verdict = Verdict.Deny, Enforced = true, Reason = ActivityReason.Crest, Transport = Transport.Udp, AppName = "System", RemoteAddress = "4.150.223.106", RemotePort = 137, CountryCode = "US", Asn = 8075, AsnOrg = "Microsoft Corporation", First = DateTime.Now.AddHours(-2), Last = DateTime.Now, Count = 118 },
            new() { CrestId = decided.Id, CrestName = "System", Verdict = Verdict.Deny, Enforced = false, Reason = ActivityReason.Crest, Transport = Transport.Udp, AppName = "System", RemoteAddress = "4.150.223.107", RemotePort = 137, First = DateTime.Now.AddDays(-1), Last = DateTime.Now.AddHours(-20), Count = 4 },
            new() { Verdict = Verdict.Deny, Enforced = true, Reason = ActivityReason.DefaultDeny, Transport = Transport.Tcp, AppName = "bad.exe", AppPath = @"C:\Temp\bad.exe", RemoteAddress = "198.51.100.7", RemotePort = 4444, Fqdn = "evil.example", First = DateTime.Now.AddMinutes(-30), Last = DateTime.Now.AddMinutes(-1), Count = 9 },
            new() { Verdict = Verdict.Deny, Enforced = true, Reason = ActivityReason.HoldExpired, Direction = Direction.Inbound, Transport = Transport.Tcp, AppName = "svchost.exe", RemoteAddress = "203.0.113.50", LocalPort = 3389, First = DateTime.Now.AddMinutes(-5), Last = DateTime.Now.AddMinutes(-5), Count = 1 },
            new() { Verdict = Verdict.Deny, Enforced = true, Reason = ActivityReason.External, Transport = Transport.Udp, AppName = "", AppPath = @"C:\x\y.exe", RemoteAddress = "192.0.2.1", RemotePort = 53, First = DateTime.Now, Last = DateTime.Now, Count = 2 }
        };
        var stats = new StatsSnapshot
        {
            Since = DateTime.Now.AddHours(-1), Total = 1234, Allowed = 900, Denied = 200, Unknown = 134, Inbound = 100, Outbound = 1134,
            UniqueApps = 12, UniqueDestinations = 80, PendingCount = pending.Count, ActiveCrests = crests.Count,
            TopApps = [new CountItem { Label = proc.Path!, Count = 700, Denied = 20 }, new CountItem { Label = "svchost.exe", Count = 300 }],
            TopDestinations = [new CountItem { Label = "www.google.com", Detail = "Google LLC", Count = 500 }],
            TopCountries = [new CountItem { Label = "US", Detail = "United States", Count = 800 }],
            Timeline = Enumerable.Range(0, 60).Select(i => new TimeBucket { Minute = DateTime.Now.AddMinutes(i - 59), Allowed = i, Denied = i / 3, Unknown = i % 5 }).ToList()
        };
        var status = new ServiceStatus
        {
            Version = "0.1.0", Mode = OperatingMode.Monitor, ManagedDevice = true, ManagedAgents = ["CrowdStrike Falcon", "Zscaler"],
            SensorRunning = true, DnsSensorRunning = true, WfpReady = true, Intel = new IntelStatus { GeoDb = true, AsnDb = true, GeoDbDate = DateTime.Today }
        };
        vm.Status = status;
        vm.Settings.LoadServer(new SettingsView { DigiEggTimeoutSeconds = 60, OnceDurationSeconds = 30, ReverseDnsEnabled = true });
        vm.Crests.Update(crests);
        vm.Crests.Selected = vm.Crests.Items.First(r => r.Model.Id == decided.Id);
        vm.Crests.Details!.Load(new CrestDetails
        {
            CrestId = decided.Id, Found = true, Activity = activity.Where(a => a.CrestId == decided.Id).ToList(),
            Origin = new CrestOrigin
            {
                FlowKey = "k", Transport = Transport.Udp, AppName = "System", AppPath = "System", RemoteAddress = "4.150.223.106", RemotePort = 137, LocalPort = 137,
                Attempts = 118, WasBlocked = true, Suspicion = ["raw-ip"], Process = proc, Intel = intel,
                Advice = new AiAdvice { Verdict = AiVerdict.Block, Confidence = "medium", Summary = "NBSTAT to a public IP", Reasons = ["a", "b"], Check = "c", Model = "gpt-chat-latest" }
            }
        });
        vm.Blocks.Load(activity);
        vm.Pending.Update(pending);
        vm.Gabumon.Update(pending);
        vm.Connections.Selected = vm.Connections.Rows.FirstOrDefault();
        vm.ShowToast("toast", () => Task.CompletedTask);
        vm.Alerts.Update([
            new InboundAlert { Key = "as:396982", ByOwner = true, RemoteAddress = "35.190.0.1", Addresses = ["35.190.0.1", "35.190.0.2"], Asn = 396982, Org = "Snap Inc", CountryCode = "US", Attempts = 7, Ports = [443, 5353], FirstSeen = DateTime.Now.AddMinutes(-3), LastSeen = DateTime.Now },
            new InboundAlert { Key = "ip:45.9.20.1", RemoteAddress = "45.9.20.1", Attempts = 3, AbuseScore = 90, FirstSeen = DateTime.Now, LastSeen = DateTime.Now }
        ]);
        vm.AlterS.State = new AlterSState
        {
            ChangesAllowed = false, BlockedReason = "managed-device", Ipv6PrivacyEnabled = true, PreferredLifetimeMinutes = 1440, ValidLifetimeMinutes = 10080,
            Addresses = [new TemporaryAddress { Interface = "Wi-Fi", Address = "2804:14c::1", Temporary = true, PreferredSecondsLeft = 3600, ValidSecondsLeft = 86400 }, new TemporaryAddress { Interface = "Wi-Fi", Address = "2804:14c::2", PreferredSecondsLeft = int.MaxValue, ValidSecondsLeft = int.MaxValue }],
            WireGuardInstalled = false, ProfilesFolder = @"C:\ProgramData\Omegamon\alter-s", VpnIntervalMinutes = 60, PublicIp = "203.0.113.7", PublicIpCheckedAt = DateTime.Now
        };
        vm.Connections.Load(events);
        vm.Dashboard.Update(stats);
        vm.Status = new ServiceStatus { Version = "0.1.0", Mode = OperatingMode.Enforce, EnforceArmed = true, DigiEggSecondsLeft = 42, Intel = new IntelStatus() };
        vm.Banner = "test banner";
    }
}
