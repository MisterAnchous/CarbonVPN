using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using CarbonVPN.Protection;
using Microsoft.Win32;

namespace CarbonVPN.Guard;

internal static class Program
{
    private static readonly string Image = GuardProtocol.ServiceImagePath;
    private const string RegistryKey = GuardProtocol.ServiceRegistrySubKey;

    private static int Main(string[] args)
    {
        if (args.Length == 0) return 87;
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)) return 740;

            if (args[0] == "--core-helper")
            {
                return args.Length == 3 ? RunPortableCoreHelper(args[1], args[2]) : 87;
            }

            if (args.Length != 1) return 87;

            bool emergencyOrUninstall = args[0] is "--unlock" or "--uninstall";
            if (!emergencyOrUninstall && (!GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Agent) ||
                !TrustedInstall())) return 5;

            if (args[0] == "--service")
            {
                if (!user.IsSystem || Environment.UserInteractive) return 5;
                ServiceBase.Run(new GuardService());
                return 0;
            }

            using var mutex = new Mutex(false, @"Global\CarbonVPN.Guard.Maintenance.v1");
            bool acquired;
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(15)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) return 170;
            try
            {
                switch (args[0])
                {
                    case "--install-service": InstallService(); break;
                    case "--enable": EnableGuard(); break;
                    case "--disable-guard": DisableGuardKeepService(); break;
                    case "--unlock": TearDownAll(removeWorkRoot: false); break;
                    case "--uninstall": TearDownAll(removeWorkRoot: true); break;
                    case "--prepare-update": if (Registered()) PrepareUpdate(); break;
                    case "--resume": if (Registered()) ResumeService(); break;
                    default: return 87;
                }
                return 0;
            }
            finally { mutex.ReleaseMutex(); }
        }
        catch (Win32Exception ex) { return ex.NativeErrorCode == 0 ? 1 : ex.NativeErrorCode; }
        catch { return 1; }
    }

    internal static bool TrustedInstall()
    {
        string guardDll = Path.Combine(GuardProtocol.Root, "CarbonVPN.Guard.dll");
        foreach (var path in new[] { GuardProtocol.Root, Path.GetDirectoryName(GuardProtocol.Agent)!,
            Path.GetDirectoryName(GuardProtocol.Core)!, GuardProtocol.Core, GuardProtocol.Client, GuardProtocol.Agent, guardDll })
        {
            if (!Path.Exists(path)) return false;
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
        }
        return true;
    }

    internal static bool GuardRequested()
    {
        using var key = Registry.LocalMachine.OpenSubKey(GuardProtocol.ParametersRegistrySubKey);
        return key?.GetValue(GuardProtocol.WfpGuardEnabledValue) is int value && value != 0;
    }

    private static void RemoveBaseline(FilteringEngine wfp, bool registered)
    {
        // Clear first. If removal fails or Windows shuts down in between,
        // the surviving WFP provider still takes precedence on next start.
        if (registered)
        {
            using var key = Registry.LocalMachine.OpenSubKey(GuardProtocol.ParametersRegistrySubKey, writable: true);
            key?.SetValue(GuardProtocol.WfpGuardEnabledValue, 0, RegistryValueKind.DWord);
        }
        try { wfp.SetBaseline(false); }
        catch
        {
            if (registered) WriteWfpGuardState(wfp.Installed());
            throw;
        }
    }

    internal static void WriteWfpGuardState(bool enabled)
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(GuardProtocol.ParametersRegistrySubKey, writable: true);
            key?.SetValue(GuardProtocol.WfpGuardEnabledValue, enabled ? 1 : 0, RegistryValueKind.DWord);
        }
        catch
        {
            // A surviving WFP provider still forces protection at startup.
        }
    }

    private static bool Registered()
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryKey);
        if (key == null) return false;
        if (!Image.Equals(key.GetValue("ImagePath") as string, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException();
        return true;
    }

    private static bool ServiceKeyExists()
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryKey);
        return key != null;
    }

    private static void Configure(params string[] args)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
        };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new InvalidOperationException();
        if (!process.WaitForExit(15000)) throw new System.TimeoutException();
        if (process.ExitCode != 0) throw new Win32Exception(process.ExitCode);
    }

    private static void ChangeRunning(bool run)
    {
        using var service = new ServiceController(GuardProtocol.Service);
        var target = run ? ServiceControllerStatus.Running : ServiceControllerStatus.Stopped;
        service.Refresh();
        if (service.Status != target)
        {
            if (run)
            {
                if (service.Status == ServiceControllerStatus.StopPending)
                {
                    service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(12));
                }
                service.Start();
            }
            else if (service.Status != ServiceControllerStatus.StopPending)
            {
                service.Stop(false);
            }
            service.WaitForStatus(target, TimeSpan.FromSeconds(15));
        }

        if (!run)
        {
            WaitForServiceHostExit(TimeSpan.FromSeconds(8));
        }
    }

    private static void WaitForServiceHostExit(TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        int selfPid = Environment.ProcessId;
        foreach (var process in Process.GetProcessesByName("CarbonVPN.Guard"))
        {
            using (process)
            {
                try
                {
                    if (process.Id == selfPid || process.SessionId != 0 || process.HasExited) continue;
                    int remaining = (int)Math.Max(1, deadline - Environment.TickCount64);
                    process.WaitForExit(remaining);
                }
                catch
                {
                    // Process exited or became inaccessible during shutdown.
                }
            }
        }
    }

    private static void PrepareUpdate()
    {
        // Prevent SCM crash-recovery restart while the installer replaces coreclr.dll and Guard binaries.
        Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "");
        ChangeRunning(false);
    }

    private static void ResumeService()
    {
        Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "restart/2500/restart/5000/restart/15000");
        ChangeRunning(true);
    }

    private static bool EnsureServiceRegistered()
    {
        if (Registered())
        {
            Configure("config", GuardProtocol.Service, "binPath=", Image, "start=", "auto",
                "depend=", "BFE", "DisplayName=", "CarbonVPN Service");
            Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "restart/2500/restart/5000/restart/15000");
            return false;
        }

        Configure("create", GuardProtocol.Service, "binPath=", Image, "start=", "auto",
            "depend=", "BFE", "DisplayName=", "CarbonVPN Service");
        Configure("description", GuardProtocol.Service,
            "Manages CarbonVPN TUN core and optional WFP kill-switch protection without requiring UI administrator rights.");
        Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "restart/2500/restart/5000/restart/15000");
        return true;
    }

    private static void InstallService()
    {
        // Pre-create ProgramData\CarbonVPN\core with Admins/SYSTEM-only ACL during installation
        // before starting the service so unprivileged users have no directory squatting window.
        CorePipeSecurity.EnsureProtectedDirectory(GuardProtocol.CoreWorkRoot, enforceSystemAcl: true);

        bool created = EnsureServiceRegistered();
        try
        {
            using var wfp = new FilteringEngine(false);
            WriteWfpGuardState(wfp.Installed() || GuardRequested());
            ChangeRunning(true);
        }
        catch
        {
            if (created)
            {
                try { ChangeRunning(false); } catch { }
                try { Configure("delete", GuardProtocol.Service); } catch { }
            }
            throw;
        }
    }

    private static void EnableGuard()
    {
        CorePipeSecurity.EnsureProtectedDirectory(GuardProtocol.CoreWorkRoot, enforceSystemAcl: true);

        using var wfp = new FilteringEngine(false);
        bool originalWfp = wfp.Installed() || GuardRequested();
        bool created = EnsureServiceRegistered();
        try
        {
            if (!created)
            {
                ChangeRunning(false);
            }
            wfp.SetBaseline(true);
            WriteWfpGuardState(true);
            ChangeRunning(true);
        }
        catch
        {
            // A first activation that failed must not strand the user offline.
            // Never undo a pre-existing, deliberately enabled protection.
            if (!originalWfp)
            {
                try { ChangeRunning(false); } catch { }
                RemoveBaseline(wfp, registered: true);
                if (created)
                {
                    try { Configure("delete", GuardProtocol.Service); } catch { }
                }
                else
                {
                    try { ChangeRunning(true); } catch { }
                }
            }
            throw;
        }
    }

    private static void DisableGuardKeepService()
    {
        bool registered = Registered();
        using var wfp = new FilteringEngine(false);
        if (registered) ChangeRunning(false);
        try { RemoveBaseline(wfp, registered); }
        finally { if (registered) ChangeRunning(true); }
    }

    private static void TearDownAll(bool removeWorkRoot)
    {
        bool exists = ServiceKeyExists();
        if (exists)
        {
            try { ChangeRunning(false); } catch { }
        }
        using var wfp = new FilteringEngine(false);
        RemoveBaseline(wfp, exists);
        if (exists)
        {
            Configure("delete", GuardProtocol.Service);
        }
        TryCleanupWorkDir(removeWorkRoot);
    }

    private static void TryCleanupWorkDir(bool removeDirectory)
    {
        try
        {
            string configPath = Path.Combine(GuardProtocol.CoreWorkRoot, "config.yaml");
            if (File.Exists(configPath)) File.Delete(configPath);
            if (removeDirectory && Directory.Exists(GuardProtocol.CoreWorkRoot))
            {
                Directory.Delete(GuardProtocol.CoreWorkRoot, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    /// <summary>
    /// Portable fallback mode: launched elevated via UAC only when CarbonVPN runs outside Program Files.
    /// Serves a single-parent, single-session pipe so WPF + WebView2 remain completely unprivileged.
    /// Terminates immediately when the parent stops the core or exits.
    /// </summary>
    private static int RunPortableCoreHelper(string pidArg, string pipeName)
    {
        if (!int.TryParse(pidArg, out int parentPid) || parentPid <= 0 || !CoreProtocol.IsValidHelperPipeName(pipeName))
        {
            return 87;
        }

        string? selfPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(selfPath)) return 5;
        string? guardDir = Path.GetDirectoryName(Path.GetFullPath(selfPath));
        string? installRoot = guardDir is null ? null : Path.GetDirectoryName(guardDir);
        if (string.IsNullOrWhiteSpace(installRoot)) return 5;

        string expectedClient = Path.Combine(installRoot, "CarbonVPN.exe");
        string expectedCore = Path.Combine(installRoot, "runtime", "mihomo.exe");
        if (!File.Exists(expectedClient) || !File.Exists(expectedCore)) return 2;
        if ((File.GetAttributes(expectedClient) & FileAttributes.ReparsePoint) != 0 ||
            (File.GetAttributes(expectedCore) & FileAttributes.ReparsePoint) != 0)
        {
            return 5;
        }

        DateTime parentStartTimeUtc;
        SecurityIdentifier? parentUserSid;
        Process parentProcess;
        try
        {
            CorePipeServer.VerifyProcessIdentity(parentPid, expectedClient, requireNonZeroSession: true);
            parentUserSid = CorePipeServer.TryGetProcessUserSecurityIdentifier(parentPid);
            parentProcess = Process.GetProcessById(parentPid);
            if (parentProcess.HasExited)
            {
                parentProcess.Dispose();
                return 0;
            }
            parentStartTimeUtc = parentProcess.StartTime.ToUniversalTime();
        }
        catch
        {
            return 5;
        }

        using (parentProcess)
        {
            string workDir = Path.Combine(GuardProtocol.PortableWorkRoot, Guid.NewGuid().ToString("N"));
            var exitSignal = new ManualResetEventSlim(false);
            bool startedOnce = false;

            using var host = new CoreHost(
                expectedCore,
                workDir,
                isWfpGuardEnabled: () => false,
                onCoreStopped: null,
                enforceProtectedAcl: true,
                cleanupWorkDirOnDispose: true);

            var pipeSecurity = CorePipeSecurity.CreateServicePipeSecurity(
                allowAuthenticatedUsers: parentUserSid is null,
                specificClientSid: parentUserSid);

            using var server = new CorePipeServer(
                pipeName,
                pipeSecurity,
                host,
                pipe => CorePipeServer.VerifyServiceClient(
                    pipe,
                    expectedClient,
                    requireTrustedInstall: false,
                    expectedPid: parentPid,
                    expectedStartTimeUtc: parentStartTimeUtc,
                    requireNonZeroSession: true),
                onCommandHandled: (cmd, resp) =>
                {
                    if (cmd == CoreCommand.StartCore && resp.Ok)
                    {
                        startedOnce = true;
                    }
                    else if (cmd == CoreCommand.StopCore && resp.Ok)
                    {
                        // Response has already been written and flushed to the client.
                        exitSignal.Set();
                    }
                });

            server.Start();

            long coreExitedAt = 0;
            using var watchdog = new System.Threading.Timer(_ =>
            {
                try
                {
                    host.CheckHealth();
                    if (parentProcess.HasExited)
                    {
                        exitSignal.Set();
                        return;
                    }

                    if (startedOnce && !host.IsRunning)
                    {
                        if (coreExitedAt == 0)
                        {
                            coreExitedAt = Environment.TickCount64;
                        }
                        else if (Environment.TickCount64 - coreExitedAt >= 5000)
                        {
                            exitSignal.Set();
                        }
                    }
                    else
                    {
                        coreExitedAt = 0;
                    }
                }
                catch
                {
                    exitSignal.Set();
                }
            }, null, 250, 250);

            // Exit automatically if parent never starts core within 30s, or once parent exits / stops core.
            if (!startedOnce)
            {
                long deadline = Environment.TickCount64 + 30_000;
                while (!exitSignal.IsSet && !startedOnce && Environment.TickCount64 < deadline)
                {
                    if (parentProcess.HasExited) break;
                    exitSignal.Wait(200);
                }
                if (!startedOnce)
                {
                    return 0;
                }
            }

            while (!exitSignal.IsSet && !parentProcess.HasExited)
            {
                exitSignal.Wait(500);
            }

            return 0;
        }
    }
}
