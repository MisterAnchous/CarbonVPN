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

            using var maintenanceLock = AcquireMaintenanceLock();
            if (maintenanceLock == null) return 170;
            var maintenance = new GuardMaintenance(new WindowsGuardMaintenanceOps());
            switch (args[0])
            {
                case "--install-service": maintenance.InstallService(); break;
                case "--enable": maintenance.EnableGuard(); break;
                case "--disable-guard": maintenance.DisableGuardKeepService(); break;
                case "--unlock": maintenance.TearDownAll(removeWorkRoot: false); break;
                case "--uninstall": maintenance.TearDownAll(removeWorkRoot: true); break;
                case "--prepare-update": maintenance.PrepareUpdate(); break;
                case "--resume": maintenance.ResumeService(); break;
                default: return 87;
            }
            return 0;
        }
        catch (Win32Exception ex) { return ex.NativeErrorCode == 0 ? 1 : ex.NativeErrorCode; }
        catch { return 1; }
    }

    // Program Files is machine-wide and not writable by ordinary users.
    private static FileStream? AcquireMaintenanceLock()
    {
        string path = Path.Combine(Path.GetDirectoryName(GuardProtocol.Root)!, "CarbonVPN.Guard.maintenance.lock");
        long deadline = Environment.TickCount64 + 15000;
        while (Environment.TickCount64 < deadline)
        {
            try { return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose); }
            catch (IOException ex) when ((ex.HResult & 0xffff) is 32 or 33) { Thread.Sleep(150); }
            catch (UnauthorizedAccessException) when (File.Exists(path)) { Thread.Sleep(150); }
        }
        return null;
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

    private const int ErrorServiceDoesNotExist = 1060;
    private const int ErrorServiceNotActive = 1062;
    private const int ErrorServiceMarkedForDelete = 1072;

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
        try
        {
            service.Refresh();
        }
        catch (InvalidOperationException ex) when (!run && IsServiceMissingException(ex))
        {
            // Service was already deleted; still verify no lingering Session 0 host remains.
            if (!WaitForServiceHostExit(TimeSpan.FromSeconds(10)))
            {
                throw new System.TimeoutException("CarbonVPN Guard service host process did not exit in time.");
            }
            return;
        }

        if (service.Status != target)
        {
            if (run)
            {
                if (service.Status == ServiceControllerStatus.StopPending)
                {
                    service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15));
                }

                if (service.Status != ServiceControllerStatus.StartPending &&
                    service.Status != ServiceControllerStatus.Running)
                {
                    service.Start();
                }
            }
            else
            {
                if (service.Status == ServiceControllerStatus.StartPending)
                {
                    try
                    {
                        service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(8));
                    }
                    catch (System.ServiceProcess.TimeoutException)
                    {
                        service.Refresh();
                    }
                }

                if (service.Status != ServiceControllerStatus.Stopped &&
                    service.Status != ServiceControllerStatus.StopPending)
                {
                    try
                    {
                        service.Stop(false);
                    }
                    catch (InvalidOperationException ex) when (IsServiceNotActiveException(ex))
                    {
                        // Already stopped between Refresh() and Stop().
                    }
                }
            }

            service.WaitForStatus(target, TimeSpan.FromSeconds(15));
            service.Refresh();
            if (service.Status != target)
            {
                throw new InvalidOperationException($"CarbonVPN Guard service did not reach state {target} (actual: {service.Status}).");
            }
        }

        if (!run && !WaitForServiceHostExit(TimeSpan.FromSeconds(10)))
        {
            throw new System.TimeoutException("CarbonVPN Guard service host process did not exit in time.");
        }
    }

    private static bool IsServiceMissingException(Exception ex) =>
        ex.InnerException is Win32Exception w32 && w32.NativeErrorCode == ErrorServiceDoesNotExist;

    private static bool IsServiceNotActiveException(Exception ex) =>
        ex.InnerException is Win32Exception w32 && w32.NativeErrorCode == ErrorServiceNotActive;

    private static bool WaitForServiceHostExit(TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        int selfPid = Environment.ProcessId;
        while (true)
        {
            bool anyAlive = false;
            foreach (var process in Process.GetProcessesByName("CarbonVPN.Guard"))
            {
                using (process)
                {
                    try
                    {
                        if (process.Id == selfPid || process.SessionId != 0 || process.HasExited) continue;
                        anyAlive = true;
                        int remaining = (int)Math.Max(1, Math.Min(500, deadline - Environment.TickCount64));
                        process.WaitForExit(remaining);
                    }
                    catch
                    {
                        // Process exited or became inaccessible during shutdown.
                    }
                }
            }

            if (!anyAlive)
            {
                return true;
            }

            if (Environment.TickCount64 >= deadline)
            {
                return false;
            }

            Thread.Sleep(100);
        }
    }

    private static bool DeleteServiceAndVerifyRemoved()
    {
        try
        {
            Configure("delete", GuardProtocol.Service);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorServiceDoesNotExist)
        {
            return false;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorServiceMarkedForDelete)
        {
            // Already marked for deletion; wait briefly for SCM cleanup.
        }

        long deadline = Environment.TickCount64 + 6000;
        while (ServiceKeyExists() && Environment.TickCount64 < deadline)
        {
            Thread.Sleep(150);
        }

        return true;
    }

    private static void TryCleanupWorkDir(bool removeDirectory)
    {
        TryDeleteConfigArtifacts(GuardProtocol.CoreWorkRoot);
        if (removeDirectory)
        {
            TryDeleteDirectory(GuardProtocol.CoreWorkRoot);
            TryDeleteDirectory(GuardProtocol.PortableWorkRoot);
        }
    }

    private static bool TrustedWorkPath(string directory)
    {
        string root = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0) return false;
        foreach (var path in new[] { Path.Combine(root, "CarbonVPN"), directory })
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0 ||
                !CorePipeSecurity.IsProtectedDirectorySecurityTrusted(new DirectoryInfo(path).GetAccessControl(), out _))
                return false;
        }
        return true;
    }

    private static void TryDeleteConfigArtifacts(string directory)
    {
        try
        {
            if (!TrustedWorkPath(directory)) return;
            string configPath = Path.Combine(directory, "config.yaml");
            if (File.Exists(configPath)) File.Delete(configPath);
            foreach (string tmp in Directory.GetFiles(directory, "config.yaml.tmp.*"))
            {
                try { File.Delete(tmp); } catch { }
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static void TryDeleteDirectory(string directory)
    {
        try
        {
            if (TrustedWorkPath(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private sealed class WindowsGuardMaintenanceOps : IGuardMaintenanceOps
    {
        public bool ServiceKeyExists() => Program.ServiceKeyExists();
        public bool IsRegisteredWithTrustedImage() => Program.Registered();
        public void EnsureProtectedWorkDir() => CorePipeSecurity.EnsureProtectedDirectory(GuardProtocol.CoreWorkRoot, enforceSystemAcl: true);
        public void ConfigureService(params string[] args) => Program.Configure(args);
        public void DisableFailureRecovery() => Program.Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "");
        public void RestoreFailureRecovery() => Program.Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "restart/2500/restart/5000/restart/15000");
        public void StartServiceAndVerifyRunning() => Program.ChangeRunning(true);
        public void StopServiceAndVerifyExited() => Program.ChangeRunning(false);
        public bool DeleteServiceIfPresent() => Program.DeleteServiceAndVerifyRemoved();
        public bool IsGuardRequested() => Program.GuardRequested();
        public void WriteWfpGuardState(bool enabled) => Program.WriteWfpGuardState(enabled);
        public void TryCleanupWorkDir(bool removeDirectory) => Program.TryCleanupWorkDir(removeDirectory);

        public bool IsWfpBaselineInstalled()
        {
            using var wfp = new FilteringEngine(false);
            return wfp.Installed();
        }

        public void SetWfpBaseline(bool enabled)
        {
            using var wfp = new FilteringEngine(false);
            wfp.SetBaseline(enabled);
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
                }, singleParent: true);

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
