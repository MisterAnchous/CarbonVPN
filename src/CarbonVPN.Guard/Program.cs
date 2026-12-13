using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using CarbonVPN.Protection;
using Microsoft.Win32;

namespace CarbonVPN.Guard;

internal static class Program
{
    private static readonly string Image = "\"" + GuardProtocol.Agent + "\" --service";
    private const string RegistryKey = @"SYSTEM\CurrentControlSet\Services\" + GuardProtocol.Service;

    private static int Main(string[] args)
    {
        if (args.Length != 1) return 87;
        try
        {
            using var user = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator)) return 740;
            bool emergency = args[0] == "--unlock";
            if (!emergency && (!GuardProtocol.MatchesPath(Environment.ProcessPath, GuardProtocol.Agent) ||
                !TrustedInstall())) return 5;
            if (args[0] == "--service")
            {
                if (!user.IsSystem || Environment.UserInteractive) return 5;
                ServiceBase.Run(new GuardService());
                return 0;
            }

            using var mutex = new Mutex(false, @"Global\CarbonVPN.Guard.Maintenance.v1");
            bool acquired;
            try { acquired = mutex.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) return 170;
            try
            {
                switch (args[0])
                {
                    case "--enable": Enable(); break;
                    case "--unlock": Disable(); break;
                    case "--prepare-update": if (Registered()) ChangeRunning(false); break;
                    case "--resume": if (Registered()) ChangeRunning(true); break;
                    default: return 87;
                }
                return 0;
            }
            finally { mutex.ReleaseMutex(); }
        }
        catch (Win32Exception ex) { return ex.NativeErrorCode == 0 ? 1 : ex.NativeErrorCode; }
        catch { return 1; }
    }

    private static bool TrustedInstall()
    {
        foreach (var path in new[] { GuardProtocol.Root, Path.GetDirectoryName(GuardProtocol.Agent)!,
            Path.GetDirectoryName(GuardProtocol.Core)!, GuardProtocol.Core, GuardProtocol.Client, GuardProtocol.Agent })
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return false;
        return true;
    }

    private static bool Registered()
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryKey);
        if (key == null) return false;
        if (!Image.Equals(key.GetValue("ImagePath") as string, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException();
        return true;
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
        if (service.Status == target) return;
        if (run) service.Start();
        else if (service.Status != ServiceControllerStatus.StopPending) service.Stop(false);
        service.WaitForStatus(target, TimeSpan.FromSeconds(12));
    }

    private static void Enable()
    {
        using var wfp = new FilteringEngine(false);
        bool original = wfp.Installed();
        bool created = !Registered();
        if (created)
            Configure("create", GuardProtocol.Service, "binPath=", Image, "start=", "auto",
                "depend=", "BFE", "DisplayName=", "CarbonVPN Guard");
        try
        {
            Configure("failure", GuardProtocol.Service, "reset=", "86400", "actions=", "restart/2500/restart/5000/restart/15000");
            wfp.SetBaseline(true);
            ChangeRunning(true);
        }
        catch
        {
            // A first activation that failed must not strand the user offline.
            // Never undo a pre-existing, deliberately enabled protection.
            if (!original)
            {
                ChangeRunning(false);
                wfp.SetBaseline(false);
                if (created) Configure("delete", GuardProtocol.Service);
            }
            throw;
        }
    }

    private static void Disable()
    {
        bool registered = Registered();
        if (registered) ChangeRunning(false);
        using var wfp = new FilteringEngine(false);
        wfp.SetBaseline(false);
        if (registered) Configure("delete", GuardProtocol.Service);
    }
}
