using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using CarbonVPN.Core.Localization;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CarbonVPN.Protection;

public sealed class CoreElevationRequiredException : InvalidOperationException
{
    public CoreElevationRequiredException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}

internal sealed class PortableCoreHelperSession : IDisposable
{
    private readonly Process _process;
    private bool _disposed;

    internal string PipeName { get; }
    internal int HelperProcessId { get; }

    internal PortableCoreHelperSession(Process process, string pipeName)
    {
        _process = process;
        PipeName = pipeName;
        HelperProcessId = process.Id;
    }

    internal bool VerifyPipeServer(NamedPipeClientStream pipe) =>
        CoreServiceClient.TryGetPipeServerPid(pipe, out uint serverPid) &&
        serverPid == (uint)HelperProcessId;

    internal bool HasExited
    {
        get
        {
            try { return _process.HasExited; }
            catch { return true; }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            if (!_process.HasExited)
            {
                _process.WaitForExit(2000);
            }
        }
        catch
        {
            // Helper exits on StopCore or parent termination; non-admin cannot force-kill elevated child.
        }
        finally
        {
            _process.Dispose();
        }
    }
}

/// <summary>
/// Client for the privileged CarbonVPN Windows Service (CarbonVPN.Core.v1)
/// and the on-demand portable helper fallback (--core-helper).
/// Works under standard (non-admin) user accounts without UAC in Program Files installs.
/// </summary>
internal static class CoreServiceClient
{
    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ScStatusProcessInfo = 0;
    private const uint ServiceRunning = 0x00000004;
    private const uint ErrorInsufficientBuffer = 122;

    private static readonly SecurityIdentifier LocalSystemSid = new(WellKnownSidType.LocalSystemSid, null);

    internal static bool IsInstalledInProgramFiles(string? processPath = null)
    {
        string? current = processPath ?? Environment.ProcessPath;
        return GuardProtocol.MatchesPath(current, GuardProtocol.Client) && File.Exists(GuardProtocol.Agent);
    }

    internal static bool IsServiceRegistered()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(GuardProtocol.ServiceRegistrySubKey);
            if (key is null) return false;
            string? imagePath = key.GetValue("ImagePath") as string;
            return GuardProtocol.ServiceImagePath.Equals(imagePath, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    internal static bool IsServiceRunning() => TryQueryTrustedServiceProcessId(out _);

    internal static bool IsServiceModeAvailable(string? processPath = null) =>
        IsInstalledInProgramFiles(processPath) && IsServiceRunning();

    internal static string? ResolvePortableGuardExe(string? appBaseDir = null)
    {
        string baseDir = string.IsNullOrWhiteSpace(appBaseDir) ? AppContext.BaseDirectory : appBaseDir;
        string candidate = Path.Combine(baseDir, "guard", "CarbonVPN.Guard.exe");
        return File.Exists(candidate) ? Path.GetFullPath(candidate) : null;
    }

    internal static async Task InstallServiceWithElevationAsync(CancellationToken ct = default)
    {
        if (!IsInstalledInProgramFiles())
        {
            throw new InvalidOperationException(
                AppLocalization.T("core.service.installProgramFiles"));
        }

        try
        {
            using Process process = Process.Start(new ProcessStartInfo(GuardProtocol.Agent, "--install-service")
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Path.GetDirectoryName(GuardProtocol.Agent)!,
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException(AppLocalization.T("core.service.installerLaunchFailed"));

            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            if (process.ExitCode != 0)
            {
                throw new InvalidOperationException(
                    AppLocalization.F("core.service.startFailedCode", process.ExitCode));
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new CoreElevationRequiredException(
                AppLocalization.T("core.service.uacCancelled"), ex);
        }

        // Wait briefly for the Named Pipe to become reachable after service start.
        long deadline = Environment.TickCount64 + 6000;
        while (Environment.TickCount64 < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (IsServiceRunning())
            {
                try
                {
                    CoreIpcResponse status = await GetStatusAsync(ct).ConfigureAwait(false);
                    if (status.Ok) return;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Pipe still warming up.
                }
            }

            await Task.Delay(150, ct).ConfigureAwait(false);
        }

        throw new InvalidOperationException(AppLocalization.T("core.service.noIpcReply"));
    }

    internal static async Task<PortableCoreHelperSession> LaunchPortableHelperAsync(
        string guardExePath,
        CancellationToken ct = default)
    {
        if (!File.Exists(guardExePath))
        {
            throw new FileNotFoundException(AppLocalization.T("core.service.guardMissing"), guardExePath);
        }

        string pipeName = GuardProtocol.HelperPipePrefix + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        string args = $"--core-helper {Environment.ProcessId} {pipeName}";

        Process proc;
        try
        {
            proc = Process.Start(new ProcessStartInfo(guardExePath, args)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Path.GetDirectoryName(guardExePath)!,
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException(AppLocalization.T("core.service.helperLaunchFailed"));
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new CoreElevationRequiredException(AppLocalization.T("core.service.tunUacCancelled"), ex);
        }

        PortableCoreHelperSession session = new(proc, pipeName);
        try
        {
            long deadline = Environment.TickCount64 + 10_000;
            while (Environment.TickCount64 < deadline)
            {
                ct.ThrowIfCancellationRequested();
                if (session.HasExited)
                {
                    int code = -1;
                    try { code = proc.ExitCode; } catch { }
                    throw new InvalidOperationException(AppLocalization.F("core.service.helperExitedEarly", code));
                }

                try
                {
                    CoreIpcResponse resp = await SendAsync(
                        pipeName,
                        new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage),
                        session.VerifyPipeServer,
                        ct).ConfigureAwait(false);
                    if (resp.Ok)
                    {
                        return session;
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Helper pipe not listening yet.
                }

                await Task.Delay(120, ct).ConfigureAwait(false);
            }

            throw new TimeoutException(AppLocalization.T("core.service.helperTimeout"));
        }
        catch
        {
            session.Dispose();
            throw;
        }
    }

    internal static Task<CoreIpcResponse> GetStatusAsync(CancellationToken ct = default) =>
        SendAsync(
            GuardProtocol.CorePipe,
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage),
            VerifySystemServicePipe,
            ct);

    internal static Task<CoreIpcResponse> StartCoreAsync(
        string yaml,
        int apiPort,
        string apiSecret,
        string? pipeName = null,
        Func<NamedPipeClientStream, bool>? verifyServer = null,
        CancellationToken ct = default) =>
        SendAsync(
            pipeName ?? GuardProtocol.CorePipe,
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.StartCore, yaml, apiPort, apiSecret, AppLocalization.CurrentLanguage),
            verifyServer ?? VerifySystemServicePipe,
            ct);

    internal static Task<CoreIpcResponse> WriteConfigAsync(
        string yaml,
        int apiPort,
        string apiSecret,
        string? pipeName = null,
        Func<NamedPipeClientStream, bool>? verifyServer = null,
        CancellationToken ct = default) =>
        SendAsync(
            pipeName ?? GuardProtocol.CorePipe,
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.WriteConfig, yaml, apiPort, apiSecret, AppLocalization.CurrentLanguage),
            verifyServer ?? VerifySystemServicePipe,
            ct);

    internal static Task<CoreIpcResponse> StopCoreAsync(
        string? pipeName = null,
        Func<NamedPipeClientStream, bool>? verifyServer = null,
        CancellationToken ct = default) =>
        SendAsync(
            pipeName ?? GuardProtocol.CorePipe,
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.StopCore, Language: AppLocalization.CurrentLanguage),
            verifyServer ?? VerifySystemServicePipe,
            ct);

    internal static async Task<CoreIpcResponse> SendAsync(
        string pipeName,
        CoreIpcRequest request,
        Func<NamedPipeClientStream, bool> verifyServer,
        CancellationToken ct = default)
    {
        using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));

        using NamedPipeClientStream pipe = new(
            ".",
            pipeName,
            PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification,
            HandleInheritability.None);

        await pipe.ConnectAsync(2000, timeout.Token).ConfigureAwait(false);
        if (!verifyServer(pipe))
        {
            throw new UnauthorizedAccessException(AppLocalization.T("core.service.verifyFailed"));
        }

        await CoreProtocol.WriteMessageAsync(pipe, request, CoreProtocol.MaxRequestBytes, timeout.Token).ConfigureAwait(false);
        return await CoreProtocol.ReadMessageAsync<CoreIpcResponse>(pipe, CoreProtocol.MaxResponseBytes, timeout.Token).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies that the connected Named Pipe belongs to the real LocalSystem CarbonVPNGuard Windows service.
    /// Works identically for standard (non-admin) users and administrators without needing OpenProcess on SYSTEM.
    /// </summary>
    internal static bool VerifySystemServicePipe(NamedPipeClientStream pipe)
    {
        try
        {
            // 1. Verify the Named Pipe object itself is owned by NT AUTHORITY\SYSTEM (cannot be forged by standard users).
            PipeSecurity sec = pipe.GetAccessControl();
            SecurityIdentifier? owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner is null || !owner.Equals(LocalSystemSid))
            {
                return false;
            }

            // ProcessIdToSessionId requires process query rights that a limited UI
            // lacks on LocalSystem. Query both identifiers on this same connected pipe.
            return TryGetPipeServerIdentity(pipe, out uint serverPid, out uint sessionId) &&
                   sessionId == 0 &&
                   TryQueryTrustedServiceProcessId(out uint expectedServicePid) &&
                   expectedServicePid == serverPid;
        }
        catch
        {
            return false;
        }
    }

    internal static bool TryGetPipeServerPid(NamedPipeClientStream pipe, out uint serverPid) =>
        GetNamedPipeServerProcessId(pipe.SafePipeHandle, out serverPid);

    internal static bool TryGetPipeServerIdentity(NamedPipeClientStream pipe, out uint serverPid, out uint sessionId)
    {
        sessionId = uint.MaxValue;
        return TryGetPipeServerPid(pipe, out serverPid) && serverPid != 0 &&
               GetNamedPipeServerSessionId(pipe.SafePipeHandle, out sessionId);
    }

    internal static bool TryQueryTrustedServiceProcessId(out uint servicePid)
    {
        servicePid = 0;
        IntPtr scm = OpenSCManager(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero) return false;
        try
        {
            IntPtr svc = OpenService(scm, GuardProtocol.Service, ServiceQueryStatus | ServiceQueryConfig);
            if (svc == IntPtr.Zero) return false;
            try
            {
                if (!QueryServiceStatusProcess(svc, out SERVICE_STATUS_PROCESS status) ||
                    status.dwCurrentState != ServiceRunning ||
                    status.dwProcessId == 0)
                {
                    return false;
                }

                string? binaryPath = QueryServiceBinaryPath(svc);
                if (!GuardProtocol.ServiceImagePath.Equals(binaryPath, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                servicePid = status.dwProcessId;
                return true;
            }
            finally
            {
                CloseServiceHandle(svc);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private static bool QueryServiceStatusProcess(IntPtr svc, out SERVICE_STATUS_PROCESS status)
    {
        status = default;
        int size = Marshal.SizeOf<SERVICE_STATUS_PROCESS>();
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!QueryServiceStatusEx(svc, ScStatusProcessInfo, buffer, (uint)size, out _))
            {
                return false;
            }

            status = Marshal.PtrToStructure<SERVICE_STATUS_PROCESS>(buffer);
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string? QueryServiceBinaryPath(IntPtr svc)
    {
        QueryServiceConfig(svc, IntPtr.Zero, 0, out uint needed);
        if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || needed == 0 || needed > 65536)
        {
            return null;
        }

        IntPtr buffer = Marshal.AllocHGlobal(checked((int)needed));
        try
        {
            if (!QueryServiceConfig(svc, buffer, needed, out _))
            {
                return null;
            }

            QUERY_SERVICE_CONFIG cfg = Marshal.PtrToStructure<QUERY_SERVICE_CONFIG>(buffer);
            return cfg.lpBinaryPathName;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerSessionId(SafePipeHandle pipe, out uint serverSessionId);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint dwAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hSCObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        IntPtr hService,
        int infoLevel,
        IntPtr lpBuffer,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(
        IntPtr hService,
        IntPtr lpServiceConfig,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS_PROCESS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
        public uint dwProcessId;
        public uint dwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct QUERY_SERVICE_CONFIG
    {
        public uint dwServiceType;
        public uint dwStartType;
        public uint dwErrorControl;
        public string? lpBinaryPathName;
        public string? lpLoadOrderGroup;
        public uint dwTagId;
        public string? lpDependencies;
        public string? lpServiceStartName;
        public string? lpDisplayName;
    }
}
