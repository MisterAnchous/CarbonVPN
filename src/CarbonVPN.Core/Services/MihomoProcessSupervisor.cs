using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Supervises CarbonVPN's own mihomo.exe process either directly inside a Win32 Job Object
/// (self-test, probe, elevated portable) or via the privileged CarbonVPN Windows Service /
/// portable core helper over an authenticated Named Pipe.
/// </summary>
public sealed class MihomoProcessSupervisor : IDisposable
{
    private const uint JobObjectLimitKillOnJobClose = 0x00002000;
    private const int JobObjectExtendedLimitInformationClass = 9;

    private readonly object _gate = new();
    private readonly List<string> _recentOutput = [];
    private Process? _process;
    private IntPtr _jobHandle = IntPtr.Zero;
    private MihomoApiClient? _apiClient;
    private string? _activeWorkDir;
    private string? _activeConfigPath;
    private bool _remoteRunning;
    private int? _remoteCorePid;
    private string? _remotePipeName;
    private Func<NamedPipeClientStream, bool>? _remoteVerifier;
    private int _remoteApiPort;
    private string? _remoteApiSecret;
    private PortableCoreHelperSession? _portableHelper;
    private CancellationTokenSource? _remoteMonitorCts;
    private Task? _remoteMonitorTask;
    private volatile bool _intentionalStop;
    private volatile bool _startupCompleted;
    private bool _disposed;

    public event Action<int, string>? UnexpectedExit;

    public bool IsRunning
    {
        get
        {
            lock (_gate)
            {
                return (_process is not null && !_process.HasExited) || _remoteRunning;
            }
        }
    }

    public bool IsServiceManaged
    {
        get
        {
            lock (_gate)
            {
                return _remoteRunning && _remotePipeName is not null;
            }
        }
    }

    public int? ProcessId
    {
        get
        {
            lock (_gate)
            {
                if (_process is { HasExited: false } p)
                {
                    return p.Id;
                }

                return _remoteRunning ? _remoteCorePid : null;
            }
        }
    }

    public MihomoApiClient? ApiClient
    {
        get
        {
            lock (_gate)
            {
                return _apiClient;
            }
        }
    }

    public async Task StartAsync(
        string yaml,
        string workDir,
        string mihomoPath,
        int apiPort,
        string apiSecret,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (!File.Exists(mihomoPath))
        {
            throw new FileNotFoundException($"Mihomo executable not found at '{mihomoPath}'.", mihomoPath);
        }

        await StopAsync().ConfigureAwait(false);

        Directory.CreateDirectory(workDir);
        string configPath = Path.Combine(workDir, "config.yaml");
        WriteConfigAtomic(configPath, yaml);

        IntPtr job = CreateKillOnCloseJob();
        Process? proc = null;
        MihomoApiClient? api = null;
        bool resourcesPublished = false;

        try
        {
            lock (_recentOutput)
            {
                _recentOutput.Clear();
            }

            ProcessStartInfo psi = new()
            {
                FileName = mihomoPath,
                Arguments = $"-d \"{workDir}\" -f \"{configPath}\"",
                WorkingDirectory = workDir,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            _intentionalStop = false;
            _startupCompleted = false;

            proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (_, e) => CaptureLine(e.Data);
            proc.ErrorDataReceived += (_, e) => CaptureLine(e.Data);
            proc.Exited += (_, _) => HandleProcessExited(proc);

            if (!proc.Start())
            {
                throw new InvalidOperationException("Failed to start mihomo.exe process.");
            }

            if (job != IntPtr.Zero && !AssignProcessToJobObject(job, proc.Handle))
            {
                int err = Marshal.GetLastWin32Error();
                throw new Win32Exception(err, $"Failed to assign mihomo.exe (PID {proc.Id}) to Job Object.");
            }

            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();

            api = new MihomoApiClient(apiPort, apiSecret);

            lock (_gate)
            {
                _jobHandle = job;
                _process = proc;
                _apiClient = api;
                _activeWorkDir = workDir;
                _activeConfigPath = configPath;
                resourcesPublished = true;
            }

            await WaitForApiReadyAsync(proc, api, ct).ConfigureAwait(false);
            _startupCompleted = true;
        }
        catch
        {
            if (resourcesPublished)
            {
                await StopAsync().ConfigureAwait(false);
            }
            else
            {
                if (proc is not null)
                {
                    try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                    proc.Dispose();
                }
                api?.Dispose();
                CloseHandle(job);
            }

            throw;
        }
    }

    internal Task StartViaServiceAsync(
        string yaml,
        int apiPort,
        string apiSecret,
        string? pipeName = null,
        Func<NamedPipeClientStream, bool>? verifyServer = null,
        CancellationToken ct = default) =>
        StartRemoteInternalAsync(
            yaml,
            apiPort,
            apiSecret,
            pipeName ?? GuardProtocol.CorePipe,
            verifyServer ?? CoreServiceClient.VerifySystemServicePipe,
            portableHelper: null,
            ct);

    internal async Task StartViaPortableHelperAsync(
        string yaml,
        string guardExePath,
        int apiPort,
        string apiSecret,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await StopAsync().ConfigureAwait(false);

        PortableCoreHelperSession helper = await CoreServiceClient
            .LaunchPortableHelperAsync(guardExePath, ct)
            .ConfigureAwait(false);

        try
        {
            await StartRemoteInternalAsync(
                yaml,
                apiPort,
                apiSecret,
                helper.PipeName,
                helper.VerifyPipeServer,
                portableHelper: helper,
                ct).ConfigureAwait(false);
        }
        catch
        {
            helper.Dispose();
            throw;
        }
    }

    private async Task StartRemoteInternalAsync(
        string yaml,
        int apiPort,
        string apiSecret,
        string pipeName,
        Func<NamedPipeClientStream, bool> verifyServer,
        PortableCoreHelperSession? portableHelper,
        CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (portableHelper is null)
        {
            await StopAsync().ConfigureAwait(false);
        }

        MihomoApiClient? api = null;
        bool resourcesPublished = false;

        try
        {
            _intentionalStop = false;
            _startupCompleted = false;

            CoreIpcResponse startResp = await CoreServiceClient
                .StartCoreAsync(yaml, apiPort, apiSecret, pipeName, verifyServer, ct)
                .ConfigureAwait(false);

            if (!startResp.Ok || !startResp.CoreRunning || startResp.CorePid <= 0 ||
                string.IsNullOrWhiteSpace(startResp.ConfigPath))
            {
                throw new InvalidOperationException(
                    startResp.ErrorMessage ?? AppLocalization.T("core.supervisor.startFailed"));
            }

            api = new MihomoApiClient(apiPort, apiSecret);

            lock (_gate)
            {
                _apiClient = api;
                _activeConfigPath = startResp.ConfigPath;
                _activeWorkDir = Path.GetDirectoryName(startResp.ConfigPath);
                _remoteRunning = true;
                _remoteCorePid = startResp.CorePid;
                _remotePipeName = pipeName;
                _remoteVerifier = verifyServer;
                _remoteApiPort = apiPort;
                _remoteApiSecret = apiSecret;
                _portableHelper = portableHelper;
                resourcesPublished = true;
            }

            await WaitForRemoteApiReadyAsync(api, pipeName, verifyServer, ct).ConfigureAwait(false);
            _startupCompleted = true;
            StartRemoteMonitor(pipeName, verifyServer, startResp.CorePid);
        }
        catch
        {
            if (resourcesPublished)
            {
                await StopAsync().ConfigureAwait(false);
            }
            else
            {
                api?.Dispose();
            }

            throw;
        }
    }

    public async Task StopAsync()
    {
        Process? proc;
        MihomoApiClient? api;
        IntPtr job;
        string? localConfigPath;
        string? remotePipe;
        Func<NamedPipeClientStream, bool>? remoteVerifier;
        PortableCoreHelperSession? portableHelper;
        CancellationTokenSource? monitorCts;
        Task? monitorTask;

        lock (_gate)
        {
            _intentionalStop = true;
            _startupCompleted = false;
            proc = _process;
            api = _apiClient;
            job = _jobHandle;
            localConfigPath = _remotePipeName is null ? _activeConfigPath : null;
            remotePipe = _remotePipeName;
            remoteVerifier = _remoteVerifier;
            portableHelper = _portableHelper;
            monitorCts = _remoteMonitorCts;
            monitorTask = _remoteMonitorTask;

            _process = null;
            _apiClient = null;
            _jobHandle = IntPtr.Zero;
            _activeWorkDir = null;
            _activeConfigPath = null;
            _remoteRunning = false;
            _remoteCorePid = null;
            _remotePipeName = null;
            _remoteVerifier = null;
            _remoteApiPort = 0;
            _remoteApiSecret = null;
            _portableHelper = null;
            _remoteMonitorCts = null;
            _remoteMonitorTask = null;
        }

        if (monitorCts is not null)
        {
            try { monitorCts.Cancel(); } catch { }
            if (monitorTask is not null)
            {
                try { await monitorTask.ConfigureAwait(false); } catch { }
            }
            monitorCts.Dispose();
        }

        api?.Dispose();

        if (!string.IsNullOrWhiteSpace(remotePipe) && remoteVerifier is not null)
        {
            try
            {
                using CancellationTokenSource stopCts = new(TimeSpan.FromSeconds(4));
                await CoreServiceClient.StopCoreAsync(remotePipe, remoteVerifier, stopCts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Best effort stop via service/helper pipe.
            }
        }

        portableHelper?.Dispose();

        if (proc is not null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
                    await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
                }
            }
            catch
            {
                // Best effort stop of our own child process.
            }
            finally
            {
                proc.Dispose();
            }
        }

        if (job != IntPtr.Zero)
        {
            CloseHandle(job);
        }

        if (!string.IsNullOrWhiteSpace(localConfigPath))
        {
            try
            {
                if (File.Exists(localConfigPath))
                {
                    File.Delete(localConfigPath);
                }
            }
            catch
            {
                // Best-effort cleanup of local runtime config containing ephemeral credentials.
            }
        }
    }

    public async Task SwitchSelectorAsync(string group, string target, CancellationToken ct = default)
    {
        MihomoApiClient? api = ApiClient;
        if (api is null || !IsRunning)
        {
            throw new InvalidOperationException("Mihomo core is not running.");
        }

        await api.SelectProxyAsync(group, target, ct).ConfigureAwait(false);
    }

    public Task HotReloadAsync(string yaml, CancellationToken ct = default) =>
        HotReloadAsync(yaml, force: false, ct);

    public async Task HotReloadAsync(string yaml, bool force, CancellationToken ct = default)
    {
        MihomoApiClient? api;
        string? configPath;
        string? workDir;
        string? remotePipe;
        Func<NamedPipeClientStream, bool>? remoteVerifier;
        int remoteApiPort;
        string? remoteApiSecret;

        lock (_gate)
        {
            api = _apiClient;
            configPath = _activeConfigPath;
            workDir = _activeWorkDir;
            remotePipe = _remotePipeName;
            remoteVerifier = _remoteVerifier;
            remoteApiPort = _remoteApiPort;
            remoteApiSecret = _remoteApiSecret;
        }

        if (api is null || string.IsNullOrWhiteSpace(configPath) || !IsRunning)
        {
            throw new InvalidOperationException("Mihomo core is not running.");
        }

        if (!string.IsNullOrWhiteSpace(remotePipe) && remoteVerifier is not null && !string.IsNullOrWhiteSpace(remoteApiSecret))
        {
            CoreIpcResponse writeResp = await CoreServiceClient
                .WriteConfigAsync(yaml, remoteApiPort, remoteApiSecret, remotePipe, remoteVerifier, ct)
                .ConfigureAwait(false);
            if (!writeResp.Ok)
            {
                throw new InvalidOperationException(
                    writeResp.ErrorMessage ?? AppLocalization.T("core.supervisor.reloadFailed"));
            }

            string targetPath = string.IsNullOrWhiteSpace(writeResp.ConfigPath) ? configPath : writeResp.ConfigPath;
            lock (_gate)
            {
                if (_remotePipeName == remotePipe)
                {
                    _activeConfigPath = targetPath;
                }
            }

            await api.PutConfigsAsync(targetPath, force: force, ct).ConfigureAwait(false);
            return;
        }

        if (string.IsNullOrWhiteSpace(workDir))
        {
            throw new InvalidOperationException("Mihomo core is not running.");
        }

        WriteConfigAtomic(configPath, yaml);
        await api.PutConfigsAsync(configPath, force: force, ct).ConfigureAwait(false);
    }

    private async Task WaitForApiReadyAsync(Process proc, MihomoApiClient api, CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        TimeSpan timeout = TimeSpan.FromSeconds(12);

        while (sw.Elapsed < timeout)
        {
            ct.ThrowIfCancellationRequested();

            if (proc.HasExited)
            {
                string log = GetRecentLogs();
                throw new InvalidOperationException(
                    $"Mihomo exited prematurely with code {proc.ExitCode}. Output: {log}");
            }

            try
            {
                string? version = await api.GetVersionAsync(ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(version))
                {
                    return;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // API not ready yet; retry briefly.
            }

            await Task.Delay(150, ct).ConfigureAwait(false);
        }

        string recent = GetRecentLogs();
        throw new TimeoutException($"Timed out waiting for Mihomo API to become ready. Output: {recent}");
    }

    private static async Task WaitForRemoteApiReadyAsync(
        MihomoApiClient api,
        string pipeName,
        Func<NamedPipeClientStream, bool> verifyServer,
        CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        TimeSpan timeout = TimeSpan.FromSeconds(12);
        int iteration = 0;

        while (sw.Elapsed < timeout)
        {
            ct.ThrowIfCancellationRequested();

            try
            {
                string? version = await api.GetVersionAsync(ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(version))
                {
                    return;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // API not ready yet; check if core exited in service every 3 iterations.
            }

            if (++iteration % 3 == 0)
            {
                try
                {
                    CoreIpcResponse status = await CoreServiceClient
                        .SendAsync(pipeName, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage), verifyServer, ct)
                        .ConfigureAwait(false);
                    if (status.Ok && (!status.CoreRunning || !status.OwnedByCaller))
                    {
                        throw new InvalidOperationException(
                            $"Mihomo exited prematurely with code {status.LastExitCode ?? -1}. Output: {status.RecentLogs ?? string.Empty}");
                    }
                }
                catch (InvalidOperationException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Transient IPC check error; retry until timeout.
                }
            }

            await Task.Delay(150, ct).ConfigureAwait(false);
        }

        string recent = string.Empty;
        try
        {
            CoreIpcResponse lastStatus = await CoreServiceClient
                .SendAsync(pipeName, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage), verifyServer, CancellationToken.None)
                .ConfigureAwait(false);
            recent = lastStatus.RecentLogs ?? string.Empty;
        }
        catch
        {
            // Ignore diagnostic fetch failure.
        }

        throw new TimeoutException($"Timed out waiting for Mihomo API to become ready in service mode. Output: {recent}");
    }

    private void StartRemoteMonitor(string pipeName, Func<NamedPipeClientStream, bool> verifyServer, int expectedCorePid)
    {
        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;

        Task monitor = Task.Run(async () =>
        {
            int consecutiveErrors = 0;
            try
            {
                while (!token.IsCancellationRequested)
                {
                    await Task.Delay(1500, token).ConfigureAwait(false);
                    if (_intentionalStop || _disposed)
                    {
                        return;
                    }

                    try
                    {
                        CoreIpcResponse status = await CoreServiceClient
                            .SendAsync(pipeName, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage), verifyServer, token)
                            .ConfigureAwait(false);
                        consecutiveErrors = 0;

                        if (!status.Ok || !status.CoreRunning || !status.OwnedByCaller || status.CorePid != expectedCorePid)
                        {
                            HandleRemoteCoreExited(pipeName, expectedCorePid, status.LastExitCode ?? -1, status.RecentLogs ?? string.Empty);
                            return;
                        }
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        return;
                    }
                    catch
                    {
                        if (++consecutiveErrors >= 3)
                        {
                            HandleRemoteCoreExited(pipeName, expectedCorePid, -1, AppLocalization.T("core.supervisor.connectionLost"));
                            return;
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Normal shutdown.
            }
        });

        lock (_gate)
        {
            if (_remotePipeName == pipeName && _remoteCorePid == expectedCorePid && !_intentionalStop && !_disposed)
            {
                _remoteMonitorCts = cts;
                _remoteMonitorTask = monitor;
                return;
            }
        }

        cts.Cancel();
        cts.Dispose();
    }

    private void HandleRemoteCoreExited(string pipeName, int expectedCorePid, int exitCode, string recentLog)
    {
        if (!_startupCompleted || _intentionalStop || _disposed)
        {
            return;
        }

        MihomoApiClient? api;
        PortableCoreHelperSession? helper;
        lock (_gate)
        {
            if (!_remoteRunning || _remotePipeName != pipeName || _remoteCorePid != expectedCorePid)
            {
                return;
            }

            _remoteRunning = false;
            _remoteCorePid = null;
            _remotePipeName = null;
            _remoteVerifier = null;
            _remoteApiPort = 0;
            _remoteApiSecret = null;
            _activeConfigPath = null;
            _activeWorkDir = null;
            api = _apiClient;
            _apiClient = null;
            helper = _portableHelper;
            _portableHelper = null;
        }

        api?.Dispose();
        helper?.Dispose();
        UnexpectedExit?.Invoke(exitCode, recentLog);
    }

    private void HandleProcessExited(Process exitedProc)
    {
        if (!_startupCompleted || _intentionalStop || _disposed)
        {
            return;
        }

        lock (_gate)
        {
            if (!ReferenceEquals(_process, exitedProc))
            {
                return;
            }
        }

        int exitCode = -1;
        try
        {
            exitCode = exitedProc.ExitCode;
        }
        catch
        {
            // Ignore exit code read race.
        }

        UnexpectedExit?.Invoke(exitCode, GetRecentLogs());
    }

    private void CaptureLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        lock (_recentOutput)
        {
            _recentOutput.Add(line);
            if (_recentOutput.Count > 50)
            {
                _recentOutput.RemoveAt(0);
            }
        }
    }

    private string GetRecentLogs()
    {
        lock (_recentOutput)
        {
            return string.Join(Environment.NewLine, _recentOutput);
        }
    }

    private static void WriteConfigAtomic(string configPath, string yaml)
    {
        string dir = Path.GetDirectoryName(configPath)!;
        Directory.CreateDirectory(dir);
        string tempPath = Path.Combine(dir, $"config.yaml.tmp.{Guid.NewGuid():N}");
        File.WriteAllText(tempPath, yaml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, configPath, overwrite: true);
    }

    private static IntPtr CreateKillOnCloseJob()
    {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create Win32 Job Object.");
        }

        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info = new()
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JobObjectLimitKillOnJobClose
            }
        };

        int size = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(size);
        try
        {
            Marshal.StructureToPtr(info, ptr, fDeleteOld: false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformationClass, ptr, (uint)size))
            {
                int err = Marshal.GetLastWin32Error();
                CloseHandle(job);
                throw new Win32Exception(err, "Failed to configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            StopAsync().GetAwaiter().GetResult();
        }
        catch
        {
            // Ignore errors during Dispose.
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int jobObjectInfoClass,
        IntPtr lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public nuint MinimumWorkingSetSize;
        public nuint MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public nuint ProcessMemoryLimit;
        public nuint JobMemoryLimit;
        public nuint PeakProcessMemoryUsed;
        public nuint PeakJobMemoryUsed;
    }
}
