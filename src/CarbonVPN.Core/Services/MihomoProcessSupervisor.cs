using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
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
    private const uint ProcessAccessSynchronize = 0x00100000;

    internal static readonly TimeSpan DefaultRemoteFallbackPollInterval = TimeSpan.FromSeconds(30);
    internal static readonly TimeSpan DefaultRemoteErrorRetryInterval = TimeSpan.FromMilliseconds(1500);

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
    private int _remoteStatusPollCount;
    private volatile bool _intentionalStop;
    private volatile bool _stoppingRemote;
    private volatile bool _startupCompleted;
    private bool _disposed;

    internal TimeSpan RemoteFallbackPollInterval { get; set; } = DefaultRemoteFallbackPollInterval;
    internal TimeSpan RemoteErrorRetryInterval { get; set; } = DefaultRemoteErrorRetryInterval;
    internal bool ForceSkipProcessHandleWatchForTests { get; set; }
    internal int RemoteStatusPollCountForTests => Volatile.Read(ref _remoteStatusPollCount);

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
        CleanupLocalConfigFiles(workDir);
        using var runtimeConfig = OpenRuntimeConfig(configPath, yaml);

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
            _stoppingRemote = false;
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
                CleanupLocalConfigFiles(workDir, configPath);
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
            _stoppingRemote = false;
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
            StartRemoteMonitor(pipeName, verifyServer, startResp.CorePid, api);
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

    private readonly SemaphoreSlim _stopGate = new(1, 1);

    public async Task StopAsync()
    {
        await _stopGate.WaitAsync().ConfigureAwait(false);
        try { await StopOwnedProcessAsync().ConfigureAwait(false); }
        finally { _stopGate.Release(); }
    }

    private async Task StopOwnedProcessAsync()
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
            remotePipe = _remotePipeName;
            remoteVerifier = _remoteVerifier;
            if (remotePipe != null) _stoppingRemote = true;
            else _intentionalStop = true;
        }
        // Keep ownership, monitoring and the API until the service confirms a stop.
        if (remotePipe != null)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
                if (remoteVerifier == null) throw new InvalidOperationException();
                var reply = await CoreServiceClient.StopCoreAsync(remotePipe, remoteVerifier, timeout.Token).ConfigureAwait(false);
                if (!reply.Ok || reply.CoreRunning) throw new InvalidOperationException();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                lock (_gate) _stoppingRemote = false;
                if (!_disposed && IsRunning)
                    throw new InvalidOperationException(AppLocalization.T("controller.stopFailed"), ex);
            }
        }

        lock (_gate)
        {
            _intentionalStop = true;
            _stoppingRemote = false;
            _startupCompleted = false;
            proc = _process;
            api = _apiClient;
            job = _jobHandle;
            localConfigPath = _remotePipeName is null ? _activeConfigPath : null;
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
            BackgroundChecks.Cancel(monitorCts);
            if (monitorTask is not null)
            {
                try { await monitorTask.ConfigureAwait(false); }
                catch (OperationCanceledException) when (monitorCts.IsCancellationRequested) { }
                catch (Exception ex)
                {
                    System.Diagnostics.Trace.TraceWarning("Core monitor failed on shutdown ({0})", ex.GetType().Name);
                }
            }
            monitorCts.Dispose();
        }

        api?.Dispose();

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
            CleanupLocalConfigFiles(Path.GetDirectoryName(localConfigPath), localConfigPath);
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

        using var runtimeConfig = OpenRuntimeConfig(configPath, yaml);
        await api.PutConfigsAsync(configPath, force: force, ct).ConfigureAwait(false);
    }

    internal static string RequiredVersion { get; } = ReadBuildVersion();

    private static string ReadBuildVersion()
    {
        using var stream = typeof(MihomoProcessSupervisor).Assembly.GetManifestResourceStream("CarbonCore.upstream.json")
            ?? throw new InvalidDataException();
        using var doc = JsonDocument.Parse(stream);
        return doc.RootElement.GetProperty("version").GetString() ?? throw new InvalidDataException();
    }

    internal static async Task<bool> IsApiReadyAsync(MihomoApiClient api, CancellationToken ct)
    {
        string? version;
        bool? listenersReady;
        try { (version, listenersReady) = await api.ReadStartupAsync(ct).ConfigureAwait(false); }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or OperationCanceledException or IOException) { return false; }
        if (string.IsNullOrWhiteSpace(version)) return false;
        if (version != RequiredVersion)
            throw new InvalidDataException(AppLocalization.T("core.versionMismatch"));
        if (listenersReady == false) throw new SocketException((int)SocketError.AddressAlreadyInUse);
        return listenersReady == true;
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
                throw new InvalidOperationException(string.IsNullOrEmpty(log)
                    ? $"Mihomo exited prematurely with code {proc.ExitCode}."
                    : $"Mihomo exited prematurely with code {proc.ExitCode}. Output: {log}");
            }

            if (await IsApiReadyAsync(api, ct).ConfigureAwait(false)) return;

            await Task.Delay(150, ct).ConfigureAwait(false);
        }

        string recent = GetRecentLogs();
        throw new TimeoutException(string.IsNullOrEmpty(recent)
            ? "Timed out waiting for Mihomo API to become ready."
            : $"Timed out waiting for Mihomo API to become ready. Output: {recent}");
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

            if (await IsApiReadyAsync(api, ct).ConfigureAwait(false)) return;

            if (++iteration % 3 == 0)
            {
                try
                {
                    CoreIpcResponse status = await CoreServiceClient
                        .SendAsync(pipeName, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage), verifyServer, ct)
                        .ConfigureAwait(false);
                    if (status.Ok && (!status.CoreRunning || !status.OwnedByCaller))
                    {
                        string safeLogs = CoreErrorSanitizer.SanitizeCoreDiagnostic(status.RecentLogs, maxLength: 280);
                        throw new InvalidOperationException(string.IsNullOrEmpty(safeLogs)
                            ? $"Mihomo exited prematurely with code {status.LastExitCode ?? -1}."
                            : $"Mihomo exited prematurely with code {status.LastExitCode ?? -1}. Output: {safeLogs}");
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

        string safeRecent = CoreErrorSanitizer.SanitizeCoreDiagnostic(recent, maxLength: 280);
        throw new TimeoutException(string.IsNullOrEmpty(safeRecent)
            ? "Timed out waiting for Mihomo API to become ready in service mode."
            : $"Timed out waiting for Mihomo API to become ready in service mode. Output: {safeRecent}");
    }

    private void StartRemoteMonitor(
        string pipeName,
        Func<NamedPipeClientStream, bool> verifyServer,
        int expectedCorePid,
        MihomoApiClient api)
    {
        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;

        Task monitor = Task.Run(async () =>
        {
            int consecutiveErrors = 0;
            int rapidLogDisconnects = 0;
            bool allowPassiveLogWatch = true;

            // Strategy A: zero-wakeup kernel wait on the remote mihomo process handle when SYNCHRONIZE is permitted.
            IntPtr watchedProcessHandle = ForceSkipProcessHandleWatchForTests
                ? IntPtr.Zero
                : OpenProcess(ProcessAccessSynchronize, bInheritHandle: false, expectedCorePid);
            using var waitHandle = watchedProcessHandle != IntPtr.Zero
                ? new ProcessWaitHandle(watchedProcessHandle)
                : null;
            Task<bool>? processExitTask = waitHandle is not null
                ? WaitForKernelHandleAsync(waitHandle, token)
                : null;

            try
            {
                while (!token.IsCancellationRequested)
                {
                    TimeSpan waitDelay = consecutiveErrors > 0
                        ? RemoteErrorRetryInterval
                        : RemoteFallbackPollInterval;
                    if (waitDelay < TimeSpan.FromMilliseconds(50))
                    {
                        waitDelay = TimeSpan.FromMilliseconds(50);
                    }

                    bool wokenByExitSignal = false;
                    if (processExitTask is not null)
                    {
                        Task delayTask = Task.Delay(waitDelay, token);
                        Task completed = await Task.WhenAny(processExitTask, delayTask).ConfigureAwait(false);
                        if (ReferenceEquals(completed, processExitTask) && await processExitTask.ConfigureAwait(false))
                        {
                            wokenByExitSignal = true;
                        }
                    }
                    else if (allowPassiveLogWatch && consecutiveErrors == 0)
                    {
                        // Strategy B: non-elevated client cannot open LocalSystem mihomo with SYNCHRONIZE;
                        // hold a silent authenticated loopback /logs?level=silent stream (0 bytes/s idle,
                        // instant FIN/RST on core crash) capped by the low-frequency fallback IPC interval.
                        long startedAtMs = Environment.TickCount64;
                        using var sliceCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                        sliceCts.CancelAfter(waitDelay);
                        try
                        {
                            bool streamEnded = await api.WatchQuietLogStreamAsync(sliceCts.Token).ConfigureAwait(false);
                            if (!streamEnded)
                            {
                                // Endpoint returned non-200 (e.g. test stub without /logs); fall back to Strategy C.
                                allowPassiveLogWatch = false;
                                await Task.Delay(waitDelay, token).ConfigureAwait(false);
                            }
                            else
                            {
                                wokenByExitSignal = true;
                                if (Environment.TickCount64 - startedAtMs < 1000)
                                {
                                    rapidLogDisconnects++;
                                }
                                else
                                {
                                    rapidLogDisconnects = 0;
                                }
                            }
                        }
                        catch (OperationCanceledException) when (!token.IsCancellationRequested && sliceCts.IsCancellationRequested)
                        {
                            // Normal low-frequency fallback IPC check interval elapsed with core quiet and healthy.
                            rapidLogDisconnects = 0;
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            return;
                        }
                        catch
                        {
                            // TCP reset / socket closure: verify immediately via IPC.
                            wokenByExitSignal = true;
                            if (Environment.TickCount64 - startedAtMs < 1000)
                            {
                                rapidLogDisconnects++;
                            }
                        }
                    }
                    else
                    {
                        await Task.Delay(waitDelay, token).ConfigureAwait(false);
                    }

                    if (_intentionalStop || _disposed || token.IsCancellationRequested)
                    {
                        return;
                    }
                    if (_stoppingRemote)
                    {
                        await Task.Delay(TimeSpan.FromMilliseconds(100), token).ConfigureAwait(false);
                        continue;
                    }

                    try
                    {
                        Interlocked.Increment(ref _remoteStatusPollCount);
                        CoreIpcResponse status = await CoreServiceClient
                            .SendAsync(pipeName, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, Language: AppLocalization.CurrentLanguage), verifyServer, token)
                            .ConfigureAwait(false);
                        consecutiveErrors = 0;

                        if (!status.Ok || !status.CoreRunning || !status.OwnedByCaller || status.CorePid != expectedCorePid)
                        {
                            HandleRemoteCoreExited(pipeName, expectedCorePid, status.LastExitCode ?? -1, status.RecentLogs ?? string.Empty);
                            return;
                        }

                        if (wokenByExitSignal)
                        {
                            // Process handle exited or log stream reset during hot-reload while core is still alive;
                            // avoid hot-looping passive reconnects.
                            if (processExitTask is { IsCompleted: true })
                            {
                                processExitTask = null;
                            }

                            if (rapidLogDisconnects >= 3)
                            {
                                allowPassiveLogWatch = false;
                            }
                            else
                            {
                                await Task.Delay(TimeSpan.FromMilliseconds(500), token).ConfigureAwait(false);
                            }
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

    private static async Task<bool> WaitForKernelHandleAsync(WaitHandle handle, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle? reg = null;
        CancellationTokenRegistration ctr = default;
        try
        {
            reg = ThreadPool.RegisterWaitForSingleObject(
                handle,
                static (state, timedOut) => ((TaskCompletionSource<bool>)state!).TrySetResult(!timedOut),
                tcs,
                Timeout.Infinite,
                executeOnlyOnce: true);

            ctr = ct.Register(static state => ((TaskCompletionSource<bool>)state!).TrySetResult(false), tcs);
            return await tcs.Task.ConfigureAwait(false);
        }
        finally
        {
            ctr.Dispose();
            try { reg?.Unregister(null); } catch { }
        }
    }

    private sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(IntPtr nativeHandle)
        {
            SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(nativeHandle, ownsHandle: true);
        }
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
            if (_intentionalStop || !_remoteRunning || _remotePipeName != pipeName || _remoteCorePid != expectedCorePid)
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

        MihomoApiClient? api;
        IntPtr job;
        string? localConfigPath;
        string? localWorkDir;
        lock (_gate)
        {
            if (!ReferenceEquals(_process, exitedProc))
            {
                return;
            }

            _startupCompleted = false;
            _process = null;
            api = _apiClient;
            _apiClient = null;
            job = _jobHandle;
            _jobHandle = IntPtr.Zero;
            localConfigPath = _activeConfigPath;
            _activeConfigPath = null;
            localWorkDir = _activeWorkDir;
            _activeWorkDir = null;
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

        string recentLogs = GetRecentLogs();
        api?.Dispose();
        if (job != IntPtr.Zero)
        {
            CloseHandle(job);
        }

        // Remove runtime config containing ephemeral API secret and proxy credentials immediately on crash.
        CleanupLocalConfigFiles(localWorkDir, localConfigPath);

        // Dispose Process off the Exited callback thread so Dispose never blocks on itself.
        _ = Task.Run(() =>
        {
            try { exitedProc.Dispose(); } catch { }
        });

        UnexpectedExit?.Invoke(exitCode, recentLogs);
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

    internal string GetRecentLogs()
    {
        lock (_recentOutput)
        {
            return CoreErrorSanitizer.SanitizeCoreDiagnostic(string.Join(Environment.NewLine, _recentOutput), maxLength: 280);
        }
    }

    internal string GetRecentLogTail(int maxLines = 12)
    {
        lock (_recentOutput)
        {
            if (_recentOutput.Count == 0)
            {
                return string.Empty;
            }

            int start = Math.Max(0, _recentOutput.Count - Math.Max(1, maxLines));
            List<string> lines = new(_recentOutput.Count - start);
            for (int i = start; i < _recentOutput.Count; i++)
            {
                string safe = CoreErrorSanitizer.SanitizeCoreDiagnostic(_recentOutput[i], maxLength: 280);
                if (!string.IsNullOrEmpty(safe))
                {
                    lines.Add(safe);
                }
            }

            return string.Join('\n', lines);
        }
    }

    // The local core reads this file only on startup and authenticated reload.
    // Windows removes it even when the owner dies before the API can reply.
    internal static FileStream OpenRuntimeConfig(string configPath, string yaml)
    {
        FileStream? file = null;
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                file = new FileStream(configPath, FileMode.CreateNew, FileAccess.Write, FileShare.Read | FileShare.Delete,
                    4096, FileOptions.DeleteOnClose);
                break;
            }
            catch (Exception ex) when (attempt < 5 && (ex is IOException or UnauthorizedAccessException))
            {
                Thread.Sleep(25);
            }
        }
        try
        {
            using var writer = new StreamWriter(file, new UTF8Encoding(false), leaveOpen: true);
            writer.Write(yaml);
            return file;
        }
        catch
        {
            file.Dispose();
            throw;
        }
    }

    internal static void CleanupLocalConfigFiles(string? workDir, string? configPath = null)
    {
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            TryDeleteFile(configPath);
        }

        if (string.IsNullOrWhiteSpace(workDir) || !Directory.Exists(workDir))
        {
            return;
        }

        TryDeleteFile(Path.Combine(workDir, "config.yaml"));
        try
        {
            foreach (string tmp in Directory.GetFiles(workDir, "config.yaml.tmp.*"))
            {
                TryDeleteFile(tmp);
            }
        }
        catch
        {
            // Best-effort cleanup of temp runtime configs.
        }

        try
        {
            foreach (string dir in Directory.GetDirectories(workDir, "test-exit-*"))
            {
                try
                {
                    if (!File.Exists(Path.Combine(dir, "config.yaml")))
                    {
                        Directory.Delete(dir, recursive: true);
                    }
                }
                catch
                {
                    // Active isolated check or transient lock; skip safely.
                }
            }
        }
        catch
        {
            // Best-effort cleanup of orphaned test-exit directories.
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best-effort cleanup of runtime config containing ephemeral credentials.
        }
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
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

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
