using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Principal;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Manages the supervised mihomo core process, port allocation, System Proxy lifecycle,
/// Windows service / portable helper launch strategies, orphan cleanup, and preview simulation.
/// </summary>
internal sealed class CoreSessionService : IDisposable
{
    private readonly string _baseDataDir;
    private readonly string _runtimeDir;
    private readonly string _workDir;
    private readonly string _probeWorkDir;
    private readonly SystemProxyManager _systemProxy;
    private readonly MihomoProcessSupervisor _supervisor = new();

    internal volatile bool ReportsEnabled;
    private List<int> _activeProbePorts = [];
    private int _activeApiPort;
    private string? _activeApiSecret;
    private int _activeMixedPort;
    private bool _coreStartedWithVpnDns;
    private bool _runningPreferredHotspotInterfaceIsUp = true;
    private string? _activeConnectionMode;
    private DateTimeOffset? _connectedSinceUtc;
    private bool _suggestSystemProxyFallback;
    private ISystemProxyBackend? _systemProxyBackendOverride;
    private bool _previewSimulatedRunning;
    private long _sessionGeneration;
    private bool _disposed;

    public CoreSessionService(string baseDataDir, string? runtimeDir = null)
    {
        _baseDataDir = baseDataDir;
        _workDir = Path.Combine(_baseDataDir, "work");
        _probeWorkDir = Path.Combine(_baseDataDir, "probe_work");
        _runtimeDir = ResolveRuntimeDir(runtimeDir);
        _systemProxy = new SystemProxyManager(_baseDataDir);
        _supervisor.UnexpectedExit += OnSupervisorUnexpectedExit;
    }

    public event Action<int, string>? UnexpectedExit;

    public bool IsSelfTestMode { get; set; }
    public bool IsPreviewMode { get; set; }
    public string? CoreServicePipeOverride { get; set; }
    public Func<NamedPipeClientStream, bool>? CoreServiceVerifierOverride { get; set; }

    public ISystemProxyBackend? SystemProxyBackendOverride
    {
        get => _systemProxyBackendOverride;
        set
        {
            _systemProxyBackendOverride = value;
            if (value is not null)
            {
                _systemProxy.SetBackend(value);
            }
        }
    }

    public string BaseDataDir => _baseDataDir;
    public string RuntimeDir => _runtimeDir;
    public string WorkDir => _workDir;
    public string ProbeWorkDir => _probeWorkDir;
    public string MihomoExePath => Path.Combine(_runtimeDir, "mihomo.exe");

    public bool IsRunning => _supervisor.IsRunning;
    public bool IsServiceManaged => _supervisor.IsServiceManaged;
    public int? ProcessId => _supervisor.ProcessId;
    public long SessionGeneration => Volatile.Read(ref _sessionGeneration);
    public MihomoApiClient? ApiClient => _supervisor.ApiClient;
    public bool IsEffectivelyRunning => IsPreviewMode ? _previewSimulatedRunning : _supervisor.IsRunning;
    public bool PreviewSimulatedRunning => _previewSimulatedRunning;

    public IReadOnlyList<int> ActiveProbePorts => _activeProbePorts;
    public int ActivePrimaryProbePort => _activeProbePorts.Count > 0 ? _activeProbePorts[0] : 0;
    public int? ActiveApiPortOverride => _activeApiPort > 0 ? _activeApiPort : null;
    public string? ActiveApiSecretOverride => _activeApiSecret;
    public int? ActiveMixedPortOverride => _activeMixedPort > 0 ? _activeMixedPort : null;
    public string? ActiveConnectionMode => _activeConnectionMode;
    public DateTimeOffset? ConnectedSinceUtc => _connectedSinceUtc;
    public bool CoreStartedWithVpnDns => _coreStartedWithVpnDns;
    public bool RunningPreferredHotspotInterfaceIsUp => _runningPreferredHotspotInterfaceIsUp;
    public bool SuggestSystemProxyFallback => _suggestSystemProxyFallback;
    public bool IsSystemProxyApplied => _systemProxy.IsApplied;
    public bool SystemProxyConfirmed => _systemProxy.IsActive;
    public int? AppliedSystemProxyPort => _systemProxy.AppliedPort;

    public static bool IsSystemProxyMode(AppConfig config) => ConnectionModes.IsSystemProxy(config.ConnectionMode);

    public bool EffectiveEnableTun(AppConfig config) => !IsSelfTestMode && !IsSystemProxyMode(config);

    public int EffectiveRunningMixedPort(AppConfig config) => _activeMixedPort > 0 ? _activeMixedPort : config.MixedPort;

    public bool GetEffectivePreferredHotspotInterfaceIsUp(bool reprobeTunInterface, Func<bool> probeCurrent) =>
        _supervisor.IsRunning && !reprobeTunInterface
            ? _runningPreferredHotspotInterfaceIsUp
            : probeCurrent();

    public void ConfigureStartupBackends()
    {
        if (IsPreviewMode || (IsSelfTestMode && _systemProxyBackendOverride is null))
        {
            _systemProxy.SetBackend(new NoOpSystemProxyBackend());
        }

        if (!IsPreviewMode)
        {
            // Guaranteed crash recovery: if a previous session terminated abnormally
            // while Windows System Proxy was enabled, restore user's original settings now.
            _systemProxy.RecoverStaleOnStartup();

            // Clean up any stale plaintext runtime configs left behind after a hard client/core crash.
            if (!_supervisor.IsRunning)
            {
                MihomoProcessSupervisor.CleanupLocalConfigFiles(_workDir);
                MihomoProcessSupervisor.CleanupLocalConfigFiles(_probeWorkDir);
            }
        }
    }

    public void EnsureSelfTestBackendIfNeeded()
    {
        if (IsSelfTestMode && _systemProxyBackendOverride is null)
        {
            _systemProxy.SetBackend(new NoOpSystemProxyBackend());
        }
    }

    public void RestoreSystemProxy()
    {
        if (IsPreviewMode) return;
        try { _systemProxy.RestoreIfApplied(); }
        catch (Exception ex)
        {
            throw new InvalidOperationException(AppLocalization.T("proxy.restoreFailed"), ex);
        }
    }

    public void RestoreSystemProxyBestEffort()
    {
        if (!IsPreviewMode) _systemProxy.RestoreBestEffort();
    }

    public void ClearFallbackSuggestion() => _suggestSystemProxyFallback = false;

    public void RecordStartFailure(AppConfig config, Exception ex)
    {
        if (!IsSystemProxyMode(config) && !IsSelfTestMode && !config.GuardEnabled && IsElevationFallbackTrigger(ex))
        {
            _suggestSystemProxyFallback = true;
        }
    }

    public void StartPreview(AppConfig config)
    {
        if (!_previewSimulatedRunning)
        {
            _previewSimulatedRunning = true;
            _connectedSinceUtc = config.MainVpnEnabled ? DateTimeOffset.UtcNow : null;
        }

        _activeConnectionMode = ConnectionModes.Normalize(config.ConnectionMode);
        _suggestSystemProxyFallback = false;
    }

    public void StopPreview()
    {
        _previewSimulatedRunning = false;
        _activeConnectionMode = null;
        _connectedSinceUtc = null;
    }

    public void ApplyPreviewConnectionMode(AppConfig config, string normalizedMode, bool startCore)
    {
        config.ConnectionMode = normalizedMode;
        _suggestSystemProxyFallback = false;
        if (startCore && !_previewSimulatedRunning)
        {
            _previewSimulatedRunning = true;
            _connectedSinceUtc = config.MainVpnEnabled ? DateTimeOffset.UtcNow : null;
        }

        _activeConnectionMode = _previewSimulatedRunning ? normalizedMode : null;
    }

    public async Task<(GeneratedMihomoConfig Generated, bool UseSystemProxy)> StartCoreProcessAsync(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        bool preferredInterfaceIsUp,
        Action<GeneratedMihomoConfig> onGenerated,
        CancellationToken ct, bool allowElevation = true)
    {
        bool useSystemProxy = IsSystemProxyMode(config);
        var (generated, effectiveApiPort, effectiveMixedPort, effectiveApiSecret) = await StartWithAvailablePortsAsync(
            config, nodes, preferredInterfaceIsUp, onGenerated, ct, allowElevation).ConfigureAwait(false);

        Interlocked.Increment(ref _sessionGeneration);

        if (useSystemProxy)
        {
            try
            {
                _systemProxy.EnableWhileRunning(effectiveMixedPort, () => _supervisor.IsRunning);
            }
            catch
            {
                await _supervisor.StopAsync().ConfigureAwait(false);
                throw;
            }
        }

        _activeApiPort = effectiveApiPort;
        _activeApiSecret = effectiveApiSecret;
        _activeMixedPort = effectiveMixedPort;
        _activeConnectionMode = useSystemProxy ? ConnectionModes.SystemProxy : ConnectionModes.Tun;
        _activeProbePorts = generated.EffectiveProbePorts is { Count: > 0 } resolvedPorts
            ? [.. resolvedPorts]
            : (generated.EffectiveProbePort > 0 ? [generated.EffectiveProbePort] : []);
        _coreStartedWithVpnDns = config.MainVpnEnabled;
        _runningPreferredHotspotInterfaceIsUp = preferredInterfaceIsUp;
        _connectedSinceUtc = config.MainVpnEnabled ? DateTimeOffset.UtcNow : null;

        return (generated, useSystemProxy);
    }

    public async Task<GeneratedMihomoConfig> RestartCoreForGuardChangeAsync(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        bool preferredInterfaceIsUp,
        Action<GeneratedMihomoConfig> onGenerated)
    {
        var (generated, effectiveApiPort, effectiveMixedPort, effectiveApiSecret) = await StartWithAvailablePortsAsync(
            config, nodes, preferredInterfaceIsUp, onGenerated, CancellationToken.None, allowElevation: true).ConfigureAwait(false);

        Interlocked.Increment(ref _sessionGeneration);

        _activeApiPort = effectiveApiPort;
        _activeApiSecret = effectiveApiSecret;
        _activeMixedPort = effectiveMixedPort;
        _activeProbePorts = generated.EffectiveProbePorts is { Count: > 0 } resolvedPorts
            ? [.. resolvedPorts]
            : (generated.EffectiveProbePort > 0 ? [generated.EffectiveProbePort] : []);
        _coreStartedWithVpnDns = config.MainVpnEnabled;
        _runningPreferredHotspotInterfaceIsUp = preferredInterfaceIsUp;

        return generated;
    }

    public async Task ValidateAndHotReloadAsync(
        GeneratedMihomoConfig generated,
        AppConfig config,
        bool preferredInterfaceIsUp,
        bool reprobeTunInterface,
        bool force,
        Func<Task>? beforeHotReloadAsync,
        CancellationToken ct)
    {
        string mihomoExe = MihomoExePath;
        Directory.CreateDirectory(_workDir);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, generated.Yaml, _workDir, ct)
            .ConfigureAwait(false);
        if (beforeHotReloadAsync is not null)
        {
            await beforeHotReloadAsync().ConfigureAwait(false);
        }

        await _supervisor.HotReloadAsync(generated.Yaml, force: force, ct).ConfigureAwait(false);
        _coreStartedWithVpnDns = config.MainVpnEnabled;
        if (reprobeTunInterface)
        {
            _runningPreferredHotspotInterfaceIsUp = preferredInterfaceIsUp;
        }
    }

    public async Task StopCoreProcessAsync()
    {
        await _supervisor.StopAsync().ConfigureAwait(false);
        Interlocked.Increment(ref _sessionGeneration);
        ResetActiveRuntimeState();
    }

    public Task StopSupervisorOnlyAsync() => _supervisor.StopAsync();

    public Task SwitchSelectorAsync(string group, string target, CancellationToken ct) =>
        _supervisor.SwitchSelectorAsync(group, target, ct);

    public void UpdateConnectedSince(AppConfig config)
    {
        if (IsEffectivelyRunning && config.MainVpnEnabled)
        {
            _connectedSinceUtc ??= DateTimeOffset.UtcNow;
        }
        else
        {
            _connectedSinceUtc = null;
        }
    }

    public void ResetAfterUnexpectedExit()
    {
        // Immediately restore Windows System Proxy so a core crash never leaves the user without internet.
        RestoreSystemProxyBestEffort();
        ResetActiveRuntimeState();
    }

    public bool IsServiceModeAvailable()
    {
        if (!string.IsNullOrWhiteSpace(CoreServicePipeOverride))
        {
            return true;
        }

        if (IsSelfTestMode || IsPreviewMode)
        {
            return false;
        }

        return CoreServiceClient.IsServiceModeAvailable();
    }

    public void CleanupOrphanedOwnMihomoProcesses(int? probePid)
    {
        string ownExe = Path.GetFullPath(MihomoExePath);
        int? activePid = _supervisor.ProcessId;

        try
        {
            using ManagementObjectSearcher searcher = new(
                "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name = 'mihomo.exe'");
            using ManagementObjectCollection results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    if (obj["ProcessId"] is not uint rawPid)
                    {
                        continue;
                    }

                    int pid = (int)rawPid;
                    if ((activePid.HasValue && pid == activePid.Value) ||
                        (probePid.HasValue && pid == probePid.Value))
                    {
                        continue;
                    }

                    if (!string.Equals(obj["ExecutablePath"] as string, ownExe, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string cmd = obj["CommandLine"] as string ?? string.Empty;
                    if (!HasCoreWorkArguments(cmd, _workDir) && !HasCoreWorkArguments(cmd, _probeWorkDir))
                    {
                        continue;
                    }

                    try
                    {
                        using Process p = Process.GetProcessById(pid);
                        if (!p.HasExited && string.Equals(p.MainModule?.FileName, ownExe, StringComparison.OrdinalIgnoreCase))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                    catch
                    {
                        // Ignore race or access denied on orphaned child exit.
                    }
                }
            }
        }
        catch
        {
            // WMI query failure is non-fatal.
        }
    }

    public static bool HasCoreWorkArguments(string commandLine, string workDir)
    {
        string dir = Path.GetFullPath(workDir);
        string expected = $" -d \"{dir}\" -f \"{Path.Combine(dir, "config.yaml")}\"";
        return commandLine.EndsWith(expected, StringComparison.OrdinalIgnoreCase);
    }

    public static string GenerateEphemeralApiSecret() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public static (int ApiPort, int MixedPort) ResolveAvailableCorePorts(AppConfig config, bool usePreferred = true)
    {
        int apiPort = GetFreeLoopbackPort();
        return (apiPort, ResolveMixedPort(apiPort, usePreferred ? config.MixedPort : 0));
    }

    internal static int ResolveMixedPort(int apiPort, int preferredPort = 0)
    {
        // Mihomo needs the same port for both transports. Windows can exclude a range for UDP only.
        if (preferredPort is > 0 and <= 65535 && preferredPort != apiPort &&
            IsLoopbackPortAvailable(preferredPort, requireUdp: true))
        {
            return preferredPort;
        }

        for (int attempt = 0; attempt < 8; attempt++)
        {
            // The allocator can fall back to a TCP-only candidate after repeated conflicts.
            int port = GetFreeLoopbackPort(requireUdp: true);
            if (port != apiPort && IsLoopbackPortAvailable(port, requireUdp: true)) return port;
        }

        throw new SocketException((int)SocketError.AddressNotAvailable);
    }

    public static List<int> ResolveAvailableProbePorts(AppConfig config, int? mixedPort = null, int? apiPort = null,
        bool reportsEnabled = false, IReadOnlyList<int>? excluded = null)
    {
        int primary = config.ProbePort is > 0 and <= 65535
            ? config.ProbePort
            : MihomoConfigGenerator.DefaultProbePort;

        // The extra loopback listener is isolated from calibration and can never
        // fall back to DIRECT. Allocate it only on a connection that requests it.
        int count = MihomoConfigGenerator.DefaultProbeSlotCount + (reportsEnabled ? 1 : 0);
        List<int> ports = new(count);
        HashSet<int> used = [mixedPort ?? config.MixedPort, apiPort ?? config.ApiPort];
        if (excluded != null) used.UnionWith(excluded);

        // Only the primary listener has a preferred port. Claiming its
        // neighbours races another launch that just received one of them
        // from the OS. Ask TCP for each additional listener independently.
        if (!used.Contains(primary) && IsLoopbackPortAvailable(primary))
        {
            used.Add(primary);
            ports.Add(primary);
        }

        for (int slot = ports.Count; slot < count; slot++)
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                int freePort = GetFreeLoopbackPort();
                if (used.Add(freePort))
                {
                    ports.Add(freePort);
                    break;
                }
            }
        }

        if (ports.Count != count) throw new SocketException((int)SocketError.AddressNotAvailable);
        return ports;
    }

    public static bool IsLoopbackPortAvailable(int port, bool requireUdp = false)
    {
        try
        {
            using TcpListener listener = new(IPAddress.Loopback, port);
            listener.Start();
            if (requireUdp)
            {
                using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, port));
            }
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    public static int GetFreeLoopbackPort(bool requireUdp = false)
    {
        if (!requireUdp)
        {
            using TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        // Bind UDP first so the OS avoids Windows Hyper-V/WSL UDP excluded port ranges,
        // then verify the same port is also available on TCP.
        for (int attempt = 0; attempt < 16; attempt++)
        {
            try
            {
                using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
                int port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
                using TcpListener tcp = new(IPAddress.Loopback, port);
                tcp.Start();
                return port;
            }
            catch (SocketException)
            {
                // Port conflicted with a TCP exclusion or concurrent listener; retry.
            }
        }

        for (int attempt = 0; attempt < 64; attempt++)
        {
            int candidate = Random.Shared.Next(20000, 60000);
            if (IsLoopbackPortAvailable(candidate, requireUdp: true))
            {
                return candidate;
            }
        }

        using TcpListener fallback = new(IPAddress.Loopback, 0);
        fallback.Start();
        return ((IPEndPoint)fallback.LocalEndpoint).Port;
    }

    public static string ResolveRuntimeDir(string? explicitDir)
    {
        if (!string.IsNullOrWhiteSpace(explicitDir))
        {
            return explicitDir;
        }

        string appRuntime = Path.Combine(AppContext.BaseDirectory, "runtime");
        if (File.Exists(Path.Combine(appRuntime, "mihomo.exe")))
        {
            return appRuntime;
        }

        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && dir is not null; i++)
        {
            string candidate = Path.Combine(dir.FullName, "runtime");
            if (File.Exists(Path.Combine(candidate, "mihomo.exe")))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        string cwdRuntime = Path.Combine(Directory.GetCurrentDirectory(), "runtime");
        if (File.Exists(Path.Combine(cwdRuntime, "mihomo.exe")))
        {
            return cwdRuntime;
        }

        return appRuntime;
    }

    public static bool IsElevationFallbackTrigger(Exception ex)
    {
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            if (current is CoreElevationRequiredException)
            {
                return true;
            }

            if (current is Win32Exception w32 && w32.NativeErrorCode is 1223 or 5 or 740)
            {
                return true;
            }
        }

        return false;
    }

    private static readonly Lazy<bool> CachedIsProcessElevated = new(ComputeIsProcessElevated);

    public static bool IsProcessElevated() => CachedIsProcessElevated.Value;

    private static bool ComputeIsProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        RestoreSystemProxyBestEffort();
        _supervisor.UnexpectedExit -= OnSupervisorUnexpectedExit;
        _supervisor.Dispose();
    }

    private void OnSupervisorUnexpectedExit(int exitCode, string recentLog) =>
        UnexpectedExit?.Invoke(exitCode, recentLog);

    private void ResetActiveRuntimeState()
    {
        _activeApiPort = 0;
        _activeApiSecret = null;
        _activeMixedPort = 0;
        _activeConnectionMode = null;
        _activeProbePorts = [];
        _connectedSinceUtc = null;
        _coreStartedWithVpnDns = false;
        _runningPreferredHotspotInterfaceIsUp = true;
    }

    private async Task<(GeneratedMihomoConfig Generated, int ApiPort, int MixedPort, string Secret)> StartWithAvailablePortsAsync(
        AppConfig config, IReadOnlyList<ServerNode> nodes, bool preferredInterfaceIsUp,
        Action<GeneratedMihomoConfig> onGenerated, CancellationToken ct, bool allowElevation)
    {
        Directory.CreateDirectory(_workDir);
        List<int>? previousPorts = null;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var (apiPort, mixedPort) = ResolveAvailableCorePorts(config, usePreferred: previousPorts == null);
            string secret = GenerateEphemeralApiSecret();
            var ports = ResolveAvailableProbePorts(config, mixedPort, apiPort, ReportsEnabled, previousPorts);
            var generated = MihomoConfigGenerator.Generate(
                config, nodes, enableTun: EffectiveEnableTun(config), preferredInterfaceIsUp: preferredInterfaceIsUp,
                overrideMixedPort: mixedPort, overrideApiPort: apiPort, overrideProbePorts: ports, overrideApiSecret: secret);
            onGenerated(generated);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExePath, generated.Yaml, _workDir, ct)
                .ConfigureAwait(false);
            try
            {
                await StartSupervisedCoreAsync(generated.Yaml, config, MihomoExePath, apiPort, secret, ct, allowElevation)
                    .ConfigureAwait(false);
                return (generated, apiPort, mixedPort, secret);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse &&
                previousPorts == null && !_supervisor.IsRunning)
            {
                // Allocation is only a hint. Retry once after the supervisor has
                // stopped the incomplete core, before publishing any local port.
                previousPorts = ports;
            }
        }
    }

    private async Task StartSupervisedCoreAsync(
        string yaml, AppConfig config, string mihomoExe, int apiPort, string apiSecret, CancellationToken ct, bool allowElevation = true)
    {
        await LaunchCoreAsync(yaml, config, mihomoExe, apiPort, apiSecret, ct, allowElevation).ConfigureAwait(false);
        if (config.SpeedLimits.Length == 0) return;

        try
        {
            var api = ApiClient ?? throw new InvalidOperationException();
            await api.SetSpeedLimitsAsync(config.SpeedLimits, ct).ConfigureAwait(false);
        }
        catch
        {
            await _supervisor.StopAsync().ConfigureAwait(false);
            throw new InvalidOperationException(AppLocalization.T("limits.failed"));
        }
    }

    private async Task LaunchCoreAsync(
        string yaml,
        AppConfig config,
        string mihomoExe,
        int apiPort,
        string apiSecret,
        CancellationToken ct, bool allowElevation)
    {
        // System Proxy mode runs mihomo.exe strictly as the current unprivileged user (no TUN, no UAC, no service).
        if (IsSystemProxyMode(config))
        {
            await _supervisor.StartAsync(yaml, _workDir, mihomoExe, apiPort, apiSecret, ct).ConfigureAwait(false);
            return;
        }

        if (!string.IsNullOrWhiteSpace(CoreServicePipeOverride))
        {
            await _supervisor.StartViaServiceAsync(
                yaml,
                apiPort,
                apiSecret,
                CoreServicePipeOverride,
                CoreServiceVerifierOverride,
                ct).ConfigureAwait(false);
            return;
        }

        if (IsSelfTestMode)
        {
            await _supervisor.StartAsync(yaml, _workDir, mihomoExe, apiPort, apiSecret, ct).ConfigureAwait(false);
            return;
        }

        if (CoreServiceClient.IsInstalledInProgramFiles())
        {
            if (!CoreServiceClient.IsServiceRunning())
            {
                if (!allowElevation) throw new CoreElevationRequiredException(AppLocalization.T("core.service.guardMissingWithHint"));
                await CoreServiceClient.InstallServiceWithElevationAsync(ct).ConfigureAwait(false);
            }

            await _supervisor.StartViaServiceAsync(yaml, apiPort, apiSecret, ct: ct).ConfigureAwait(false);
            return;
        }

        if (IsProcessElevated())
        {
            await _supervisor.StartAsync(yaml, _workDir, mihomoExe, apiPort, apiSecret, ct).ConfigureAwait(false);
            return;
        }

        if (!allowElevation) throw new CoreElevationRequiredException(AppLocalization.T("core.service.guardMissingWithHint"));
        string? portableGuard = CoreServiceClient.ResolvePortableGuardExe(AppContext.BaseDirectory);
        if (!string.IsNullOrWhiteSpace(portableGuard))
        {
            await _supervisor.StartViaPortableHelperAsync(yaml, portableGuard, apiPort, apiSecret, ct).ConfigureAwait(false);
            return;
        }

        throw new CoreElevationRequiredException(
            AppLocalization.T("core.service.guardMissingWithHint"));
    }
}
