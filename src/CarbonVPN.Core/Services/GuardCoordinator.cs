using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

internal interface IGuardBackend
{
    bool Installed();
    Task ConfigureAsync(bool enabled);
    Task<long> SendAsync(GuardRequest request, CancellationToken ct);
}

internal sealed class SystemGuardBackend : IGuardBackend
{
    public static readonly SystemGuardBackend Instance = new();

    public bool Installed() => GuardClient.Installed();
    public Task ConfigureAsync(bool enabled) => GuardClient.ConfigureAsync(enabled);
    public Task<long> SendAsync(GuardRequest request, CancellationToken ct) => GuardClient.SendAsync(request, ct);
}

internal sealed class GuardCoordinatorHost
{
    public required Func<bool> IsPreviewMode { get; init; }
    public required Func<bool> IsSelfTestMode { get; init; }
    public required Func<AppConfig> GetConfig { get; init; }
    public required Func<bool> IsSystemProxyMode { get; init; }
    public required Func<bool> HasAvailableNodes { get; init; }
    public required Func<IReadOnlyList<ServerNode>> GetNodes { get; init; }
    public required Func<bool> IsCoreRunning { get; init; }
    public required Func<bool> IsCoreServiceManaged { get; init; }
    public required Func<int?> GetCoreProcessId { get; init; }
    public required Func<MihomoApiClient?> GetLiveApiClient { get; init; }
    public required Func<bool> IsProcessElevated { get; init; }
    public required Func<CancellationToken, Task> AcquireOpLockAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Func<Task> StopCoreSupervisorOnlyAsync { get; init; }
    public required Func<Task> RestartCoreAfterGuardChangeAsync { get; init; }
    public required Func<CancellationToken, Task> HotReloadCoreAsync { get; init; }
    public required Func<AppStateSnapshot> GetSnapshot { get; init; }
    public required Func<AppStateSnapshot> EmitState { get; init; }
    public Action? NotifyStateChanged { get; init; }
}

/// <summary>
/// Coordinates CarbonVPN Guard (WFP boot/persistent Kill-Switch) installation, lease monitoring,
/// fail-closed locking, and core restart/hot-reload transitions.
/// </summary>
internal sealed class GuardCoordinator
{
    private readonly GuardCoordinatorHost _host;
    private readonly IGuardBackend _backend;

    private volatile string _guardState = "off";
    private CancellationTokenSource? _guardCts;
    private Task? _guardTask;

    public GuardCoordinator(GuardCoordinatorHost host, IGuardBackend? backend = null)
    {
        _host = host;
        _backend = backend ?? SystemGuardBackend.Instance;
    }

    private void NotifyState()
    {
        if (_host.NotifyStateChanged is { } notify)
        {
            notify();
        }
        else
        {
            _host.EmitState();
        }
    }

    public string State => _guardState;
    public bool IsMonitoring => Volatile.Read(ref _guardCts) != null;

    public void ReadState()
    {
        if (_host.IsPreviewMode() || _host.IsSelfTestMode()) return;
        AppConfig config = _host.GetConfig();
        config.GuardEnabled = _backend.Installed();
        if (config.GuardEnabled) config.RunningZapret = 0;
        _guardState = config.GuardEnabled ? "locked" : "off";
    }

    public async Task<AppStateSnapshot> SetGuardAsync(bool enabled, CancellationToken ct = default)
    {
        if (_host.IsPreviewMode() || _host.IsSelfTestMode())
            throw new InvalidOperationException(AppLocalization.T("guard.unavailableTestMode"));
        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            AppConfig config = _host.GetConfig();
            if (config.GuardEnabled == enabled) return _host.GetSnapshot();
            if (enabled && _host.IsSystemProxyMode())
                throw new InvalidOperationException(AppLocalization.T("guard.tunOnly"));
            if (enabled && !_host.HasAvailableNodes())
                throw new InvalidOperationException(AppLocalization.T("guard.addSubscriptionFirst"));
            if (enabled && _host.GetLiveApiClient() is { } api &&
                await api.GetVersionAsync(ct).ConfigureAwait(false) != MihomoProcessSupervisor.RequiredVersion)
                throw new InvalidOperationException(AppLocalization.T("guard.updateCoreRequired"));

            bool restartServiceManagedCore = _host.IsCoreRunning() && _host.IsCoreServiceManaged();
            if (restartServiceManagedCore)
            {
                await StopAsync(revoke: false).ConfigureAwait(false);
                await _host.StopCoreSupervisorOnlyAsync().ConfigureAwait(false);
            }

            // Cancellation of the UAC prompt leaves the current lease intact.
            try { await _backend.ConfigureAsync(enabled).ConfigureAwait(false); }
            catch
            {
                if (_backend.Installed() != config.GuardEnabled) { ReadState(); NotifyState(); }
                if (restartServiceManagedCore)
                {
                    await RestartCoreAfterGuardChangeBestEffortAsync().ConfigureAwait(false);
                }
                throw;
            }

            await StopAsync(revoke: false).ConfigureAwait(false);
            config.GuardEnabled = enabled;
            if (enabled) config.RunningZapret = 0;
            _guardState = enabled ? "locked" : "off";

            try
            {
                if (restartServiceManagedCore)
                {
                    await _host.RestartCoreAfterGuardChangeAsync().ConfigureAwait(false);
                    Start();
                }
                else if (_host.IsCoreRunning())
                {
                    await _host.HotReloadCoreAsync(CancellationToken.None).ConfigureAwait(false);
                    if (enabled) Start();
                }
            }
            catch
            {
                if (enabled) _guardState = "error";
                NotifyState();
                throw new InvalidOperationException(enabled
                    ? AppLocalization.T("guard.dnsReloadFailedOnEnable")
                    : AppLocalization.T("guard.disabledDnsNextConnect"));
            }
            return _host.EmitState();
        }
        finally { _host.ReleaseOpLock(); }
    }

    // Called with the controller lock held, after the old Guard lease has
    // been revoked. A different first hop requires a fresh bootstrap.
    internal async Task<bool> VerifyReplacementAsync(CancellationToken ct)
    {
        if (IsMonitoring || !_host.GetConfig().GuardEnabled || _host.GetCoreProcessId() is not int pid ||
            _host.GetLiveApiClient() is not { } api) return false;
        var monitor = CreateMonitor(pid, api, _host.GetConfig());
        try { return await monitor.CheckAsync(ct).ConfigureAwait(false); }
        finally { await monitor.LockAsync().ConfigureAwait(false); }
    }

    public void Start()
    {
        AppConfig config = _host.GetConfig();
        if (!config.GuardEnabled || _host.IsSystemProxyMode() || _host.IsSelfTestMode() || _host.IsPreviewMode() ||
            _guardCts != null || !config.MainVpnEnabled ||
            _host.GetCoreProcessId() is not int pid || _host.GetLiveApiClient() is not { } api)
            return;

        var monitor = CreateMonitor(pid, api, config);
        _guardCts = new();
        var token = _guardCts.Token;
        _guardState = "checking";
        _guardTask = Task.Run(() => MonitorAsync(pid, monitor, token));
    }

    private GuardMonitor CreateMonitor(int pid, MihomoApiClient api, AppConfig config) =>
        new GuardMonitor(
            pid,
            _host.GetNodes().ToDictionary(n => n.Name, StringComparer.Ordinal),
            api.ReadMainAsync,
            async (id, ct) =>
                (await api.MeasureDelayDetailedAsync(id, "https://www.gstatic.com/generate_204", 1850, "204", ct).ConfigureAwait(false)).DelayMs != null ||
                (await api.MeasureDelayDetailedAsync(id, "https://cp.cloudflare.com/generate_204", 1500, "204", ct).ConfigureAwait(false)).DelayMs != null,
            _backend.SendAsync,
            string.Equals(config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase) && UserChains.IsChain(config.MainPinnedServer)
                ? config.MainPinnedServer : null);

    private async Task MonitorAsync(int pid, GuardMonitor monitor, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested && _host.GetCoreProcessId() == pid)
            {
                string state;
                try { state = await monitor.CheckAsync(token).ConfigureAwait(false) ? "connected" : "locked"; }
                catch when (!token.IsCancellationRequested) { state = "error"; }
                if (state != _guardState)
                {
                    await _host.AcquireOpLockAsync(token).ConfigureAwait(false);
                    try
                    {
                        if (!token.IsCancellationRequested)
                        {
                            _guardState = state;
                            NotifyState();
                        }
                    }
                    finally { _host.ReleaseOpLock(); }
                }
                await Task.Delay(GuardMonitor.RenewDelayMs, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    public async Task StopAsync(bool revoke = true, bool required = false)
    {
        var cts = Interlocked.Exchange(ref _guardCts, null);
        var task = Interlocked.Exchange(ref _guardTask, null);
        if (cts != null)
        {
            using (cts)
            {
                BackgroundChecks.Cancel(cts);
                try
                {
                    if (task != null) await task.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cts.IsCancellationRequested) { }
                catch (Exception ex)
                {
                    // A monitor failure must not prevent the lock request below.
                    System.Diagnostics.Trace.TraceWarning("Guard monitor failed ({0})", ex.GetType().Name);
                }
            }
        }
        if (!_host.GetConfig().GuardEnabled || !revoke || _host.IsPreviewMode() || _host.IsSelfTestMode()) return;
        _guardState = "locked";
        if (!_host.IsProcessElevated() && !_host.IsCoreServiceManaged() && !_backend.Installed()) return;
        try { await _backend.SendAsync(GuardRequest.Locked, CancellationToken.None).ConfigureAwait(false); }
        catch
        {
            _guardState = "error";
            NotifyState();
            if (required) throw new InvalidOperationException(AppLocalization.T("guard.serviceNoReply"));
        }
    }

    public async Task HandleUnexpectedCoreExitAsync()
    {
        await StopAsync(revoke: false).ConfigureAwait(false);
        if (_host.GetConfig().GuardEnabled)
        {
            _guardState = "locked";
        }
    }

    public void HandleUnexpectedCoreExit() =>
        _ = HandleUnexpectedCoreExitAsync();

    private async Task RestartCoreAfterGuardChangeBestEffortAsync()
    {
        try
        {
            await _host.RestartCoreAfterGuardChangeAsync().ConfigureAwait(false);
            Start();
        }
        catch
        {
            // Keep original Guard configuration error visible to the user.
        }
    }
}
