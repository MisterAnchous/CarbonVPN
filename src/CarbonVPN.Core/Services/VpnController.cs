using System.IO.Pipes;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController : IDisposable
{
    public static readonly TimeSpan DefaultAutoPingInterval = PingOrchestrator.DefaultAutoPingInterval;
    public const int DefaultAutoUpdateSubscriptionIntervalHours = SubscriptionCoordinator.DefaultAutoUpdateIntervalHours;
    public const int MinAutoUpdateSubscriptionIntervalHours = SubscriptionCoordinator.MinAutoUpdateIntervalHours;
    public const int MaxAutoUpdateSubscriptionIntervalHours = SubscriptionCoordinator.MaxAutoUpdateIntervalHours;

    private readonly string _baseDataDir;
    private readonly ConfigStore _configStore;
    private readonly CoreSessionService _core;
    private readonly RoutingEngine _routing = new();
    private readonly SubscriptionCoordinator _subscriptions;
    private readonly bool _customDataFolder;
    private AutostartRegistration _autostart = new("off");
    private readonly SettingsBackupCoordinator _backup;
    private readonly WebDavBackupCoordinator _cloudBackup;
    private readonly PingOrchestrator _ping;
    private readonly TrafficInsightsService _insights;
    private readonly RadarService _radar;
    private readonly GuardCoordinator _guard;
    private readonly GeminiCalibrationCoordinator _gemini;
    private readonly AppUpdateCoordinator _updates;
    private readonly SemaphoreSlim _opLock = new(1, 1);
    private readonly object _snapshotLock = new();
    private readonly CancellationTokenSource _lifecycleCts = new();
    private readonly object _unexpectedExitLock = new();
    private Task? _pendingUnexpectedExitTask;

    private AppConfig _config = new();
    private List<AdapterCandidate> _adapters = [];
    private ForeignVpnWarning _foreignVpn = new();
    private string? _lastError;
    private ConnectionIssue? _lastIssue;
    private string? _lastToast;
    private long _snapshotBuildCount;
    private long _snapshotSequence;
    private int _trayRefreshInFlight;
    private volatile bool _disposed;

    public bool IsTrayRefreshing => Volatile.Read(ref _trayRefreshInFlight) > 0;

    public event Action<object>? TelemetryUpdated;
    public event Action<AppStateSnapshot>? StateChanged;
    public event Action<TrayState>? TrayStateChanged;
    public event Action<TrayRefreshUpdate>? SubscriptionRefreshUpdated;
    public event Action<ConnectionStage, int, Exception?>? ConnectionProgress;

    // Consent stays in ReportStore. Only reserve the VPN-only listener on a
    // normal connection start. Opting in never restarts a running session.
    public void SetReportTransportEnabled(bool enabled) => _core.ReportsEnabled = enabled;

    private int? GetPrivatePort()
    {
        int port = _core.ActiveProbePorts.ElementAtOrDefault(MihomoConfigGenerator.DefaultProbeSlotCount);
        return _core.IsRunning && port > 0 ? port : null;
    }

    public int? GetReportProxyPort()
    {
        lock (_snapshotLock)
        {
            if (IsPreviewMode || IsSelfTestMode || _disposed || !_core.ReportsEnabled || !_config.MainVpnEnabled ||
                !MainConfirmedForDisplay || _routing.MainBlocked || _routing.MainDirect ||
                (_config.GuardEnabled && _guard.State != "connected")) return null;
            return GetPrivatePort();
        }
    }
    public event Action<List<RadarItem>>? RadarUpdated;
    public event Action<string, string>? ToastEmitted;
    public event Action<PingProgress>? PingUpdated;

    public long SnapshotBuildCount => Interlocked.Read(ref _snapshotBuildCount);
    public long RadarBackgroundLoopWakeCount => _radar.BackgroundLoopWakeCount;

    public bool IsSelfTestMode
    {
        get => _core.IsSelfTestMode;
        set => _core.IsSelfTestMode = value;
    }

    public bool IsPreviewMode
    {
        get => _core.IsPreviewMode;
        set => _core.IsPreviewMode = value;
    }

    public bool CanUndoRestore => _backup.CanUndoRestore;
    public string Language => AppLanguages.Normalize(_config.Language, AppLocalization.CurrentLanguage);

    internal TimeSpan AutoPingInterval
    {
        get => _ping.AutoPingInterval;
        set => _ping.AutoPingInterval = value;
    }

    internal TimeSpan? AutoUpdateSubscriptionCheckIntervalOverride
    {
        get => _subscriptions.AutoUpdateCheckIntervalOverride;
        set => _subscriptions.AutoUpdateCheckIntervalOverride = value;
    }

    internal TimeSpan GeminiStartupReserveDelay
    {
        get => _gemini.StartupReserveDelay;
        set => _gemini.StartupReserveDelay = value;
    }

    internal TimeSpan GeminiWatchdogRetryDelay
    {
        get => _gemini.WatchdogRetryDelay;
        set => _gemini.WatchdogRetryDelay = value;
    }

    internal bool EnableStartupReserveCheckInSelfTest
    {
        get => _gemini.EnableStartupReserveCheckInSelfTest;
        set => _gemini.EnableStartupReserveCheckInSelfTest = value;
    }

    internal bool EnableFastCalibrationReturnInSelfTest
    {
        get => _gemini.EnableFastCalibrationReturnInSelfTest;
        set => _gemini.EnableFastCalibrationReturnInSelfTest = value;
    }

    internal Func<MihomoApiClient, int, IGeminiNodeProber>? GeminiProberFactory
    {
        get => _gemini.ProberFactory;
        set => _gemini.ProberFactory = value;
    }

    internal Func<MihomoApiClient, IReadOnlyList<int>, IGeminiNodeProber>? GeminiMultiPortProberFactory
    {
        get => _gemini.MultiPortProberFactory;
        set => _gemini.MultiPortProberFactory = value;
    }

    internal Func<string, CancellationToken, Task<int?>>? GeminiDelayMeasurer
    {
        get => _gemini.DelayMeasurer;
        set => _gemini.DelayMeasurer = value;
    }

    internal string? CoreServicePipeOverride
    {
        get => _core.CoreServicePipeOverride;
        set => _core.CoreServicePipeOverride = value;
    }

    internal Func<NamedPipeClientStream, bool>? CoreServiceVerifierOverride
    {
        get => _core.CoreServiceVerifierOverride;
        set => _core.CoreServiceVerifierOverride = value;
    }

    internal ISystemProxyBackend? SystemProxyBackendOverride
    {
        get => _core.SystemProxyBackendOverride;
        set => _core.SystemProxyBackendOverride = value;
    }

    internal IReadOnlyList<int> ActiveProbePorts => _core.ActiveProbePorts;
    public int? CoreProcessId => _core.ProcessId;
    internal int? ActiveApiPort => _core.ActiveApiPortOverride;
    internal string? ActiveApiSecret => _core.ActiveApiSecretOverride;

    public static int GetFreeLoopbackPort(bool requireUdp = false) =>
        CoreSessionService.GetFreeLoopbackPort(requireUdp);

    private bool IsSystemProxyMode => CoreSessionService.IsSystemProxyMode(_config);
    private bool SystemProxyActive => IsCoreEffectivelyRunning &&
        (IsPreviewMode ? IsSystemProxyMode : _core.SystemProxyConfirmed);
    private bool EffectiveEnableTun => _core.EffectiveEnableTun(_config);
    private bool IsCoreEffectivelyRunning => _core.IsEffectivelyRunning;

    public VpnController(
        string? baseDataDir = null,
        string? runtimeDir = null,
        string? seedSubscriptionFile = null)
    {
        _baseDataDir = string.IsNullOrWhiteSpace(baseDataDir)
            ? ConfigStore.ResolveDefaultDataDirectory()
            : baseDataDir;
        _customDataFolder = !string.Equals(
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(_baseDataDir)),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CarbonVPN"),
            StringComparison.OrdinalIgnoreCase);
        _configStore = new ConfigStore(_baseDataDir);
        _uiStore = new UiPreferencesStore(_baseDataDir);
        _cardOrder = _uiStore.Read().TunnelOrder ?? [];
        _ruDirect = new(_baseDataDir, direct: true);
        _adBlock = new(_baseDataDir, direct: false);
        _core = new CoreSessionService(_baseDataDir, runtimeDir);

        _subscriptions = new SubscriptionCoordinator(_baseDataDir, seedSubscriptionFile, new SubscriptionCoordinatorHost
        {
            IsPreviewMode = () => IsPreviewMode,
            IsSelfTestMode = () => IsSelfTestMode,
            IsDisposed = () => _disposed,
            IsCoreRunning = () => _core.IsRunning,
            GetRunningMixedPort = GetRunningMixedPortOrNull,
            GameInProgress = GameInProgress,
            AllowScheduled = Unmetered,
            GetMihomoExePath = () => _core.MihomoExePath,
            GetConfig = () => _config,
            SetConfig = cfg => RunInStateLock(() => _config = cfg),
            SaveConfig = cfg => _configStore.Save(cfg),
            AcquireOpLockAsync = ct => _opLock.WaitAsync(ct),
            ReleaseOpLock = () => _opLock.Release(),
            OnBeforeReloadAsync = OnBeforeCatalogReloadAsync,
            OnReloadCommittedAsync = OnCatalogReloadCommittedAsync,
            OnRollbackReloadAsync = OnCatalogRollbackReloadAsync,
            GetLastError = () => RunInStateLock(() => _lastError),
            SetLastError = err => RunInStateLock(() => _lastError = err),
            GetSnapshot = GetSnapshot,
            EmitState = EmitState,
            NotifyStateChanged = NotifyStateChanged,
            OnScheduleChanged = RescheduleBackgroundMaintenance,
            RunInStateLock = RunInStateLock
        });

        _backup = new SettingsBackupCoordinator(_baseDataDir, _subscriptions, new SettingsBackupCoordinatorHost
        {
            GetConfig = () => _config,
            IsCoreEffectivelyRunning = () => IsCoreEffectivelyRunning,
            AcquireOpLockAsync = ct => _opLock.WaitAsync(ct),
            ReleaseOpLock = () => _opLock.Release(),
            CloneRawTunnelStatuses = () => _routing.CloneRawTunnelStatuses(),
            CloneRawTunnelStatus = id => _routing.CloneRawTunnelStatus(id),
            CloseTunnelConnectionsAsync = (oldRule, oldStatus, nextRule, nextStatus, ct) =>
                _routing.CloseTunnelConnectionsBestEffortAsync(
                    _core.ApiClient, _core.IsRunning, _config, oldRule, oldStatus, nextRule, nextStatus, ct),
            OnPostRestoreSync = OnPostBackupRestoreSync,
            EmitState = EmitState
        });

        _cloudBackup = new WebDavBackupCoordinator(_baseDataDir, _backup, new WebDavBackupCoordinatorHost
        {
            IsSelfTestMode = () => IsSelfTestMode,
            IsPreviewMode = () => IsPreviewMode,
            GetRunningMixedPort = GetRunningMixedPortOrNull,
            EmitState = EmitState
        });

        _ping = new PingOrchestrator(new PingOrchestratorHost
        {
            IsDisposed = () => _disposed,
            ThrowIfDisposed = () => ObjectDisposedException.ThrowIf(_disposed, this),
            IsPreviewMode = () => IsPreviewMode,
            IsSelfTestMode = () => IsSelfTestMode,
            IsCoreRunning = () => _core.IsRunning,
            GetLiveApiClient = () => _core.ApiClient,
            GetMihomoExePath = () => _core.MihomoExePath,
            GetProbeWorkDir = () => _core.ProbeWorkDir,
            GetConfig = () => _config,
            GetNodes = () => _subscriptions.Nodes,
            GetCountries = () => _subscriptions.Countries,
            GetActiveMainNode = () => _routing.MainSelector,
            GetRecoveryRoutes = () => _routing.RecoveryRoutes,
            NetworkEpoch = () => Volatile.Read(ref _networkEpoch),
            AllowPlannedChecks = AllowPlannedChecks,
            IsPreferredHotspotInterfaceUp = IsPreferredHotspotInterfaceUp,
            UpdateAdapters = adapters => RunInStateLock(() => _adapters = adapters),
            TryAcquireOpLockZeroAsync = ct => _opLock.WaitAsync(0, ct),
            ReleaseOpLock = () => _opLock.Release(),
            OnPingsCommitted = OnPingsCommitted,
            GetSnapshot = GetSnapshot
        });

        _insights = new TrafficInsightsService(
            _baseDataDir,
            isPreviewMode: () => IsPreviewMode,
            isCoreRunning: () => _core.IsRunning,
            getApiClient: () => _core.ApiClient);

        _radar = new RadarService(new RadarServiceHost
        {
            IsPreviewMode = () => IsPreviewMode,
            IsPreviewSimulatedRunning = () => _core.PreviewSimulatedRunning,
            IsCoreRunning = () => _core.IsRunning,
            GetLiveApiClient = () => _core.ApiClient,
            GetConfig = () => _config,
            GetNodes = () => _subscriptions.Nodes,
            HumanizeTargetName = target => _routing.HumanizeTargetName(target, _config, _subscriptions.Countries),
            UpdateTunnelConnectionCounts = counts => _routing.UpdateTunnelConnectionCounts(counts),
            CollectTrafficTickAsync = ct => _insights.CollectTrafficAsync(ct),
            IsMainConfirmed = () => _routing.MainConfirmed,
            TryAcquireOpLockZeroAsync = ct => _opLock.WaitAsync(0, ct),
            ReleaseOpLock = () => _opLock.Release(),
            RefreshActiveNodeTickAsync = ct =>
                _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct),
            EmitState = NotifyStateChanged,
            BuildTelemetryPayload = BuildTelemetryPayload
        });

        _guard = new GuardCoordinator(new GuardCoordinatorHost
        {
            IsPreviewMode = () => IsPreviewMode,
            IsSelfTestMode = () => IsSelfTestMode,
            GetConfig = () => _config,
            IsSystemProxyMode = () => IsSystemProxyMode,
            HasAvailableNodes = () => _subscriptions.Nodes.Count > 0 && _subscriptions.HasEnabledProfilesWithNodes,
            GetNodes = () => _subscriptions.Nodes,
            IsCoreRunning = () => _core.IsRunning,
            IsCoreServiceManaged = () => _core.IsServiceManaged,
            GetCoreProcessId = () => _core.ProcessId,
            GetLiveApiClient = () => _core.ApiClient,
            IsProcessElevated = CoreSessionService.IsProcessElevated,
            AcquireOpLockAsync = ct => _opLock.WaitAsync(ct),
            ReleaseOpLock = () => _opLock.Release(),
            StopCoreSupervisorOnlyAsync = () => _core.StopSupervisorOnlyAsync(),
            RestartCoreAfterGuardChangeAsync = RestartCoreAfterGuardChangeAsync,
            HotReloadCoreAsync = ct => RegenerateAndHotReloadIfRunningAsync(ct),
            GetSnapshot = GetSnapshot,
            EmitState = EmitState,
            NotifyStateChanged = NotifyStateChanged
        });

        _gemini = new GeminiCalibrationCoordinator(new GeminiCalibrationCoordinatorHost
        {
            IsDisposed = () => _disposed,
            IsPreviewMode = () => IsPreviewMode,
            IsSelfTestMode = () => IsSelfTestMode,
            GetConfig = () => _config,
            SaveConfig = () => _configStore.Save(_config),
            GetNodes = () => RecoveryRoute.AutomaticServices(_config, _subscriptions.Nodes).Where(GoogleRoutes.Eligible).ToList(),
            SetManagedAsync = SetGoogleEnabledAsync,
            RequestManagedCheck = RequestGoogleCheck,
            ProbeAllowed = () => GoogleProbeAllowed(_routing.CurrentPlan, GoogleService.Web.Host,
                MihomoConfigGenerator.SmartGoogleAiGroupName) && GoogleGuardReady,
            NodeLabel = NodeLabel,
            IsCoreRunning = () => _core.IsRunning,
            GetLiveApiClient = () => _core.ApiClient,
            GetActiveProbePorts = () => _core.ActiveProbePorts.Take(MihomoConfigGenerator.DefaultProbeSlotCount).ToArray(),
            GetActivePrimaryProbePort = () => _core.ActivePrimaryProbePort,
            AcquireOpLockAsync = ct => _opLock.WaitAsync(ct),
            ReleaseOpLock = () => _opLock.Release(),
            GenerateConfigForCurrentRuntime = () => GenerateConfigForCurrentRuntime(),
            UpdatePreviewStatus = UpdatePreviewGeneratedStatus,
            RegenerateAndHotReloadAsync = (ct, generated) => RegenerateAndHotReloadIfRunningAsync(ct, generated),
            SwitchSmartGoogleAiSelectorAsync = (node, ct) =>
                _core.SwitchSelectorAsync(MihomoConfigGenerator.SmartGoogleAiGroupName, node, ct),
            FailClosedAsync = FailClosedAsync,
            UpdateGeneratedAndRefreshActiveAsync = UpdateGeneratedAndRefreshActiveAsync,
            CloseSmartGoogleAiConnectionsAsync = (includeMatchingSelectors, ct) =>
                _routing.CloseSmartGoogleAiConnectionsBestEffortAsync(
                    _core.ApiClient, _core.IsRunning, includeMatchingSelectors, ct,
                    includeMatchingSelectors ? null : _config.GeminiCalibrationActiveNode),
            EmitState = EmitState,
            NotifyStateChanged = NotifyStateChanged,
            EmitToast = EmitToast
        });

        _updates = new AppUpdateCoordinator(
            isPreviewMode: () => IsPreviewMode,
            isSelfTestMode: () => IsSelfTestMode,
            isCoreRunning: () => _core.IsRunning,
            getRunningMixedPort: GetRunningMixedPortOrNull,
            emitState: EmitState,
            dataDirectory: _baseDataDir,
            canStartOnBoot: () => _subscriptions.HasEnabledProfilesWithNodes ||
                _subscriptions.HasEnabledProfilesWithUrl || _subscriptions.AwaitingRenewal && _config.MainVpnEnabled);

        _ping.PingUpdated += progress => PingUpdated?.Invoke(progress);
        _radar.RadarUpdated += items => RadarUpdated?.Invoke(items);
        _radar.TelemetryUpdated += payload => TelemetryUpdated?.Invoke(payload);
        _core.UnexpectedExit += OnSupervisorUnexpectedExit;
    }

    // Enumerate the local uplink without a direct Internet handshake. A gateway
    // is only a candidate, and cannot confirm the selected VPN exit.
    internal Func<string?, CancellationToken, Task<List<AdapterCandidate>>> ProbeAdaptersAsync { get; init; }
        = (_, ct) => Task.Run(HotspotNetworkAdvisor.GetAdapters, ct);

    internal ForeignVpnWarning? ForeignVpnForTests { get; init; }
    private ForeignVpnWarning DetectForeignVpn() => IsSelfTestMode && ForeignVpnForTests is { } simulated
        ? simulated : ForeignVpnDetector.Detect(_core.ProcessId, _core.RuntimeDir);

    public Task InitializeAsync(CancellationToken ct = default) => InitializeAsync(ct, null);

    public bool ReturnToTrayAfterUpdate { get; private set; }
    private bool _verifyUpdatedCore;
    private volatile bool _awaitingUpdateAcceptance;

    public Task InitializeAfterUpdateAsync(int parentPid, CancellationToken ct = default) =>
        InitializeAsync(ct, parentPid);

    public async Task InitializeAfterRollbackAsync(int parentPid, CancellationToken ct = default)
    {
        if (parentPid <= 0) throw new ArgumentOutOfRangeException(nameof(parentPid));
        await Task.Run(() =>
        {
            // Serialize read + removal with Capture on the same data directory.
            // Failure to remove a receipt must not block opening the restored app.
            try
            {
                using var lease = DataFileLock.Acquire(_configStore.ConfigPath);
                new UpdateProfileCheckpoint(_baseDataDir).Discard(parentPid);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }, ct).ConfigureAwait(false);
        await InitializeAsync(ct).ConfigureAwait(false);
    }

    private async Task InitializeAsync(CancellationToken ct, int? updateParent)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _awaitingUpdateAcceptance = updateParent.HasValue;
            try { _core.ConfigureStartupBackends(); }
            catch (InvalidDataException) when (!updateParent.HasValue)
            {
                // Keep the UI available to explain an unreadable system proxy
                // backup. Applying a proxy remains blocked until reconciled.
                _lastError = AppLocalization.T("proxy.restoreFailed");
            }

            if (updateParent.HasValue && !File.Exists(_configStore.ConfigPath) && !File.Exists(_configStore.ConfigPath + ".bak"))
                throw UpdateProfileCheckpoint.Mismatch();
            _config = await Task.Run(() => _configStore.Load(saveMigrations: !updateParent.HasValue), ct).ConfigureAwait(false);
            if (!IsPreviewMode) _config.Google = new();
            // The first window can be closed before adding anything. Reopen
            // the same prompt on the next launch only for an unfinished setup.
            _firstRun = _config.SimpleMode && CanSetUpFirstConnection(_config);
            if (AppLanguages.IsSupported(_config.Language))
            {
                AppLocalization.SetDefaultLanguage(_config.Language);
            }
            await _updates.RestoreAsync(ct).ConfigureAwait(false);
            _cloudBackup.LoadStatus();
            if (!IsPreviewMode && !IsSelfTestMode) _autostart = AutostartService.ReadRegistration();
            RunInStateLock(() =>
            {
                _ruDirect.Set(_config, _ruDirect.Load());
                _adBlock.Set(_config, _adBlock.Load());
                _guard.ReadState();
                if (_config.GuardEnabled && IsSystemProxyMode)
                {
                    // WFP Guard requires TUN; never leave conflicting persisted mode.
                    _config.ConnectionMode = ConnectionModes.Tun;
                    if (!updateParent.HasValue) _configStore.Save(_config);
                }

                _config.AutostartEnabled = _autostart.IsCurrent;
                if (_autostart.IsCurrent || _autostart.IsOther)
                    _config.StartMinimizedToTray = _autostart.Minimized;

                _subscriptions.LoadCatalog(_configStore, saveMigrations: !updateParent.HasValue);
                _gemini.RestorePersistedActiveNodeOnStartup(_config, RecoveryRoute.AutomaticServices(_config, _subscriptions.Nodes),
                    updateParent.HasValue ? null : _configStore);
            });

            if (updateParent is int pid)
            {
                _configStore.WithCurrentIndex(_config, saved =>
                    ReturnToTrayAfterUpdate = new UpdateProfileCheckpoint(_baseDataDir).Verify(pid, AppUpdateService.GetCurrentVersion(),
                        saved, _subscriptions.Profiles));
                // Verify the actual packaged core and saved routes even when the
                // machine has no uplink, or the user was intentionally offline.
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                limit.CancelAfter(TimeSpan.FromSeconds(10));
                await MihomoConfigGenerator.ValidateWithMihomoAsync(_core.MihomoExePath,
                    GenerateConfigForCurrentRuntime().Yaml, _core.WorkDir, limit.Token).ConfigureAwait(false);
                _verifyUpdatedCore = true;
            }

            List<AdapterCandidate> probedAdapters = await ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning detectedForeign = DetectForeignVpn();
            RunInStateLock(() =>
            {
                _adapters = probedAdapters;
                _foreignVpn = detectedForeign;
            });

            UpdatePreviewGeneratedStatus();
            if (!updateParent.HasValue) ResumeMaintenance();
        }
        finally
        {
            _opLock.Release();
        }

        if (IsSelfTestMode && TestZapret != null && _config.ZapretPreference != 0)
            await RunZapretAsync(new("resume"), ct).ConfigureAwait(false);
        NotifyStateChanged();
    }

    public void ResumeMaintenance()
    {
        if (_disposed) return;
        _awaitingUpdateAcceptance = false;
        RescheduleBackgroundMaintenance();
        if (!IsPreviewMode && !IsSelfTestMode && _config.ZapretPreference != 0 && _zapretRestore == null)
            _zapretRestore = Task.Run(() => RunZapretAsync(new("resume"), _lifecycleCts.Token));
    }

    public async Task<AppStateSnapshot> RecheckEnvironmentAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            List<AdapterCandidate> adapters = await ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning foreignVpn = DetectForeignVpn();
            RunInStateLock(() =>
            {
                _adapters = adapters;
                _foreignVpn = foreignVpn;
                if (!_foreignVpn.HasConflict && !_core.IsRunning)
                {
                    _lastError = null;
                }
            });

            if (!_core.IsRunning)
            {
                UpdatePreviewGeneratedStatus();
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public TrayState GetTrayState()
    {
        lock (_snapshotLock)
        {
            bool coreRunning = IsCoreEffectivelyRunning;
            string? activeMainNode = _routing.ActiveMainNode;
            ServerNode? activeNode = string.IsNullOrWhiteSpace(activeMainNode)
                ? null
                : _subscriptions.Nodes.FirstOrDefault(n => string.Equals(n.Name, activeMainNode, StringComparison.Ordinal));
            string countryCode = activeNode?.CountryCode ?? _config.MainCountryCode;
            string countryNameRu = activeNode?.CountryNameRu
                ?? _subscriptions.Countries.FirstOrDefault(c => string.Equals(c.CountryCode, countryCode, StringComparison.OrdinalIgnoreCase))?.CountryNameRu
                ?? countryCode;

            return new TrayState(
                CoreRunning: coreRunning,
                MainVpnEnabled: _config.MainVpnEnabled,
                MainBlocked: _routing.MainBlocked,
                MainConfirmed: MainConfirmedForDisplay,
                MainDirect: _routing.MainDirect,
                GuardEnabled: _config.GuardEnabled,
                GuardState: _guard.State,
                ConnectionMode: coreRunning ? _core.ActiveConnectionMode ?? ConnectionModes.Normalize(_config.ConnectionMode)
                    : ConnectionModes.Normalize(_config.ConnectionMode),
                SystemProxyActive: SystemProxyActive,
                Language: Language,
                MainSelectionMode: _config.MainSelectionMode,
                MainCountryCode: _config.MainCountryCode,
                MainPinnedServer: _config.MainPinnedServer,
                ActiveMainNode: activeMainNode,
                ActiveCountryCode: countryCode,
                ActiveCountryNameRu: countryNameRu,
                LastError: _lastError,
                SimpleMode: _config.SimpleMode,
                WaitingForNetwork: !coreRunning && WaitingForNetwork,
                RecoveryIssue: TrayRecoveryIssue(coreRunning),
                UpdateReady: _updates.ReadyVersion,
                Starting: !coreRunning && Starting,
                AutostartEnabled: _autostart.IsCurrent);
        }
    }

    public TrayQuickSelectData GetTrayQuickSelectData()
    {
        lock (_snapshotLock)
        {
            var nodes = _subscriptions.Nodes;
            var countries = _subscriptions.Countries;
            var titles = _subscriptions.Profiles.Length > 1 ? _subscriptions.ProviderTitles() : null;
            Dictionary<string, ServerNode> byName = new(nodes.Count, StringComparer.Ordinal);
            foreach (ServerNode node in nodes)
            {
                byName.TryAdd(node.Name, node);
            }

            bool isPinnedMode = string.Equals(_config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase) &&
                                !string.IsNullOrWhiteSpace(_config.MainPinnedServer);

            List<TrayFavoriteServerItem> favorites = [];
            foreach (string favKey in _config.FavoriteServers)
            {
                if (favorites.Count >= 24)
                {
                    break;
                }

                if (!byName.TryGetValue(favKey, out ServerNode? node))
                {
                    continue;
                }

                string? providerTitle = titles is not null && titles.TryGetValue(node.ProviderId, out string? pt)
                    ? pt
                    : null;
                favorites.Add(new TrayFavoriteServerItem(
                    ServerKey: node.Name,
                    DisplayName: node.DisplayName,
                    CountryCode: node.CountryCode,
                    ProviderTitle: providerTitle,
                    PingMs: node.PingMs,
                    IsSelected: isPinnedMode && string.Equals(_config.MainPinnedServer, node.Name, StringComparison.Ordinal)));
            }

            List<TrayCountryItem> countryItems = new(Math.Min(countries.Count, 32));
            foreach (CountrySummary c in countries)
            {
                if (countryItems.Count >= 32)
                {
                    break;
                }

                countryItems.Add(new TrayCountryItem(
                    CountryCode: c.CountryCode,
                    CountryNameRu: c.CountryNameRu,
                    ServerCount: c.NodeCount,
                    BestPingMs: c.BestPingMs,
                    IsSelected: !isPinnedMode && string.Equals(_config.MainCountryCode, c.CountryCode, StringComparison.OrdinalIgnoreCase)));
            }

            ServerNode? activeNode = string.IsNullOrWhiteSpace(_routing.ActiveMainNode)
                ? null
                : byName.GetValueOrDefault(_routing.ActiveMainNode);
            string activeCc = activeNode?.CountryCode ?? _config.MainCountryCode;
            string activeNameRu = activeNode?.CountryNameRu
                ?? countries.FirstOrDefault(c => string.Equals(c.CountryCode, activeCc, StringComparison.OrdinalIgnoreCase))?.CountryNameRu
                ?? activeCc;

            return new TrayQuickSelectData(
                MainSelectionMode: _config.MainSelectionMode,
                MainCountryCode: _config.MainCountryCode,
                MainPinnedServer: _config.MainPinnedServer,
                ActiveCountryCode: activeCc,
                ActiveCountryNameRu: activeNameRu,
                HasNodes: nodes.Count > 0,
                FavoriteServers: favorites,
                Countries: countryItems);
        }
    }

    public AppStateSnapshot GetSnapshot()
    {
        Interlocked.Increment(ref _snapshotBuildCount);
        bool isElevated = CoreSessionService.IsProcessElevated();
        bool serviceModeAvailable = _core.IsServiceModeAvailable();

        lock (_snapshotLock)
        {
            bool coreRunning = IsCoreEffectivelyRunning;
            var titles = _subscriptions.ProviderTitles();
            return new AppStateSnapshot
            {
                Sequence = ++_snapshotSequence,
                RecoverableProfiles = _config.RecoveryCandidates?.Count ?? 0,
                LastSubscriptionCheck = _subscriptions.LastCheck,
                CustomDataFolder = _customDataFolder,
                InitialSetupPending = CanSetUpFirstConnection(_config),
                FirstRun = _firstRun && CanSetUpFirstConnection(_config) && !coreRunning &&
                    !_config.GuardEnabled && _subscriptions.Profiles.Length == 0 && _subscriptions.Nodes.Count == 0,
                CoreRunning = coreRunning,
                WaitingForNetwork = !coreRunning && WaitingForNetwork,
                Starting = !coreRunning && Starting,
                ConnectedSinceUtc = coreRunning && _config.MainVpnEnabled ? _core.ConnectedSinceUtc : null,
                ConnectionMode = ConnectionModes.Normalize(_config.ConnectionMode),
                ActiveConnectionMode = coreRunning
                    ? (_core.ActiveConnectionMode ?? ConnectionModes.Normalize(_config.ConnectionMode))
                    : null,
                SystemProxyActive = SystemProxyActive,
                SystemProxyPort = IsPreviewMode ? (coreRunning && IsSystemProxyMode ? _config.MixedPort : null) : _core.AppliedSystemProxyPort,
                SuggestSystemProxyFallback = !coreRunning && !IsSystemProxyMode && !_config.GuardEnabled && _core.SuggestSystemProxyFallback,
                IsElevated = isElevated,
                ServiceModeAvailable = serviceModeAvailable,
                IsSelfTestMode = IsSelfTestMode,
                IsPreviewMode = IsPreviewMode,
                Language = Language,
                MainVpnEnabled = _config.MainVpnEnabled,
                MainSelectionMode = _config.MainSelectionMode,
                MainCountryCode = _config.MainCountryCode,
                MainPinnedServer = _config.MainPinnedServer,
                MainRecovery = _config.MainRecovery.Copy(),
                SimpleMode = _config.SimpleMode,
                ExpiryReminders = _config.ExpiryReminders,
                Zapret = GetZapretStatus(serviceModeAvailable),
                GameServer = _config.GameServer,
                GameRegion = _config.GameRegion,
                GamePriority = _config.GamePriority,
                GamePriorityActive = _gamePriorityActive,
                RouteHealth = ReferenceEquals(_publishedRecovery, _routing.RecoveryRoutes) ? _routeHealth : [],
                ActiveMainNode = _routing.ActiveMainNode,
                MainBlocked = _routing.MainBlocked,
                MainAccessWithdrawn = _subscriptions.MainAccessWithdrawn,
                MainConfirmed = MainConfirmedForDisplay,
                MainDirect = _routing.MainDirect,
                SpecialRoutes = _routing.BuildSpecialRoutes(_config, _subscriptions.Countries),
                HotspotLteMode = _config.HotspotLteMode,
                PreferredHotspotInterface = _config.PreferredHotspotInterface,
                NetworkAdapters = [.. _adapters],
                AutostartEnabled = _autostart.IsCurrent,
                AutostartStatus = _autostart.Status,
                AutostartPreviousPath = _autostart.PreviousPath,
                AutostartPreviousVersion = _autostart.PreviousVersion,
                AutostartCurrentPath = _autostart.IsOther ? Environment.ProcessPath : null,
                CanMoveAutostart = _autostart.IsOther &&
                    (IsSystemProxyMode ? _autostart.Status == "otherRun" : serviceModeAvailable),
                GuardEnabled = _config.GuardEnabled,
                GuardState = _guard.State,
                StartMinimizedToTray = _config.StartMinimizedToTray,
                ChromeCompatibilityEnabled = _config.ChromeCompatibilityEnabled,
                ProviderRulesEnabled = _config.ProviderRulesEnabled,
                RuDirect = _ruDirect.Status(_config, coreRunning && _routing.RuDirectApplied),
                SpeedLimits = [.. _config.SpeedLimits],
                AdBlock = _adBlock.Status(_config, coreRunning && _routing.AdBlockApplied),
                DnsPreset = DnsSettings.NormalizePresetId(_config.DnsPreset),
                CustomDnsServers = [.. DnsSettings.SanitizeStoredCustomServers(_config.CustomDnsServers)],
                RegionalDnsPreset = PresetCatalog.Dns.NormalizeRegionalPresetId(_config.RegionalDnsPreset),
                DnsFakeIpEnabled = _config.DnsFakeIpEnabled,
                Ipv6Enabled = _config.Ipv6Enabled,
                AllowLanEnabled = _config.AllowLanEnabled,
                HideDeviceHwid = _config.HideDeviceHwid,
                TlsFragmentEnabled = _config.TlsFragmentEnabled,
                TlsFragmentPreset = AntiDpiSettings.NormalizeTlsFragmentPreset(_config.TlsFragmentPreset),
                TlsFragmentLength = _config.TlsFragmentLength,
                TlsFragmentInterval = _config.TlsFragmentInterval,
                EchEnabled = _config.EchEnabled,
                EchQueryServerName = _config.EchQueryServerName,
                EchConfig = _config.EchConfig,
                SmuxEnabled = _config.SmuxEnabled,
                SmuxProtocol = AntiDpiSettings.NormalizeSmuxProtocol(_config.SmuxProtocol),
                SmuxMaxConnections = AntiDpiSettings.NormalizeSmuxMaxConnections(_config.SmuxMaxConnections),
                SmuxPadding = _config.SmuxPadding,
                SmuxOnlyTcp = _config.SmuxOnlyTcp,
                MixedPort = _core.IsRunning ? _core.EffectiveRunningMixedPort(_config) : _config.MixedPort,
                AutoPingEnabled = _config.AutoPingEnabled,
                LastAutoPingAt = _ping.LastAutoPingAt,
                LastAutoPingCount = _ping.LastAutoPingCount,
                AutoUpdateSubscriptionEnabled = _config.AutoUpdateSubscriptionEnabled,
                AutoUpdateSubscriptionIntervalHours = NormalizeAutoUpdateSubscriptionIntervalHours(_config.AutoUpdateSubscriptionIntervalHours),
                FaceitMoscowWhitelistEnabled = _config.FaceitMoscowWhitelistEnabled,
                FaceitMoscowServer = _config.FaceitMoscowServer,
                FaceitFarServer = _config.FaceitFarServer,
                HasMoscowServers = _routing.HasMoscowServers,
                FaceitWebBlocked = _routing.FaceitWebBlocked,
                FaceitHasAutoFarUdpNodes = MihomoConfigGenerator.SelectFaceitFarUdpNodeNames(_subscriptions.Nodes).Count > 0,
                Subscription = _subscriptions.CurrentSubscription(_routing.ActiveMainNode, titles),
                Subscriptions = _subscriptions.BuildSubscriptionViews(titles),
                Countries = [.. _subscriptions.Countries],
                UserChains = [.. _config.UserChains],
                Servers = _subscriptions.CatalogServers(titles),
                FavoriteServers = [.. _config.FavoriteServers],
                Tunnels = [.. Cards(_cardOrder).Select(t => t.Clone())],
                GeminiConflicts = _routing.GeminiConflicts,
                CanUndoRoute = CanUndoRoute,
                TunnelPriority = [.. _config.Tunnels.Select(t => t.Id)],
                TunnelStatuses = _routing.CloneTunnelStatuses(),
                ForeignVpn = IsPreviewMode ? new ForeignVpnWarning() : _foreignVpn,
                ConfigWarnings = [.. _routing.ConfigWarnings],
                TotalUploadBytes = _radar.TotalUploadBytes,
                TotalDownloadBytes = _radar.TotalDownloadBytes,
                UploadSpeedBps = _radar.UploadSpeedBps,
                DownloadSpeedBps = _radar.DownloadSpeedBps,
                AppUpdate = _updates.GetSnapshot(),
                AppMaintenance = _config.AppMaintenance,
                OfferAppMaintenance = _config.OfferAppMaintenance && _config.AppMaintenance == "manual",
                SubscriptionRequestsPaused = _config.SubscriptionRequestsPaused,
                AppMaintenancePaused = _appMaintenancePaused,
                GeminiCalibration = _config.ManagedGoogle ? GoogleStatus() : _gemini.BuildStatusSnapshot(_config.GeminiCalibrationEnabled),
                CloudBackup = _cloudBackup.GetStatus(),
                RecentIssue = _lastIssue,
                LastError = _lastError,
                LastToast = _lastToast
            };
        }
    }

    public Task ExportBackupAsync(string path) => _backup.ExportBackupAsync(path);
    public (SettingsBackup Backup, BackupSummary Summary) InspectBackup(string? path) => _backup.InspectBackup(path);
    public Task<AppStateSnapshot> RestoreBackupAsync(SettingsBackup backup, CancellationToken ct = default) =>
        _backup.RestoreBackupAsync(backup, ct);
    public Task<AppStateSnapshot> SaveCloudBackupConfigAsync(CloudBackupSaveRequest request, CancellationToken ct = default) =>
        _cloudBackup.SaveConfigAsync(request, ct);
    public Task<AppStateSnapshot> ClearCloudBackupConfigAsync(CancellationToken ct = default) =>
        _cloudBackup.ClearConfigAsync(ct);
    public Task<CloudBackupTestResult> TestCloudBackupAsync(CloudBackupSaveRequest? draft = null, CancellationToken ct = default) =>
        _cloudBackup.TestConnectionAsync(draft, ct);
    public Task<AppStateSnapshot> UploadCloudBackupAsync(CancellationToken ct = default) =>
        _cloudBackup.UploadBackupAsync(ct);
    public Task<(SettingsBackup Backup, BackupSummary Summary)> InspectCloudBackupAsync(CancellationToken ct = default) =>
        _cloudBackup.InspectCloudBackupAsync(ct);
    public async Task<AppStateSnapshot> RestoreCloudBackupAsync(SettingsBackup backup, CancellationToken ct = default)
    {
        await _backup.RestoreBackupAsync(backup, ct).ConfigureAwait(false);
        _cloudBackup.RecordRestoreCompleted(backup);
        return EmitState();
    }

    public Task<AppStateSnapshot> ManageSubscriptionAsync(SubscriptionChange change, CancellationToken ct = default) =>
        _subscriptions.ManageSubscriptionAsync(change, ct);
    public Task<AppStateSnapshot> RefreshSubscriptionAsync(string? overrideUrl = null, CancellationToken ct = default) =>
        _subscriptions.RefreshSubscriptionAsync(overrideUrl, ct);
    public Task<AppStateSnapshot> SetSubscriptionUrlAsync(string url, CancellationToken ct = default) =>
        _subscriptions.SetSubscriptionUrlAsync(url, ct);
    public Task<AppStateSnapshot> SetAutoUpdateSubscriptionAsync(bool enabled, int? intervalHours = null,
        CancellationToken ct = default) =>
        _subscriptions.SetAutoUpdateSubscriptionAsync(enabled, intervalHours, ct);

    public async Task PingAtStandaloneLaunchAsync(CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!Starting && !WaitingForNetwork && !_core.IsSystemProxyApplied && !_foreignVpn.HasConflict)
                _ping.StartAutoPingLoop(standalone: true);
        }
        finally { _opLock.Release(); }
    }

    public PingProgress? GetPingRunStatus() => _ping.GetPingRunStatus();
    public Task<string> StartPingRunAsync(string runId, string[] names) => _ping.StartPingRunAsync(runId, names);
    public void CancelPingRun(string runId) => _ping.CancelPingRun(runId);
    public Task<int?> PingServerAsync(string name, CancellationToken ct = default) => _ping.PingServerAsync(name, ct);
    public Task<AppStateSnapshot> PingCountryServersAsync(string? countryCode = null, CancellationToken ct = default) =>
        _ping.PingCountryServersAsync(countryCode, ct);
    public Task<AppStateSnapshot> PingServersBatchAsync(IReadOnlyList<string> names, CancellationToken ct = default) =>
        _ping.PingServersBatchAsync(names, ct);

    public Task<List<RunningAppInfo>> GetRunningAppsAsync(CancellationToken ct = default) =>
        Task.Run(RunningAppsScanner.Scan, ct);

    public Task<List<RadarItem>> GetRadarAsync(CancellationToken ct = default) => _radar.GetRadarAsync(ct);

    public bool IsUiStreamingActive => _radar.IsUiStreamingActive;
    public void SetUiStreamingActive(bool active) => _radar.SetUiStreamingActive(active);

    public Task<TrafficReport> GetTrafficAsync(bool year, CancellationToken ct = default) =>
        _insights.GetTrafficAsync(year, ct);
    public Task ClearTrafficAsync(CancellationToken ct = default) => _insights.ClearTrafficAsync(ct);
    public Task<string> StartDnsAsync(CancellationToken ct = default) => _insights.StartDnsAsync(ct);
    public Task<DnsQuery[]?> GetDnsAsync(Guid watch, long after, CancellationToken ct = default) =>
        _insights.GetDnsAsync(watch, after, ct);
    public Task StopDnsAsync(Guid watch) => _insights.StopDnsAsync(watch);

    public Task<AppStateSnapshot> SetGuardAsync(bool enabled, CancellationToken ct = default) =>
        _guard.SetGuardAsync(enabled, ct);

    public Task<AppStateSnapshot> SetGeminiCalibrationSettingsAsync(bool enabled, CancellationToken ct = default) =>
        _gemini.SetSettingsAsync(enabled, ct);
    public Task<AppStateSnapshot> RunGeminiCalibrationNowAsync(CancellationToken ct = default) =>
        _gemini.RunCalibrationNowAsync(ct);
    internal Task<GeminiWatchdogOutcome> RunGeminiWatchdogTickAsync(CancellationToken ct = default) =>
        _gemini.RunWatchdogTickAsync(ct);

    public Task<AppStateSnapshot> CheckForUpdatesAsync(CancellationToken ct = default) =>
        _updates.CheckForUpdatesAsync(ct);
    public Task<AppStateSnapshot> DownloadAppUpdateAsync(CancellationToken ct = default) => DownloadAndScheduleAsync(ct, background: false);
    public AppStateSnapshot CancelAppUpdate() => _updates.CancelDownload();
    public AppStateSnapshot RetryAppInstall(string error) => _updates.RetryInstall(error);

    public async Task CaptureUpdateProfilesAsync(PreparedAppUpdate prepared, CancellationToken ct = default,
        bool returnToTray = false)
    {
        using var profiles = await _subscriptions.LockProfilesAsync(ct).ConfigureAwait(false);
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await Task.Run(() => _configStore.WithCurrentIndex(_config, saved =>
                new UpdateProfileCheckpoint(_baseDataDir).Capture(prepared.ParentPid, prepared.Version,
                    saved, _subscriptions.Profiles, returnToTray), prepared.ParentPid), ct).ConfigureAwait(false);
        }
        finally { _opLock.Release(); }
    }

    public void DiscardUpdateProfiles(PreparedAppUpdate prepared)
    {
        _configStore.EndHandoff(prepared.ParentPid);
        new UpdateProfileCheckpoint(_baseDataDir).Discard(prepared.ParentPid);
    }

    public bool HasScheduledUpdate => _autostart.IsCurrent && _updates.Scheduled;

    public async Task<AppStateSnapshot> ScheduleUpdateAsync(bool enabled, string version, string digest, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try { return await _updates.ScheduleAsync(enabled, version, digest, _autostart.IsCurrent, ct).ConfigureAwait(false); }
        finally { _opLock.Release(); }
    }

    public Task<PreparedAppUpdate?> PrepareAppUpdateAsync(CancellationToken ct = default, long? startup = null,
        UpdatePackage? selected = null)
    {
        if (startup.HasValue && (!HasScheduledUpdate || _foreignVpn.HasConflict || IsCoreEffectivelyRunning))
            return Task.FromResult<PreparedAppUpdate?>(null);
        return _updates.PrepareAppUpdateAsync(ct, startup, selected);
    }
    public AppStateSnapshot MarkUpdateFailed(string errorMessage) => _updates.MarkUpdateFailed(errorMessage);

    public static int NormalizeAutoUpdateSubscriptionIntervalHours(int hours) =>
        SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(hours);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _core.UnexpectedExit -= OnSupervisorUnexpectedExit;
        BackgroundChecks.Cancel(_lifecycleCts);
        BackgroundChecks.WaitForStop(_priorityLoop, TimeSpan.FromSeconds(1));
        BackgroundChecks.WaitForStop(ShutdownVpsAsync(), TimeSpan.FromSeconds(2));
        BackgroundChecks.WaitForStop(_zapretRestore, TimeSpan.FromSeconds(1));
        BackgroundChecks.WaitForStop(_zapretWatch, TimeSpan.FromSeconds(1));
        StopRecovery();
        BackgroundChecks.WaitForStop(_recoveryTask, TimeSpan.FromSeconds(2));
        DisposeSmartRules();
        BackgroundChecks.WaitForStop(_appMaintenanceTask, TimeSpan.FromSeconds(2));

        Task? pendingExit;
        lock (_unexpectedExitLock)
        {
            pendingExit = _pendingUnexpectedExitTask;
            _pendingUnexpectedExitTask = null;
        }
        BackgroundChecks.WaitForStop(pendingExit, TimeSpan.FromSeconds(1.5));

        _core.RestoreSystemProxyBestEffort();
        _guard.StopAsync().GetAwaiter().GetResult();
        _gemini.Dispose();
        _subscriptions.StopAutoUpdateLoop();
        _ping.Dispose();
        _radar.Dispose();
        _insights.Dispose();
        _updates.Dispose();
        _cloudBackup.Dispose();
        _subscriptions.Dispose();
        _core.Dispose();
        _lifecycleCts.Dispose();
        _opLock.Dispose();
    }

    private async Task<GeneratedMihomoConfig> RegenerateAndHotReloadIfRunningAsync(
        CancellationToken ct,
        GeneratedMihomoConfig? generated = null,
        bool reprobeTunInterface = false,
        bool force = false)
    {
        bool preferredInterfaceIsUp = GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface);
        generated ??= MihomoConfigGenerator.Generate(
            _config,
            _subscriptions.Nodes,
            enableTun: EffectiveEnableTun,
            preferredInterfaceIsUp: preferredInterfaceIsUp,
            overrideMixedPort: _core.ActiveMixedPortOverride,
            overrideApiPort: _core.ActiveApiPortOverride,
            overrideProbePorts: _core.ActiveProbePorts.Count > 0 ? _core.ActiveProbePorts : null,
            overrideApiSecret: _core.ActiveApiSecretOverride);
        if (!_core.IsRunning)
        {
            _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries);
            return generated;
        }

        await _core.ValidateAndHotReloadAsync(
            generated,
            _config,
            preferredInterfaceIsUp,
            reprobeTunInterface,
            force,
            beforeHotReloadAsync: _guard.IsMonitoring ? () => _guard.StopAsync(required: true) : null,
            ct).ConfigureAwait(false);
        await VerifyLivePlanAsync(_config, generated, syncSelectors: true, ct).ConfigureAwait(false);
        await UpdateGeneratedAndRefreshActiveAsync(generated, ct).ConfigureAwait(false);
        _guard.Start();
        _radar.NotifyRouteChanged();
        return generated;
    }

    private GeneratedMihomoConfig GenerateConfigForCurrentRuntime(AppConfig? config = null, bool? interfaceUp = null) =>
        MihomoConfigGenerator.Generate(
            config ?? _config,
            _subscriptions.Nodes,
            enableTun: EffectiveEnableTun,
            preferredInterfaceIsUp: interfaceUp ?? GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface: false),
            overrideMixedPort: _core.ActiveMixedPortOverride,
            overrideApiPort: _core.ActiveApiPortOverride,
            overrideProbePorts: _core.ActiveProbePorts.Count > 0 ? _core.ActiveProbePorts : null,
            overrideApiSecret: _core.ActiveApiSecretOverride);

    private void UpdatePreviewGeneratedStatus()
    {
        GeneratedMihomoConfig preview = MihomoConfigGenerator.Generate(
            _config,
            _subscriptions.Nodes,
            enableTun: EffectiveEnableTun,
            preferredInterfaceIsUp: IsPreferredHotspotInterfaceUp());
        _routing.UpdateGeneratedStatus(preview, _config, _subscriptions.Nodes, _subscriptions.Countries);
    }

    private async Task UpdateGeneratedAndRefreshActiveAsync(GeneratedMihomoConfig generated, CancellationToken ct)
    {
        _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries);
        await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
            .ConfigureAwait(false);
    }

    private async Task RestartCoreAfterGuardChangeAsync()
    {
        bool preferredInterfaceIsUp = IsPreferredHotspotInterfaceUp();
        await _core.RestartCoreForGuardChangeAsync(
            _config,
            _subscriptions.Nodes,
            preferredInterfaceIsUp,
            generated => _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries))
            .ConfigureAwait(false);
        await _routing.RefreshActiveNodeFromApiAsync(
            _core, _config, _subscriptions.Nodes, _subscriptions.Countries, CancellationToken.None)
            .ConfigureAwait(false);
    }

    private Task OnBeforeCatalogReloadAsync(CancellationToken _) =>
        _ping.PrepareForCatalogReloadAsync(AppLocalization.T("ping.reason.catalogReloaded"));

    private async Task OnCatalogReloadCommittedAsync(
        AppConfig oldConfig,
        AppConfig proposed,
        IReadOnlyList<ServerNode> nodes,
        IReadOnlySet<string> modifiedNodes,
        CancellationToken ct)
    {
        if (_core.IsRunning && !oldConfig.SpeedLimits.SequenceEqual(proposed.SpeedLimits))
        {
            var api = _core.ApiClient ?? throw new InvalidOperationException(AppLocalization.T("limits.failed"));
            await api.SetSpeedLimitsAsync(ActiveSpeedLimits(proposed.SpeedLimits), ct).ConfigureAwait(false);
        }
        if (!IsPreviewMode) proposed.Google = new();
        bool forceReload = oldConfig.AllowLanEnabled != proposed.AllowLanEnabled;
        GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct, force: forceReload)
            .ConfigureAwait(false);
        await _routing.CloseMainConnectionsBestEffortAsync(
            _core.ApiClient,
            _core.IsRunning,
            proposed,
            generated.AllSelectorTargets(proposed.Tunnels),
            ct,
            modifiedNodes).ConfigureAwait(false);
        _gemini.PruneUnavailableNodes(RecoveryRoute.AutomaticServices(proposed, nodes));
    }

    private async Task OnCatalogRollbackReloadAsync()
    {
        try
        {
            await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false);
            if (_core.ApiClient is { } api)
                await api.SetSpeedLimitsAsync(ActiveSpeedLimits(_config.SpeedLimits), CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception rollback)
        {
            await FailClosedAsync().ConfigureAwait(false);
            throw new InvalidOperationException(_lastError, rollback);
        }
    }

    private void OnPostBackupRestoreSync()
    {
        if (AppLanguages.IsSupported(_config.Language))
        {
            AppLocalization.SetDefaultLanguage(_config.Language);
        }
        _foreignVpn = ForeignVpnDetector.RebuildSummary(_foreignVpn);
        _routing.RefreshLocalizedMetadata(GenerateConfigForCurrentRuntime(), _config, _subscriptions.Nodes, _subscriptions.Countries);
        _ping.StartAutoPingLoop();
        RescheduleBackgroundMaintenance();
        _gemini.SyncAfterBackupRestore();
        QueueSmartUpdates();
    }

    private void OnPingsCommitted(IReadOnlyList<ServerNode> catalog)
    {
        RunInStateLock(() =>
        {
            _subscriptions.RebuildCountries(catalog);
            _routing.RefreshTunnelStatusMetadata(_config, _subscriptions.Nodes, _subscriptions.Countries);
        });
        NotifyStateChanged();
    }

    private object BuildTelemetryPayload(
        long? sampledAt,
        long uploadSpeedBps,
        long downloadSpeedBps,
        long totalUploadBytes,
        long totalDownloadBytes) => RunInStateLock(() => new
        {
            // A sample is a delta from a full snapshot, never a new snapshot.
            sequence = _snapshotSequence,
            systemProxyActive = SystemProxyActive,
            sampledAt,
            uploadSpeedBps,
            downloadSpeedBps,
            totalUploadBytes,
            totalDownloadBytes,
            activeMainNode = _routing.ActiveMainNode,
            mainBlocked = _routing.MainBlocked,
            mainConfirmed = MainConfirmedForDisplay,
            mainDirect = _routing.MainDirect,
            specialRoutes = _routing.BuildSpecialRoutes(_config, _subscriptions.Countries),
            tunnelStatuses = _routing.CloneTunnelStatuses()
        });

    private int? GetRunningMixedPortOrNull() => _core.IsRunning ? _core.EffectiveRunningMixedPort(_config) : null;

    private string NodeLabel(string? id) =>
        _subscriptions.NodeLabel(id, target => _routing.HumanizeTargetName(target, _config, _subscriptions.Countries));

    private bool GetEffectivePreferredHotspotInterfaceIsUp(bool reprobeTunInterface) =>
        _core.GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface, IsPreferredHotspotInterfaceUp);

    private bool IsPreferredHotspotInterfaceUp() =>
        RoutingEngine.IsPreferredHotspotInterfaceUp(_config, _adapters);

    private void OnSupervisorUnexpectedExit(int exitCode, string recentLog)
    {
        if (_disposed)
        {
            return;
        }

        long exitedGeneration = _core.SessionGeneration;

        // Ignore an exit delivered after another session started.
        if (_core.IsRunning) return;
        _ping.CancelActiveRunNonBlocking(AppLocalization.T("ping.reason.coreStopped"));

        Task handler = HandleUnexpectedExitSerializedAsync(exitCode, exitedGeneration);
        lock (_unexpectedExitLock)
        {
            _pendingUnexpectedExitTask = handler;
        }
    }

    internal Task WaitForPendingUnexpectedExitForTestsAsync()
    {
        lock (_unexpectedExitLock)
        {
            return _pendingUnexpectedExitTask ?? Task.CompletedTask;
        }
    }

    internal async Task SimulateIsolatedCoreLossForTestsAsync()
    {
        if (!IsSelfTestMode || EffectiveEnableTun || !_core.IsRunning) throw new InvalidOperationException();
        await _core.StopSupervisorOnlyAsync().ConfigureAwait(false);
        OnSupervisorUnexpectedExit(1, string.Empty);
    }

    internal void SimulateUnexpectedExitForTests(int exitCode) =>
        OnSupervisorUnexpectedExit(exitCode, string.Empty);

    internal void SetGuardEnabledForTests(bool enabled) =>
        RunInStateLock(() => _config.GuardEnabled = enabled);

    private async Task HandleUnexpectedExitSerializedAsync(int exitCode, long exitedGeneration)
    {
        int? restart = null;
        CancellationToken ct;
        try
        {
            ct = _lifecycleCts.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        try
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            return;
        }

        try
        {
            if (_disposed || _core.SessionGeneration != exitedGeneration || _core.IsRunning)
            {
                return;
            }

            ConnectionProgress?.Invoke(ConnectionStage.CoreExit, exitCode, null);
            _core.ResetAfterUnexpectedExit();
            StopRecovery();
            await _guard.HandleUnexpectedCoreExitAsync().ConfigureAwait(false);
            _gemini.OnCoreStoppedOrCrashed();
            _ping.StopAutoPingLoop();
            _radar.StopPolling();
            _radar.ResetSpeeds();

            // The core log may contain hosts or a proxy URI. Keep it out of IPC.
            string msg = _core.IsSystemProxyApplied ? AppLocalization.T("proxy.restoreFailed") : AppLocalization.F("controller.coreUnexpectedExit", exitCode);

            long now = Environment.TickCount64;
            // Do not turn a crash loop into repeated UAC, startup or proxy changes.
            // A successful explicit start is required before scheduling any repair.
            if (!_core.IsSystemProxyApplied && _connectedRequest == Volatile.Read(ref _connectionRequests) &&
                (_lastCrashRestart == null || now - _lastCrashRestart >= TimeSpan.FromMinutes(5).TotalMilliseconds) &&
                (!IsSelfTestMode || RecoveryProbeForTests != null) &&
                (IsSelfTestMode || IsSystemProxyMode || CoreSessionService.IsProcessElevated() ||
                    CoreServiceClient.IsInstalledInProgramFiles() && CoreServiceClient.IsServiceRunning()))
            {
                restart = _connectedRequest;
                _lastCrashRestart = now;
                Volatile.Write(ref _scheduledRestart, _connectedRequest);
            }
            RunInStateLock(() => _lastError = _crashMessage = msg);
            if (restart == null) EmitToast("error", msg);
            NotifyStateChanged();
        }
        catch (Exception ex) when (_disposed && ex is OperationCanceledException or ObjectDisposedException)
        {
            // Ignore shutdown races during disposal.
        }
        finally
        {
            try { _opLock.Release(); } catch (ObjectDisposedException) { }
        }

        if (restart is not int request) return;
        try
        {
            await Task.Delay(RouteRecovery.RetryMs, ct).ConfigureAwait(false);
            if (request != Volatile.Read(ref _connectionRequests) || _disposed || _core.SessionGeneration != exitedGeneration) return;
            await WaitForNetworkAsync(request, ct, startIfOnline: true, unattended: true).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception) when (_lastError != null || _disposed)
        {
            // The start path has already reported the conflict or error.
        }
        finally
        {
            if (Interlocked.CompareExchange(ref _scheduledRestart, -1, request) == request &&
                !_disposed && request == Volatile.Read(ref _connectionRequests)) NotifyStateChanged();
        }
    }

    private void RunInStateLock(Action action)
    {
        lock (_snapshotLock)
        {
            action();
        }
    }

    private T RunInStateLock<T>(Func<T> func)
    {
        lock (_snapshotLock)
        {
            return func();
        }
    }

    // Only a cause category and the first observation time are kept in
    // memory, including while the WebView sleeps. A retry is not a new incident.
    private void ObserveConnectionIssue()
    {
        if (_appMaintenancePaused == "vpn" && IsCoreEffectivelyRunning && MainConfirmedForDisplay &&
            _config.MainVpnEnabled && !_routing.MainBlocked && !_routing.MainDirect)
            RecheckPausedMaintenance("vpn");
        lock (_snapshotLock)
        {
            string? cause = TrayRecoveryIssue(IsCoreEffectivelyRunning);
            if (cause is "retrying" or "failed") cause = "route";
            if (_lastError != null && _foreignVpn.HasConflict) cause = "conflict";
            if (_guard.State == "error") cause = "guard";
            if (cause is null or "empty" or "route")
            {
                foreach (var e in _subscriptions.Profiles)
                {
                    if (!e.Profile.Enabled) continue;
                    if (e.StorageStatus is not (null or "recovered")) { cause = "storage"; break; }
                    if (e.Profile.Meta.DeviceLimitReached || e.Profile.Meta.AccessIssue == "DEVICE_LIMIT")
                        { cause = "device"; break; }
                    if (e.Profile.AccessWithdrawn) { cause = "access"; break; }
                    if (e.Profile.Meta.HwidConsentNeeded) { cause = "consent"; break; }
                    if (e.Profile.Meta.LastError != null) cause ??= "subscription";
                }
            }
            if (_lastError != null) cause ??= "unknown";
            if (cause == null)
            {
                // Starting a retry alone does not resolve a previous failure.
                if (Starting && !IsCoreEffectivelyRunning) return;
                if (_lastIssue is { Active: true }) _lastIssue = _lastIssue with { Active = false };
            }
            else if (_lastIssue is not { Active: true } || _lastIssue.Kind != cause)
                _lastIssue = new(cause, DateTimeOffset.UtcNow, true);
        }
    }

    private void NotifyStateChanged()
    {
        ObserveConnectionIssue();
        TrayStateChanged?.Invoke(GetTrayState());
        if (StateChanged is { } handler)
        {
            handler.Invoke(GetSnapshot());
        }
    }

    private AppStateSnapshot EmitState()
    {
        ObserveConnectionIssue();
        TrayStateChanged?.Invoke(GetTrayState());
        AppStateSnapshot snap = GetSnapshot();
        StateChanged?.Invoke(snap);
        return snap;
    }

    private void EmitToast(string level, string message)
    {
        RunInStateLock(() => _lastToast = message);
        ToastEmitted?.Invoke(level, message);
    }
}
