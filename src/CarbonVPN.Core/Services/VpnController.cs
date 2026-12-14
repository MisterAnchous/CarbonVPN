using System.IO.Pipes;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Thin composition root and lifecycle coordinator for CarbonVPN.
/// Delegates core process supervision, routing/split-tunneling, subscriptions,
/// ping/probe orchestration, live radar, traffic/DNS insights, Guard protection,
/// Google Gemini calibration, backups, and self-updates to independent services.
/// </summary>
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
    private string? _lastToast;
    private long _snapshotBuildCount;
    private volatile bool _disposed;

    public event Action<object>? TelemetryUpdated;
    public event Action<AppStateSnapshot>? StateChanged;
    public event Action<TrayState>? TrayStateChanged;
    public event Action<List<RadarItem>>? RadarUpdated;
    public event Action<string, string>? ToastEmitted;
    public event Action<PingProgress>? PingUpdated;

    public long SnapshotBuildCount => Interlocked.Read(ref _snapshotBuildCount);
    public long RadarBackgroundLoopWakeCount => _radar.BackgroundLoopWakeCountForTests;
    internal long SnapshotBuildCountForTests => SnapshotBuildCount;
    internal TimeSpan RadarHiddenBackgroundInterval
    {
        get => _radar.HiddenBackgroundInterval;
        set => _radar.HiddenBackgroundInterval = value;
    }
    internal TimeSpan RadarActiveUiPollInterval
    {
        get => _radar.ActiveUiPollInterval;
        set => _radar.ActiveUiPollInterval = value;
    }
    internal long RadarBackgroundLoopWakeCountForTests => RadarBackgroundLoopWakeCount;
    internal TimeSpan RemoteCoreFallbackPollInterval
    {
        get => _core.RemoteFallbackPollInterval;
        set => _core.RemoteFallbackPollInterval = value;
    }
    internal TimeSpan RemoteCoreErrorRetryInterval
    {
        get => _core.RemoteErrorRetryInterval;
        set => _core.RemoteErrorRetryInterval = value;
    }
    internal int RemoteCoreStatusPollCountForTests => _core.RemoteStatusPollCountForTests;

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

    internal TimeSpan GeminiWatchdogInterval
    {
        get => _gemini.WatchdogInterval;
        set => _gemini.WatchdogInterval = value;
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
            GetActiveMainNode = () => _routing.ActiveMainNode,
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
            GetNodes = () => _config.UserChains.Count == 0 ? _subscriptions.Nodes :
                _subscriptions.Nodes.FindAll(node => node.Chain == null),
            NodeLabel = NodeLabel,
            IsCoreRunning = () => _core.IsRunning,
            GetLiveApiClient = () => _core.ApiClient,
            GetActiveProbePorts = () => _core.ActiveProbePorts,
            GetActivePrimaryProbePort = () => _core.ActivePrimaryProbePort,
            AcquireOpLockAsync = ct => _opLock.WaitAsync(ct),
            ReleaseOpLock = () => _opLock.Release(),
            GenerateConfigForCurrentRuntime = () => GenerateConfigForCurrentRuntime(),
            UpdatePreviewStatus = UpdatePreviewGeneratedStatus,
            RegenerateAndHotReloadAsync = (ct, generated) => RegenerateAndHotReloadIfRunningAsync(ct, generated),
            SwitchSmartGoogleAiSelectorAsync = (node, ct) =>
                _core.SwitchSelectorAsync(MihomoConfigGenerator.SmartGoogleAiGroupName, node, ct),
            UpdateGeneratedAndRefreshActiveAsync = UpdateGeneratedAndRefreshActiveAsync,
            CloseSmartGoogleAiConnectionsAsync = (includeMatchingSelectors, ct) =>
                _routing.CloseSmartGoogleAiConnectionsBestEffortAsync(
                    _core.ApiClient, _core.IsRunning, includeMatchingSelectors, ct),
            EmitState = EmitState,
            NotifyStateChanged = NotifyStateChanged,
            EmitToast = EmitToast
        });

        _updates = new AppUpdateCoordinator(
            isPreviewMode: () => IsPreviewMode,
            isSelfTestMode: () => IsSelfTestMode,
            isCoreRunning: () => _core.IsRunning,
            getRunningMixedPort: GetRunningMixedPortOrNull,
            emitState: EmitState);

        _ping.PingUpdated += progress => PingUpdated?.Invoke(progress);
        _radar.RadarUpdated += items => RadarUpdated?.Invoke(items);
        _radar.TelemetryUpdated += payload => TelemetryUpdated?.Invoke(payload);
        _core.UnexpectedExit += OnSupervisorUnexpectedExit;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _core.ConfigureStartupBackends();

            _firstRun = !File.Exists(_configStore.ConfigPath);
            _config = _configStore.Load();
            if (AppLanguages.IsSupported(_config.Language))
            {
                AppLocalization.SetDefaultLanguage(_config.Language);
            }
            _cloudBackup.LoadStatus();
            RunInStateLock(() =>
            {
                _ruDirect.Set(_config, _ruDirect.Load());
                _adBlock.Set(_config, _adBlock.Load());
                _guard.ReadState();
                if (_config.GuardEnabled && IsSystemProxyMode)
                {
                    // WFP Guard requires TUN; never leave conflicting persisted mode.
                    _config.ConnectionMode = ConnectionModes.Tun;
                    _configStore.Save(_config);
                }

                (bool autoEnabled, bool startMin) = AutostartService.GetStatus();
                _config.AutostartEnabled = autoEnabled;
                if (autoEnabled)
                {
                    _config.StartMinimizedToTray = startMin;
                }

                _subscriptions.LoadCatalog(_configStore);
                _gemini.RestorePersistedActiveNodeOnStartup(_config, _subscriptions.Nodes, _configStore);
            });

            List<AdapterCandidate> probedAdapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning detectedForeign = ForeignVpnDetector.Detect(_core.ProcessId, _core.RuntimeDir);
            RunInStateLock(() =>
            {
                _adapters = probedAdapters;
                _foreignVpn = detectedForeign;
            });

            UpdatePreviewGeneratedStatus();
            RescheduleBackgroundMaintenance();
        }
        finally
        {
            _opLock.Release();
        }

        NotifyStateChanged();
    }

    public async Task<AppStateSnapshot> RecheckEnvironmentAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning foreignVpn = ForeignVpnDetector.Detect(_core.ProcessId, _core.RuntimeDir);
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
                MainConfirmed: IsPreviewMode || _routing.MainConfirmed,
                MainDirect: _routing.MainDirect,
                GuardEnabled: _config.GuardEnabled,
                GuardState: _guard.State,
                ConnectionMode: ConnectionModes.Normalize(_config.ConnectionMode),
                Language: Language,
                MainSelectionMode: _config.MainSelectionMode,
                MainCountryCode: _config.MainCountryCode,
                MainPinnedServer: _config.MainPinnedServer,
                ActiveMainNode: activeMainNode,
                ActiveCountryCode: countryCode,
                ActiveCountryNameRu: countryNameRu,
                LastError: _lastError);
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
                FirstRun = _firstRun && !IsSelfTestMode && !IsPreviewMode && !coreRunning &&
                    !_config.GuardEnabled && _subscriptions.Profiles.Length == 0 && _subscriptions.Nodes.Count == 0,
                CoreRunning = coreRunning,
                ConnectedSinceUtc = coreRunning && _config.MainVpnEnabled ? _core.ConnectedSinceUtc : null,
                ConnectionMode = ConnectionModes.Normalize(_config.ConnectionMode),
                ActiveConnectionMode = coreRunning
                    ? (_core.ActiveConnectionMode ?? ConnectionModes.Normalize(_config.ConnectionMode))
                    : null,
                SystemProxyActive = coreRunning && (IsPreviewMode ? IsSystemProxyMode : _core.IsSystemProxyApplied),
                SystemProxyPort = coreRunning && IsSystemProxyMode
                    ? (IsPreviewMode ? _config.MixedPort : _core.AppliedSystemProxyPort)
                    : null,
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
                ActiveMainNode = _routing.ActiveMainNode,
                MainBlocked = _routing.MainBlocked,
                MainConfirmed = IsPreviewMode || _routing.MainConfirmed,
                MainDirect = _routing.MainDirect,
                SpecialRoutes = _routing.BuildSpecialRoutes(_config, _subscriptions.Countries),
                HotspotLteMode = _config.HotspotLteMode,
                PreferredHotspotInterface = _config.PreferredHotspotInterface,
                NetworkAdapters = [.. _adapters],
                AutostartEnabled = _config.AutostartEnabled,
                GuardEnabled = _config.GuardEnabled,
                GuardState = _guard.State,
                StartMinimizedToTray = _config.StartMinimizedToTray,
                ChromeCompatibilityEnabled = _config.ChromeCompatibilityEnabled,
                ProviderRulesEnabled = _config.ProviderRulesEnabled,
                RuDirect = _ruDirect.Status(_config, coreRunning && _routing.RuDirectApplied),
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
                GeminiCalibration = _gemini.BuildStatusSnapshot(_config.GeminiCalibrationEnabled),
                CloudBackup = _cloudBackup.GetStatus(),
                LastError = _lastError,
                LastToast = _lastToast
            };
        }
    }

    public Task<AppStateSnapshot> StartCoreAsync(bool bypassForeignCheck = false, CancellationToken ct = default) =>
        StartCoreCoreAsync(bypassForeignCheck, ct).ContinueWith(
            t =>
            {
                t.GetAwaiter().GetResult();
                return GetSnapshot();
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

    public async Task<TrayState> StartCoreForTrayAsync(bool bypassForeignCheck = false, CancellationToken ct = default)
    {
        await StartCoreCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task StartCoreCoreAsync(bool bypassForeignCheck, CancellationToken ct)
    {
        bool shouldTriggerInitialGeminiCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode)
            {
                _core.StartPreview(_config);
                _lastError = null;
                EmitToast("info", AppLocalization.T("controller.previewStarted"));
                NotifyStateChanged();
                return;
            }

            if (_core.IsRunning)
            {
                NotifyStateChanged();
                return;
            }

            _core.EnsureSelfTestBackendIfNeeded();
            RunInStateLock(() => _lastError = null);
            _core.ClearFallbackSuggestion();
            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning foreignVpn = ForeignVpnDetector.Detect(_core.ProcessId, _core.RuntimeDir);
            RunInStateLock(() =>
            {
                _adapters = adapters;
                _foreignVpn = foreignVpn;
            });

            if (_foreignVpn.BlocksStart(bypassForeignCheck, enableTun: EffectiveEnableTun))
            {
                RunInStateLock(() => _lastError = _foreignVpn.Summary);
                EmitToast("warning", _foreignVpn.Summary);
                NotifyStateChanged();
                return;
            }

            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStarting")).ConfigureAwait(false);
            await _ping.StopProbeSupervisorAsync().ConfigureAwait(false);
            if (!IsSelfTestMode) _core.CleanupOrphanedOwnMihomoProcesses(_ping.ProbeProcessId);

            await _subscriptions.EnsureNodesLoadedForStartAsync(ct).ConfigureAwait(false);

            (_, bool useSystemProxy) = await _core.StartCoreProcessAsync(
                _config,
                _subscriptions.Nodes,
                IsPreferredHotspotInterfaceUp(),
                generated => _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries),
                ct).ConfigureAwait(false);

            await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
                .ConfigureAwait(false);
            _guard.Start();
            _radar.StartPolling();
            if (_config.AutoPingEnabled)
            {
                _ping.StartAutoPingLoop();
            }

            (shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck) = _gemini.OnCoreStarted(_config);

            EmitToast("success", IsSelfTestMode
                ? AppLocalization.T("controller.startedSelfTest")
                : useSystemProxy
                    ? AppLocalization.T("controller.startedSystemProxy")
                    : AppLocalization.T("controller.startedTun"));
            NotifyStateChanged();
        }
        catch (Exception ex)
        {
            string safeErr = CoreErrorSanitizer.SanitizeUiError(ex.Message);
            RunInStateLock(() => _lastError = safeErr);
            _core.RecordStartFailure(_config, ex);
            EmitToast("error", AppLocalization.F("controller.startFailed", safeErr));
            NotifyStateChanged();
            throw;
        }
        finally
        {
            _opLock.Release();
            _gemini.ExecutePostStartActions(shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck);
        }
    }

    public async Task<AppStateSnapshot> StopCoreAsync(CancellationToken ct = default)
    {
        await StopCoreCoreAsync(ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> StopCoreForTrayAsync(CancellationToken ct = default)
    {
        await StopCoreCoreAsync(ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task StopCoreCoreAsync(CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode)
            {
                _core.StopPreview();
                _radar.ResetSpeeds();
                _lastError = null;
                EmitToast("info", AppLocalization.T("controller.previewStopped"));
                NotifyStateChanged();
                return;
            }

            // Restore Windows System Proxy BEFORE stopping mihomo so apps never hit a dead loopback port.
            _core.RestoreSystemProxyBestEffort();
            await _guard.StopAsync().ConfigureAwait(false);
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStopped")).ConfigureAwait(false);
            _gemini.OnCoreStoppedOrCrashed();
            _ping.StopAutoPingLoop();
            _radar.StopPolling();
            await _insights.CollectTrafficAsync(CancellationToken.None, final: true).ConfigureAwait(false);
            await _core.StopCoreProcessAsync().ConfigureAwait(false);
            _radar.ResetSpeeds();
            _lastError = null;
            EmitToast("info", AppLocalization.T("controller.stopped"));
            NotifyStateChanged();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ToggleMainVpnAsync(bool enabled, CancellationToken ct = default)
    {
        await ToggleMainVpnCoreAsync(enabled, ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> ToggleMainVpnForTrayAsync(bool enabled, CancellationToken ct = default)
    {
        await ToggleMainVpnCoreAsync(enabled, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task ToggleMainVpnCoreAsync(bool enabled, CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _guard.StopAsync(required: true).ConfigureAwait(false);
            _config.MainVpnEnabled = enabled;
            await ApplyMainSelectionAsync(ct).ConfigureAwait(false);
            _core.UpdateConnectedSince(_config);

            EmitToast("info", enabled ? AppLocalization.T("controller.mainVpnOn") : _config.GuardEnabled
                ? AppLocalization.T("controller.mainVpnOffGuard")
                : AppLocalization.T("controller.mainVpnOffDirect"));
            NotifyStateChanged();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SelectMainCountryAsync(
        string countryCode,
        string? pinnedServer = null,
        CancellationToken ct = default)
    {
        await SelectMainCountryCoreAsync(countryCode, pinnedServer, ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> SelectMainCountryForTrayAsync(
        string countryCode,
        string? pinnedServer = null,
        CancellationToken ct = default)
    {
        await SelectMainCountryCoreAsync(countryCode, pinnedServer, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    public async Task<TrayState> RefreshSubscriptionForTrayAsync(CancellationToken ct = default)
    {
        await _subscriptions.RefreshFromTrayAsync(ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task SelectMainCountryCoreAsync(
        string countryCode,
        string? pinnedServer,
        CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? selection = string.IsNullOrWhiteSpace(pinnedServer)
                ? null
                : _subscriptions.ResolveServerKey(pinnedServer.Trim());
            await _guard.StopAsync(required: true).ConfigureAwait(false);
            _config.MainVpnEnabled = true;
            _config.MainCountryCode = string.IsNullOrWhiteSpace(countryCode)
                ? "DE"
                : countryCode.Trim().ToUpperInvariant();

            if (!string.IsNullOrWhiteSpace(pinnedServer))
            {
                _config.MainSelectionMode = "PinnedServer";
                _config.MainPinnedServer = selection;
            }
            else
            {
                _config.MainSelectionMode = "CountryAuto";
                _config.MainPinnedServer = null;
            }

            await ApplyMainSelectionAsync(ct).ConfigureAwait(false);
            _core.UpdateConnectedSince(_config);

            if (!string.IsNullOrWhiteSpace(pinnedServer))
            {
                EmitToast("info", AppLocalization.F("controller.mainExit", NodeLabel(_routing.ActiveMainNode)));
            }
            else
            {
                string countryRu = _subscriptions.Countries
                    .FirstOrDefault(c => string.Equals(c.CountryCode, _config.MainCountryCode, StringComparison.OrdinalIgnoreCase))
                    ?.CountryNameRu ?? _config.MainCountryCode;
                string countryName = AppLocalization.CountryName(_config.MainCountryCode, countryRu);
                EmitToast("info", AppLocalization.F("controller.mainCountry", countryName));
            }

            NotifyStateChanged();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ToggleHotspotLteAsync(
        bool enabled,
        string? interfaceName = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.adapterChanged")).ConfigureAwait(false);
            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            bool needsReload = RunInStateLock(() =>
            {
                _adapters = adapters;
                return RoutingEngine.ApplyHotspotLte(_config, _adapters, enabled, interfaceName);
            });
            _configStore.Save(_config);

            if (!needsReload)
            {
                return EmitState();
            }

            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(
                ct,
                reprobeTunInterface: true).ConfigureAwait(false);
            await _routing.CloseMainConnectionsBestEffortAsync(
                _core.ApiClient,
                _core.IsRunning,
                _config,
                generated.AllSelectorTargets(_config.Tunnels),
                ct).ConfigureAwait(false);
            EmitToast("info", enabled ? AppLocalization.T("controller.lteOn") : AppLocalization.T("controller.lteOff"));
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetFavoriteServersAsync(IReadOnlyList<string> serverNames, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(serverNames);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            RunInStateLock(() => RoutingEngine.ApplySetFavoriteServers(_config, serverNames, _subscriptions.ResolveServerKey));
            _configStore.Save(_config);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetConnectionModeAsync(
        string mode,
        bool startCore = false,
        bool bypassForeignCheck = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(mode) ||
            (!string.Equals(mode.Trim(), ConnectionModes.Tun, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(mode.Trim(), ConnectionModes.SystemProxy, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException(AppLocalization.T("controller.unknownConnectionMode"), nameof(mode));
        }

        string normalized = ConnectionModes.Normalize(mode);
        bool restartCore = false;
        bool shouldStartCore = false;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (normalized == ConnectionModes.SystemProxy && _config.GuardEnabled)
            {
                throw new InvalidOperationException(AppLocalization.T("controller.disableGuardForProxy"));
            }

            if (IsPreviewMode)
            {
                _core.ApplyPreviewConnectionMode(_config, normalized, startCore);
                _lastError = null;
                EmitToast("info", normalized == ConnectionModes.SystemProxy
                    ? AppLocalization.T("controller.modeSystemProxy")
                    : AppLocalization.T("controller.modeTun"));
                return EmitState();
            }

            string currentMode = ConnectionModes.Normalize(_config.ConnectionMode);
            bool modeChanged = !string.Equals(currentMode, normalized, StringComparison.Ordinal);

            if (!modeChanged && !startCore)
            {
                if (normalized == ConnectionModes.SystemProxy)
                {
                    _core.ClearFallbackSuggestion();
                }

                return EmitState();
            }

            if (_core.IsRunning)
            {
                if (!modeChanged)
                {
                    return EmitState();
                }

                restartCore = true;
            }
            else
            {
                _config.ConnectionMode = normalized;
                _configStore.Save(_config);
                _core.ClearFallbackSuggestion();
                _lastError = null;
                UpdatePreviewGeneratedStatus();
                if (!startCore)
                {
                    EmitToast("info", normalized == ConnectionModes.SystemProxy
                        ? AppLocalization.T("controller.modeSystemProxy")
                        : AppLocalization.T("controller.modeTun"));
                    return EmitState();
                }

                shouldStartCore = true;
            }
        }
        finally
        {
            _opLock.Release();
        }

        if (restartCore)
        {
            await StopCoreAsync(ct).ConfigureAwait(false);
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                _config.ConnectionMode = normalized;
                _configStore.Save(_config);
                _core.ClearFallbackSuggestion();
                _lastError = null;
                EmitState();
            }
            finally
            {
                _opLock.Release();
            }

            return await StartCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        }

        if (shouldStartCore)
        {
            return await StartCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        }

        return GetSnapshot();
    }

    public void RestoreSystemProxySyncBestEffort() => _core.RestoreSystemProxyBestEffort();

    public async Task<AppStateSnapshot> SetAutostartAsync(
        bool enabled,
        bool startMinimized,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode)
            {
                EmitToast("info", AppLocalization.T("controller.previewAutostartIgnored"));
                return EmitState();
            }

            bool unprivilegedUserMode = IsSystemProxyMode;
            bool useServiceMode = !unprivilegedUserMode &&
                                  CoreServiceClient.IsInstalledInProgramFiles() &&
                                  CoreServiceClient.IsServiceRegistered();
            AutostartService.SetAutostart(
                enabled,
                startMinimized,
                useServiceMode: useServiceMode,
                unprivilegedUserMode: unprivilegedUserMode);
            _config.AutostartEnabled = enabled;
            _config.StartMinimizedToTray = startMinimized;
            _configStore.Save(_config);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetLanguageAsync(string language, CancellationToken ct = default)
    {
        if (!AppLanguages.TryNormalize(language, out string normalized))
        {
            throw new ArgumentException(AppLocalization.T("controller.unknownLanguage"), nameof(language));
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            bool changed = !string.Equals(_config.Language, normalized, StringComparison.Ordinal);
            RunInStateLock(() =>
            {
                _config.Language = normalized;
                AppLocalization.SetDefaultLanguage(normalized);
                _foreignVpn = ForeignVpnDetector.RebuildSummary(_foreignVpn);
            });
            if (changed)
            {
                _configStore.Save(_config);
            }

            // Re-localize warnings, tunnel targets, special routes, and active main node
            // purely in memory without touching the running core or dropping any connection.
            GeneratedMihomoConfig preview = GenerateConfigForCurrentRuntime();
            _routing.RefreshLocalizedMetadata(preview, _config, _subscriptions.Nodes, _subscriptions.Countries);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public Task<AppStateSnapshot> SetProviderRulesAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.ProviderRulesEnabled != enabled,
            apply: () => _config.ProviderRulesEnabled = enabled,
            revert: () => _config.ProviderRulesEnabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackRoutesFailed"),
            applyError: AppLocalization.T("controller.applyProviderRulesFailed"),
            ct: ct);

    public async Task<AppStateSnapshot> SetDnsSettingsAsync(
        string? dnsPreset,
        IReadOnlyList<string>? customServers = null,
        string? regionalDnsPreset = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            DnsSettingsMutation mutation = RoutingEngine.PrepareDnsSettingsChange(
                _config,
                dnsPreset,
                customServers,
                regionalDnsPreset);
            if (!mutation.Changed)
            {
                return EmitState();
            }

            RunInStateLock(() => mutation.Apply(_config));
            try
            {
                await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                _configStore.Save(_config);
            }
            catch
            {
                RunInStateLock(() => mutation.Revert(_config));
                try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
                catch { RunInStateLock(() => _lastError = AppLocalization.T("controller.rollbackDnsFailed")); }
                throw new InvalidOperationException(RunInStateLock(() => _lastError) ?? AppLocalization.T("controller.applyDnsFailed"));
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public Task<AppStateSnapshot> SetDnsFakeIpAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.DnsFakeIpEnabled != enabled,
            apply: () => _config.DnsFakeIpEnabled = enabled,
            revert: () => _config.DnsFakeIpEnabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackDnsModeFailed"),
            applyError: AppLocalization.T("controller.toggleFakeIpFailed"),
            ct: ct);

    public Task<AppStateSnapshot> SetIpv6EnabledAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.Ipv6Enabled != enabled,
            apply: () => _config.Ipv6Enabled = enabled,
            revert: () => _config.Ipv6Enabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackIpv6Failed"),
            applyError: AppLocalization.T("controller.toggleIpv6Failed"),
            ct: ct);

    public Task<AppStateSnapshot> SetAllowLanAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.AllowLanEnabled != enabled,
            apply: () => _config.AllowLanEnabled = enabled,
            revert: () => _config.AllowLanEnabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackLanFailed"),
            applyError: AppLocalization.T("controller.toggleLanFailed"),
            // Mihomo only rebinds mixed-port / allow-lan listeners when PUT /configs uses force=true.
            force: true,
            ct: ct);

    public async Task<AppStateSnapshot> SetHideDeviceHwidAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.HideDeviceHwid == enabled) return EmitState();
            _config.HideDeviceHwid = enabled;
            _configStore.Save(_config);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetAntiDpiSettingsAsync(
        bool? tlsFragmentEnabled = null,
        string? tlsFragmentPreset = null,
        string? tlsFragmentLength = null,
        string? tlsFragmentInterval = null,
        bool? echEnabled = null,
        string? echQueryServerName = null,
        string? echConfig = null,
        bool? smuxEnabled = null,
        string? smuxProtocol = null,
        int? smuxMaxConnections = null,
        bool? smuxPadding = null,
        bool? smuxOnlyTcp = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            AntiDpiSettingsMutation mutation = RoutingEngine.PrepareAntiDpiSettingsChange(
                _config,
                tlsFragmentEnabled,
                tlsFragmentPreset,
                tlsFragmentLength,
                tlsFragmentInterval,
                echEnabled,
                echQueryServerName,
                echConfig,
                smuxEnabled,
                smuxProtocol,
                smuxMaxConnections,
                smuxPadding,
                smuxOnlyTcp);
            if (!mutation.Changed)
            {
                return EmitState();
            }

            RunInStateLock(() => mutation.Apply(_config));
            try
            {
                await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                _configStore.Save(_config);
            }
            catch
            {
                RunInStateLock(() => mutation.Revert(_config));
                try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
                catch { RunInStateLock(() => _lastError = AppLocalization.T("controller.rollbackAntiDpiFailed")); }
                throw new InvalidOperationException(RunInStateLock(() => _lastError) ?? AppLocalization.T("controller.applyAntiDpiFailed"));
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<NodeCompatibilityReport> DiagnoseNodeCompatibilityAsync(
        string serverId,
        string? probeExitUrl = null,
        CancellationToken ct = default,
        string? probeDnsServer = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        (ServerNode? node, List<ServerNode> catalog, AppConfig cfgCopy) = CaptureNodeForCompatibility(serverId);
        if (node is null)
        {
            throw new InvalidOperationException(AppLocalization.T("compat.error.nodeNotFound"));
        }

        return await NodeCompatibilityService.DiagnoseNodeAsync(
            node,
            catalog,
            cfgCopy,
            _core.MihomoExePath,
            _core.ProbeWorkDir,
            isPreviewMode: IsPreviewMode,
            probeExitUrl: probeExitUrl,
            probeDnsServer: probeDnsServer,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<NodeCompatibilityReport> AutoTuneNodeCompatibilityAsync(
        string serverId,
        string? probeExitUrl = null,
        CancellationToken ct = default,
        string? probeDnsServer = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        (ServerNode? node, List<ServerNode> catalog, AppConfig cfgCopy) = CaptureNodeForCompatibility(serverId);
        if (node is null)
        {
            throw new InvalidOperationException(AppLocalization.T("compat.error.nodeNotFound"));
        }

        (NodeCompatibilityReport report, NodeCompatibilityOverride? winningOverride) =
            await NodeCompatibilityService.AutoTuneNodeAsync(
                node,
                catalog,
                cfgCopy,
                _core.MihomoExePath,
                _core.ProbeWorkDir,
                isPreviewMode: IsPreviewMode,
                probeExitUrl: probeExitUrl,
                probeDnsServer: probeDnsServer,
                ct: ct).ConfigureAwait(false);

        if (winningOverride is { HasAnyEffect: true })
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                NodeCompatibilityOverride? previous = null;
                bool hadPrevious = false;
                RunInStateLock(() =>
                {
                    _config.NodeCompatibilityOverrides ??= new(StringComparer.Ordinal);
                    hadPrevious = _config.NodeCompatibilityOverrides.TryGetValue(node.Name, out previous);
                    _config.NodeCompatibilityOverrides[node.Name] = winningOverride;
                });

                try
                {
                    await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                    _configStore.Save(_config);
                }
                catch
                {
                    RunInStateLock(() =>
                    {
                        if (hadPrevious && previous is not null)
                        {
                            _config.NodeCompatibilityOverrides[node.Name] = previous;
                        }
                        else
                        {
                            _config.NodeCompatibilityOverrides.Remove(node.Name);
                        }
                    });
                    try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
                    catch { }
                    throw;
                }
            }
            finally
            {
                _opLock.Release();
            }

            NotifyStateChanged();
        }

        return report;
    }

    public async Task<AppStateSnapshot> ClearNodeCompatibilityOverrideAsync(
        string serverId,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? resolved = _subscriptions.ResolveServerKey(serverId);
            string targetKey = string.IsNullOrWhiteSpace(resolved) ? (serverId?.Trim() ?? string.Empty) : resolved;
            NodeCompatibilityOverride? previous = null;
            bool removed = false;
            RunInStateLock(() =>
            {
                if (_config.NodeCompatibilityOverrides is not null &&
                    _config.NodeCompatibilityOverrides.TryGetValue(targetKey, out previous))
                {
                    removed = _config.NodeCompatibilityOverrides.Remove(targetKey);
                }
            });

            if (!removed)
            {
                return EmitState();
            }

            try
            {
                await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                _configStore.Save(_config);
            }
            catch
            {
                RunInStateLock(() =>
                {
                    if (previous is not null)
                    {
                        _config.NodeCompatibilityOverrides[targetKey] = previous;
                    }
                });
                try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
                catch { }
                throw;
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private (ServerNode? Node, List<ServerNode> Catalog, AppConfig ConfigCopy) CaptureNodeForCompatibility(string serverId)
    {
        lock (_snapshotLock)
        {
            string? resolved = _subscriptions.ResolveServerKey(serverId);
            string lookup = string.IsNullOrWhiteSpace(resolved) ? (serverId?.Trim() ?? string.Empty) : resolved;
            List<ServerNode> catalog = [.. _subscriptions.Nodes];
            ServerNode? match = catalog.FirstOrDefault(n => string.Equals(n.Name, lookup, StringComparison.Ordinal));
            AppConfig cfgCopy = _config.CopyForRoutes();
            return (match, catalog, cfgCopy);
        }
    }

    public async Task<AppStateSnapshot> SetChromeCompatibilityAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            bool previous = _config.ChromeCompatibilityEnabled;
            if (previous == enabled) return EmitState();

            _config.ChromeCompatibilityEnabled = enabled;
            try
            {
                _configStore.Save(_config);
                if (_core.IsRunning && _config.MainVpnEnabled && !IsPreviewMode && !IsSelfTestMode)
                {
                    await _core.SwitchSelectorAsync(MihomoConfigGenerator.ChromeUdpGroup,
                        MihomoConfigGenerator.ChromeTarget(_config.MainVpnEnabled, enabled), ct).ConfigureAwait(false);
                }
            }
            catch
            {
                _config.ChromeCompatibilityEnabled = previous;
                _configStore.Save(_config);
                throw;
            }
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    public async Task<AppStateSnapshot> SetAutoPingEnabledAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _config.AutoPingEnabled = enabled;
            _configStore.Save(_config);

            if (!IsPreviewMode)
            {
                if (enabled && _core.IsRunning)
                {
                    _ping.StartAutoPingLoop();
                }
                else if (!enabled)
                {
                    _ping.StopAutoPingLoop();
                }
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetFaceitRoutingSettingsAsync(
        bool enabled,
        string? moscowServer = null,
        string? farServer = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? normalizedMoscow = _subscriptions.ResolveServerKey(MihomoConfigGenerator.NormalizeFaceitMoscowServer(moscowServer));
            string? normalizedFar = _subscriptions.ResolveServerKey(MihomoConfigGenerator.NormalizeFaceitFarServer(farServer));

            bool prevEnabled = _config.FaceitMoscowWhitelistEnabled;
            string? prevMoscow = _config.FaceitMoscowServer;
            string? prevFar = _config.FaceitFarServer;

            if (prevEnabled == enabled &&
                string.Equals(prevMoscow, normalizedMoscow, StringComparison.Ordinal) &&
                string.Equals(prevFar, normalizedFar, StringComparison.Ordinal))
            {
                return EmitState();
            }

            _config.FaceitMoscowWhitelistEnabled = enabled;
            _config.FaceitMoscowServer = normalizedMoscow;
            _config.FaceitFarServer = normalizedFar;

            bool hotReloaded = false;
            try
            {
                if (!IsPreviewMode && _core.IsRunning)
                {
                    await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                    hotReloaded = true;
                }
                else
                {
                    UpdatePreviewGeneratedStatus();
                }

                _configStore.Save(_config);
            }
            catch
            {
                _config.FaceitMoscowWhitelistEnabled = prevEnabled;
                _config.FaceitMoscowServer = prevMoscow;
                _config.FaceitFarServer = prevFar;
                throw;
            }

            if (hotReloaded)
            {
                bool siteRouteChanged = prevEnabled != enabled ||
                    (enabled && !string.Equals(prevMoscow, normalizedMoscow, StringComparison.Ordinal));
                await _routing.CloseFaceitMoscowWhitelistConnectionsBestEffortAsync(
                    _core.ApiClient,
                    _core.IsRunning,
                    siteRouteChanged,
                    ct).ConfigureAwait(false);
            }

            EmitToast("info", prevEnabled != enabled
                ? (enabled ? AppLocalization.T("controller.faceitEnabled") : AppLocalization.T("controller.faceitDisabled"))
                : AppLocalization.T("controller.faceitUpdated"));

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    // Delegated domain APIs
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
        _cloudBackup.RecordRestoreCompleted(backup.CreatedAt);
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
    internal Task<int> RunGeminiReserveRefillAsync(CancellationToken ct = default) =>
        _gemini.RunReserveRefillAsync(ct);

    public Task<AppStateSnapshot> CheckForUpdatesAsync(CancellationToken ct = default) =>
        _updates.CheckForUpdatesAsync(ct);
    public Task<PreparedAppUpdate?> PrepareAppUpdateAsync(CancellationToken ct = default) =>
        _updates.PrepareAppUpdateAsync(ct);
    public AppStateSnapshot MarkUpdateFailed(string errorMessage) => _updates.MarkUpdateFailed(errorMessage);

    // Static helpers preserved for backward-compatible test/caller contracts
    public static int NormalizeAutoUpdateSubscriptionIntervalHours(int hours) =>
        SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(hours);

    internal static bool IsFaceitMoscowWhitelistConnection(MihomoConnectionItem conn, bool siteRouteChanged) =>
        RoutingEngine.IsFaceitMoscowWhitelistConnection(conn, siteRouteChanged);

    internal static List<ServerNode> SelectAutoPingTargets(
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<string> favoriteServers,
        string? activeMainNode,
        string? mainPinnedServer,
        int fullPingThreshold = 60,
        int fallbackTopCount = 40) =>
        PingOrchestrator.SelectAutoPingTargets(
            nodes, favoriteServers, activeMainNode, mainPinnedServer, fullPingThreshold, fallbackTopCount);

    internal static bool UsesPreviousSelection(List<string> chains, IReadOnlyDictionary<string, string> targets) =>
        RoutingEngine.UsesPreviousSelection(chains, targets);

    internal static bool ShouldCloseConnectionForTunnelChange(
        MihomoConnectionItem conn,
        TunnelRule? previousRule,
        TunnelRuntimeStatus? previousStatus,
        TunnelRule? updatedRule,
        TunnelRuntimeStatus? updatedStatus,
        string? subscriptionHost) =>
        RoutingEngine.ShouldCloseConnectionForTunnelChange(
            conn, previousRule, previousStatus, updatedRule, updatedStatus, subscriptionHost);

    internal static bool HasCoreWorkArguments(string commandLine, string workDir) =>
        CoreSessionService.HasCoreWorkArguments(commandLine, workDir);

    internal static bool IsElevationFallbackTrigger(Exception ex) =>
        CoreSessionService.IsElevationFallbackTrigger(ex);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _core.UnexpectedExit -= OnSupervisorUnexpectedExit;
        try { _lifecycleCts.Cancel(); } catch { }
        DisposeSmartRules();

        Task? pendingExit;
        lock (_unexpectedExitLock)
        {
            pendingExit = _pendingUnexpectedExitTask;
            _pendingUnexpectedExitTask = null;
        }
        try { pendingExit?.Wait(TimeSpan.FromSeconds(1.5)); } catch { }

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

    private async Task<AppStateSnapshot> ApplyReloadableConfigChangeAsync(
        Func<bool> isChanged,
        Action apply,
        Action revert,
        string rollbackError,
        string applyError,
        bool force = false,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!isChanged()) return EmitState();
            RunInStateLock(apply);
            try
            {
                await RegenerateAndHotReloadIfRunningAsync(ct, force: force).ConfigureAwait(false);
                _configStore.Save(_config);
            }
            catch
            {
                RunInStateLock(revert);
                try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None, force: force).ConfigureAwait(false); }
                catch { RunInStateLock(() => _lastError = rollbackError); }
                throw new InvalidOperationException(RunInStateLock(() => _lastError) ?? applyError);
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task ApplyMainSelectionAsync(CancellationToken ct)
    {
        _configStore.Save(_config);
        GeneratedMihomoConfig generated = GenerateConfigForCurrentRuntime();
        if (!_core.IsRunning)
        {
            _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries);
            return;
        }

        Dictionary<string, string> targets = generated.MainSelectorTargets(_config.Tunnels);
        bool needsReload = _routing.NeedsFullReloadForMainSelection(_config, generated, _core.CoreStartedWithVpnDns);
        if (!needsReload)
        {
            try
            {
                foreach ((string group, string target) in targets)
                {
                    await _core.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
                }
            }
            catch (InvalidOperationException) when (!ct.IsCancellationRequested)
            {
                // A selector may lack a new option until the full config is applied.
                needsReload = true;
            }
        }

        if (needsReload)
        {
            await RegenerateAndHotReloadIfRunningAsync(ct, generated).ConfigureAwait(false);
        }
        else
        {
            await UpdateGeneratedAndRefreshActiveAsync(generated, ct).ConfigureAwait(false);
        }

        _guard.Start();
        await _routing.CloseMainConnectionsBestEffortAsync(_core.ApiClient, _core.IsRunning, _config, targets, ct)
            .ConfigureAwait(false);
        _radar.NotifyRouteChanged();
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
        await _routing.SyncSelectorsAfterReloadAsync(_core, generated, _config, ct).ConfigureAwait(false);
        await UpdateGeneratedAndRefreshActiveAsync(generated, ct).ConfigureAwait(false);
        _guard.Start();
        _radar.NotifyRouteChanged();
        return generated;
    }

    private GeneratedMihomoConfig GenerateConfigForCurrentRuntime(AppConfig? config = null) =>
        MihomoConfigGenerator.Generate(
            config ?? _config,
            _subscriptions.Nodes,
            enableTun: EffectiveEnableTun,
            preferredInterfaceIsUp: GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface: false),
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
        CancellationToken ct)
    {
        bool forceReload = oldConfig.AllowLanEnabled != proposed.AllowLanEnabled;
        GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct, force: forceReload)
            .ConfigureAwait(false);
        await _routing.CloseMainConnectionsBestEffortAsync(
            _core.ApiClient,
            _core.IsRunning,
            proposed,
            generated.AllSelectorTargets(proposed.Tunnels),
            ct).ConfigureAwait(false);
        _gemini.PruneUnavailableNodes(nodes);
    }

    private async Task OnCatalogRollbackReloadAsync()
    {
        try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
        catch { _lastError = AppLocalization.T("controller.rollbackRoutesFailed"); }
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
        long totalDownloadBytes) => new
        {
            sampledAt,
            uploadSpeedBps,
            downloadSpeedBps,
            totalUploadBytes,
            totalDownloadBytes,
            activeMainNode = _routing.ActiveMainNode,
            mainBlocked = _routing.MainBlocked,
            mainConfirmed = _routing.MainConfirmed,
            mainDirect = _routing.MainDirect,
            specialRoutes = _routing.BuildSpecialRoutes(_config, _subscriptions.Countries),
            tunnelStatuses = _routing.CloneTunnelStatuses()
        };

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

        // Perform immediate, non-blocking safety teardown off _opLock so we never block the Process.Exited thread
        // or leave Windows System Proxy pointing at a dead loopback port, then serialize full controller state
        // transition and event publication through _opLock.
        _core.RestoreSystemProxyBestEffort();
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

    internal void SimulateUnexpectedExitForTests(int exitCode) =>
        OnSupervisorUnexpectedExit(exitCode, string.Empty);

    internal void SetGuardEnabledForTests(bool enabled) =>
        RunInStateLock(() => _config.GuardEnabled = enabled);

    private async Task HandleUnexpectedExitSerializedAsync(int exitCode, long exitedGeneration)
    {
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

            _core.ResetAfterUnexpectedExit();
            await _guard.HandleUnexpectedCoreExitAsync().ConfigureAwait(false);
            _gemini.OnCoreStoppedOrCrashed();
            _ping.StopAutoPingLoop();
            _radar.StopPolling();
            _radar.ResetSpeeds();

            // The core log may contain hosts or a proxy URI. Keep it out of IPC.
            string msg = AppLocalization.F("controller.coreUnexpectedExit", exitCode);

            RunInStateLock(() => _lastError = msg);
            EmitToast("error", msg);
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

    private void NotifyStateChanged()
    {
        TrayStateChanged?.Invoke(GetTrayState());
        if (StateChanged is { } handler)
        {
            handler.Invoke(GetSnapshot());
        }
    }

    private AppStateSnapshot EmitState()
    {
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
