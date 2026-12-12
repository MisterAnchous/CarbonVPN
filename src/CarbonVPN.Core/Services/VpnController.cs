using System.Diagnostics;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Central orchestrator for CarbonVPN core lifecycle, subscription catalog,
/// instant selector switching, split-tunneling rules, live radar, and diagnostics.
/// </summary>
public sealed partial class VpnController : IDisposable
{
    private static readonly string[] GeoAssets =
    [
        "Country.mmdb",
        "ASN.mmdb",
        "geoip.dat",
        "geosite.dat"
    ];

    private static readonly HashSet<string> BrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "yandex.exe", "vivaldi.exe"
    };

    public static readonly TimeSpan DefaultAutoPingInterval = TimeSpan.FromMinutes(20);
    public const int DefaultAutoUpdateSubscriptionIntervalHours = 12;
    public const int MinAutoUpdateSubscriptionIntervalHours = 1;
    public const int MaxAutoUpdateSubscriptionIntervalHours = 168;
    private static readonly TimeSpan AutoUpdateSubscriptionCheckInterval = TimeSpan.FromMinutes(15);
    private const int AutoPingFullThreshold = 60;
    private const int AutoPingFallbackTopCount = 40;

    private readonly string _baseDataDir;
    private readonly string _runtimeDir;
    private readonly string _workDir;
    private readonly string _probeWorkDir;
    private readonly ConfigStore _configStore;
    private readonly SubscriptionService _subscriptionService;
    private readonly AppUpdateService _updateService = new();
    private readonly GeminiCalibrationService _geminiCalibration = new();
    private readonly MihomoProcessSupervisor _supervisor = new();
    private readonly MihomoProcessSupervisor _probeSupervisor = new();
    private readonly SemaphoreSlim _opLock = new(1, 1);
    private readonly SemaphoreSlim _probeLock = new(1, 1);
    private readonly SemaphoreSlim _autoPingRunLock = new(1, 1);
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private string _probeNodesSignature = string.Empty;

    private AppConfig _config = new();
    private List<ServerNode> _nodes = [];
    private List<CountrySummary> _countries = [];
    private List<AdapterCandidate> _adapters = [];
    private ForeignVpnWarning _foreignVpn = new();
    private Dictionary<string, TunnelRuntimeStatus> _rawTunnelStatuses = new(StringComparer.Ordinal);
    private Dictionary<string, TunnelRuntimeStatus> _tunnelStatuses = new(StringComparer.Ordinal);
    private bool _hasMoscowServers;
    private bool _faceitWebBlocked;
    private List<string> _configWarnings = [];
    private string? _activeMainNode;
    private AppUpdateInfo _appUpdate = new() { CurrentVersion = AppUpdateService.GetCurrentVersion() };
    private string? _lastError;
    private string? _lastToast;

    private long _totalUploadBytes;
    private long _totalDownloadBytes;
    private long _uploadSpeedBps;
    private long _downloadSpeedBps;

    private readonly object _radarLock = new();
    private DateTimeOffset _lastRadarSampleAt = DateTimeOffset.MinValue;
    private long _prevTotalUpload;
    private long _prevTotalDownload;
    private Dictionary<string, long> _prevItemDownloadBytes = new(StringComparer.Ordinal);

    private CancellationTokenSource? _radarPollingCts;
    private Task? _radarPollingTask;
    private readonly object _autoPingLoopLock = new();
    private CancellationTokenSource? _autoPingCts;
    private Task? _autoPingTask;
    private readonly object _autoSubUpdateLoopLock = new();
    private CancellationTokenSource? _autoSubUpdateCts;
    private Task? _autoSubUpdateTask;
    private readonly object _geminiWatchdogLoopLock = new();
    private CancellationTokenSource? _geminiWatchdogCts;
    private Task? _geminiWatchdogTask;
    private readonly object _geminiRunLock = new();
    private CancellationTokenSource? _geminiRunCts;
    private readonly object _geminiReserveLock = new();
    private CancellationTokenSource? _geminiReserveCts;
    private List<int> _activeProbePorts = [];
    private int ActivePrimaryProbePort => _activeProbePorts.Count > 0 ? _activeProbePorts[0] : 0;
    private int _manualPingInFlight;
    private int _manualPingVersion;
    private sealed record AutoPingSummary(DateTimeOffset At, int Count);
    private volatile AutoPingSummary? _autoPingSummary;
    private DateTimeOffset? _connectedSinceUtc;
    private readonly object _probeTimerLock = new();
    private CancellationTokenSource? _probeIdleCts;
    private bool _coreStartedWithVpnDns;
    private bool _runningPreferredHotspotInterfaceIsUp = true;
    private bool _previewSimulatedRunning;
    private bool _disposed;

    internal TimeSpan AutoPingInterval { get; set; } = DefaultAutoPingInterval;
    internal TimeSpan? AutoUpdateSubscriptionCheckIntervalOverride { get; set; }
    internal TimeSpan GeminiWatchdogInterval { get; set; } = GeminiCalibrationService.DefaultWatchdogInterval;
    internal TimeSpan GeminiStartupReserveDelay { get; set; } = TimeSpan.FromSeconds(25);
    internal TimeSpan GeminiWatchdogRetryDelay
    {
        get => _geminiCalibration.WatchdogRetryDelay;
        set => _geminiCalibration.WatchdogRetryDelay = value;
    }
    internal bool EnableStartupReserveCheckInSelfTest { get; set; }
    internal bool EnableFastCalibrationReturnInSelfTest { get; set; }
    internal Func<MihomoApiClient, int, IGeminiNodeProber>? GeminiProberFactory { get; set; }
    internal Func<MihomoApiClient, IReadOnlyList<int>, IGeminiNodeProber>? GeminiMultiPortProberFactory { get; set; }
    internal Func<string, CancellationToken, Task<int?>>? GeminiDelayMeasurer { get; set; }
    internal IReadOnlyList<int> ActiveProbePorts => _activeProbePorts;

    private bool IsCoreEffectivelyRunning => IsPreviewMode ? _previewSimulatedRunning : _supervisor.IsRunning;

    public VpnController(
        string? baseDataDir = null,
        string? runtimeDir = null,
        string? seedSubscriptionFile = null)
    {
        _baseDataDir = string.IsNullOrWhiteSpace(baseDataDir)
            ? ConfigStore.ResolveDefaultDataDirectory()
            : baseDataDir;
        _workDir = Path.Combine(_baseDataDir, "work");
        _probeWorkDir = Path.Combine(_baseDataDir, "probe_work");
        _runtimeDir = ResolveRuntimeDir(runtimeDir);
        _configStore = new ConfigStore(_baseDataDir);
        _subscriptionService = new SubscriptionService(_baseDataDir, seedSubscriptionFile);
        _supervisor.UnexpectedExit += OnSupervisorUnexpectedExit;
    }

    private Dictionary<string, MihomoProxyInfo>? _lastSelectors;
    private Dictionary<string, string> _specialRoutes = [];
    private bool _mainBlocked;
    private bool _mainDirect;
    private bool _mainConfirmed;
    private bool _hasTrafficSample;
    public event Action<object>? TelemetryUpdated;
    public event Action<AppStateSnapshot>? StateChanged;
    public event Action<List<RadarItem>>? RadarUpdated;
    public event Action<string, string>? ToastEmitted;

    public bool IsSelfTestMode { get; set; }
    public bool IsPreviewMode { get; set; }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _config = _configStore.Load();
            (bool autoEnabled, bool startMin) = AutostartService.GetStatus();
            _config.AutostartEnabled = autoEnabled;
            if (autoEnabled)
            {
                _config.StartMinimizedToTray = startMin;
            }

            SubscriptionLoadResult sub = _subscriptionService.LoadCached(_config.CachedMeta, _config.SubscriptionUrl);
            _nodes = sub.Nodes;
            _config.CachedMeta = sub.Meta;
            _countries = NodeCatalog.BuildCountries(_nodes);

            if (!string.IsNullOrWhiteSpace(_config.GeminiCalibrationActiveNode) && _nodes.Count > 0)
            {
                ServerNode? persistedSmartNode = _nodes.FirstOrDefault(n =>
                    string.Equals(n.Name, _config.GeminiCalibrationActiveNode, StringComparison.Ordinal));
                if (persistedSmartNode is not null)
                {
                    _geminiCalibration.RestorePersistedActiveNode(persistedSmartNode.Name, persistedSmartNode.PingMs);
                }
                else
                {
                    _config.GeminiCalibrationActiveNode = null;
                    _configStore.Save(_config);
                }
            }

            _adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
            _foreignVpn = ForeignVpnDetector.Detect(_supervisor.ProcessId, _runtimeDir);

            GeneratedMihomoConfig preview = MihomoConfigGenerator.Generate(
                _config,
                _nodes,
                enableTun: !IsSelfTestMode,
                preferredInterfaceIsUp: IsPreferredHotspotInterfaceUp());
            UpdateGeneratedStatus(preview);
            if (!IsPreviewMode && _config.AutoUpdateSubscriptionEnabled)
            {
                StartAutoUpdateSubscriptionLoop();
            }
        }
        finally
        {
            _opLock.Release();
        }

        EmitState();
    }

    public async Task<AppStateSnapshot> RecheckEnvironmentAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
            _foreignVpn = ForeignVpnDetector.Detect(_supervisor.ProcessId, _runtimeDir);
            if (!_foreignVpn.HasConflict && !_supervisor.IsRunning)
            {
                _lastError = null;
            }

            if (!_supervisor.IsRunning)
            {
                GeneratedMihomoConfig preview = MihomoConfigGenerator.Generate(
                    _config,
                    _nodes,
                    enableTun: !IsSelfTestMode,
                    preferredInterfaceIsUp: IsPreferredHotspotInterfaceUp());
                UpdateGeneratedStatus(preview);
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public AppStateSnapshot GetSnapshot()
    {
        bool coreRunning = IsCoreEffectivelyRunning;
        var autoPing = _autoPingSummary;
        return new AppStateSnapshot
        {
            CoreRunning = coreRunning,
            ConnectedSinceUtc = coreRunning && _config.MainVpnEnabled ? _connectedSinceUtc : null,
            IsElevated = IsProcessElevated(),
            IsSelfTestMode = IsSelfTestMode,
            IsPreviewMode = IsPreviewMode,
            MainVpnEnabled = _config.MainVpnEnabled,
            MainSelectionMode = _config.MainSelectionMode,
            MainCountryCode = _config.MainCountryCode,
            MainPinnedServer = _config.MainPinnedServer,
            ActiveMainNode = _activeMainNode,
            MainBlocked = _mainBlocked,
            MainConfirmed = IsPreviewMode || _mainConfirmed,
            MainDirect = _mainDirect,
            SpecialRoutes = SpecialRoutes(),
            HotspotLteMode = _config.HotspotLteMode,
            PreferredHotspotInterface = _config.PreferredHotspotInterface,
            NetworkAdapters = [.. _adapters],
            AutostartEnabled = _config.AutostartEnabled,
            StartMinimizedToTray = _config.StartMinimizedToTray,
            ChromeCompatibilityEnabled = _config.ChromeCompatibilityEnabled,
            AutoPingEnabled = _config.AutoPingEnabled,
            LastAutoPingAt = autoPing?.At,
            LastAutoPingCount = autoPing?.Count ?? 0,
            AutoUpdateSubscriptionEnabled = _config.AutoUpdateSubscriptionEnabled,
            AutoUpdateSubscriptionIntervalHours = NormalizeAutoUpdateSubscriptionIntervalHours(_config.AutoUpdateSubscriptionIntervalHours),
            FaceitMoscowWhitelistEnabled = _config.FaceitMoscowWhitelistEnabled,
            FaceitMoscowServer = _config.FaceitMoscowServer,
            FaceitFarServer = _config.FaceitFarServer,
            HasMoscowServers = _hasMoscowServers,
            FaceitWebBlocked = _faceitWebBlocked,
            FaceitHasAutoFarUdpNodes = MihomoConfigGenerator.SelectFaceitFarUdpNodeNames(_nodes).Count > 0,
            Subscription = _config.CachedMeta ?? new SubscriptionMeta
            {
                HasSourceUrl = !string.IsNullOrWhiteSpace(_config.SubscriptionUrl),
                MaskedSourceUrl = ConfigStore.MaskUrl(_config.SubscriptionUrl),
                NodeCount = _nodes.Count
            },
            Countries = [.. _countries],
            Servers = [.. _nodes.Select(ServerNodeDto.FromNode)],
            FavoriteServers = [.. _config.FavoriteServers],
            Tunnels = [.. _config.Tunnels.Select(t => t.Clone())],
            TunnelStatuses = CloneTunnelStatuses(_tunnelStatuses),
            ForeignVpn = IsPreviewMode ? new ForeignVpnWarning() : _foreignVpn,
            ConfigWarnings = [.. _configWarnings],
            TotalUploadBytes = _totalUploadBytes,
            TotalDownloadBytes = _totalDownloadBytes,
            UploadSpeedBps = _uploadSpeedBps,
            DownloadSpeedBps = _downloadSpeedBps,
            AppUpdate = _appUpdate.Clone(),
            GeminiCalibration = _geminiCalibration.BuildStatusSnapshot(_config.GeminiCalibrationEnabled),
            LastError = _lastError,
            LastToast = _lastToast
        };
    }

    public async Task<AppStateSnapshot> StartCoreAsync(bool bypassForeignCheck = false, CancellationToken ct = default)
    {
        bool shouldTriggerInitialGeminiCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode)
            {
                if (!_previewSimulatedRunning)
                {
                    _previewSimulatedRunning = true;
                    _connectedSinceUtc = _config.MainVpnEnabled ? DateTimeOffset.UtcNow : null;
                }
                _lastError = null;
                EmitToast("info", "Режим превью UI: визуальный запуск (ваш активный VPN не затронут)");
                return EmitState();
            }

            if (_supervisor.IsRunning)
            {
                return EmitState();
            }

            _lastError = null;
            _adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
            _foreignVpn = ForeignVpnDetector.Detect(_supervisor.ProcessId, _runtimeDir);

            if (_foreignVpn.BlocksStart(bypassForeignCheck, enableTun: !IsSelfTestMode))
            {
                _lastError = _foreignVpn.Summary;
                EmitToast("warning", _foreignVpn.Summary);
                return EmitState();
            }

            await EndPingAsync("Запуск основного ядра").ConfigureAwait(false);
            await StopProbeSupervisorAsync().ConfigureAwait(false);
            CleanupOrphanedOwnMihomoProcesses();

            if (_nodes.Count == 0)
            {
                if (!string.IsNullOrWhiteSpace(_config.SubscriptionUrl))
                {
                    try
                    {
                        SubscriptionLoadResult refreshed = await _subscriptionService
                            .RefreshAsync(_config.SubscriptionUrl, localProxyPort: null, _config.CachedMeta, ct)
                            .ConfigureAwait(false);
                        _nodes = refreshed.Nodes;
                        _countries = NodeCatalog.BuildCountries(_nodes);
                        _config.CachedMeta = refreshed.Meta;
                        _configStore.Save(_config);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception subEx)
                    {
                        throw new InvalidOperationException(
                            $"Список серверов пуст, и не удалось загрузить подписку: {subEx.Message}",
                            subEx);
                    }
                }

                if (_nodes.Count == 0)
                {
                    throw new InvalidOperationException(
                        "Список серверов пуст. Укажите ссылку подписки и нажмите «Обновить подписку».");
                }
            }

            string mihomoExe = Path.Combine(_runtimeDir, "mihomo.exe");
            SyncGeoAssets(_runtimeDir, _workDir);

            List<int> effectiveProbePorts = ResolveAvailableProbePorts();
            bool preferredInterfaceIsUp = IsPreferredHotspotInterfaceUp();
            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(
                _config,
                _nodes,
                enableTun: !IsSelfTestMode,
                preferredInterfaceIsUp: preferredInterfaceIsUp,
                overrideProbePorts: effectiveProbePorts);
            UpdateGeneratedStatus(generated);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, generated.Yaml, _workDir, ct)
                .ConfigureAwait(false);

            await _supervisor.StartAsync(
                generated.Yaml,
                _workDir,
                mihomoExe,
                _config.ApiPort,
                _config.ApiSecret,
                ct).ConfigureAwait(false);

            _activeProbePorts = generated.EffectiveProbePorts is { Count: > 0 } resolvedPorts
                ? [.. resolvedPorts]
                : (generated.EffectiveProbePort > 0 ? [generated.EffectiveProbePort] : []);
            _coreStartedWithVpnDns = _config.MainVpnEnabled;
            _runningPreferredHotspotInterfaceIsUp = preferredInterfaceIsUp;
            _connectedSinceUtc = _config.MainVpnEnabled ? DateTimeOffset.UtcNow : null;
            await RefreshActiveNodeFromApiAsync(ct).ConfigureAwait(false);
            StartRadarPolling();
            if (_config.AutoPingEnabled)
            {
                StartAutoPingLoop();
            }
            if (_config.GeminiCalibrationEnabled)
            {
                StartGeminiWatchdogLoop();
                if (!IsSelfTestMode && NeedsInitialGeminiCalibration())
                {
                    shouldTriggerInitialGeminiCalibration = true;
                }
                else if ((!IsSelfTestMode || EnableStartupReserveCheckInSelfTest) &&
                         _geminiCalibration.BuildStatusSnapshot(true).ReserveCount < 2)
                {
                    shouldScheduleStartupReserveCheck = true;
                }
            }
            EmitToast("success", IsSelfTestMode ? "Ядро запущено в тестовом режиме (без TUN)" : "CarbonVPN запущен");
            return EmitState();
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
            EmitToast("error", $"Ошибка запуска ядра: {ex.Message}");
            throw;
        }
        finally
        {
            _opLock.Release();
            if (shouldTriggerInitialGeminiCalibration)
            {
                TriggerBackgroundGeminiCalibration();
            }
            else if (shouldScheduleStartupReserveCheck)
            {
                ScheduleGeminiStartupReserveCheck();
            }
        }
    }

    public async Task<AppStateSnapshot> StopCoreAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode)
            {
                _previewSimulatedRunning = false;
                _connectedSinceUtc = null;
                _uploadSpeedBps = 0;
                _downloadSpeedBps = 0;
                _lastError = null;
                EmitToast("info", "Режим превью UI: остановлено");
                return EmitState();
            }

            await EndPingAsync("Ядро остановлено").ConfigureAwait(false);
            StopGeminiWatchdogLoop();
            CancelGeminiReserveRefill();
            CancelActiveGeminiCalibration();
            StopAutoPingLoop();
            StopRadarPolling();
            await _supervisor.StopAsync().ConfigureAwait(false);
            _activeProbePorts = [];
            _connectedSinceUtc = null;
            _coreStartedWithVpnDns = false;
            _runningPreferredHotspotInterfaceIsUp = true;
            _uploadSpeedBps = 0;
            _downloadSpeedBps = 0;
            _lastError = null;
            EmitToast("info", "CarbonVPN остановлен");
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ToggleMainVpnAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _config.MainVpnEnabled = enabled;
            await ApplyMainSelectionAsync(ct).ConfigureAwait(false);
            UpdateConnectedSinceForMainVpnState();

            EmitToast("info", enabled ? "Основной VPN включён" : "Основной VPN переключён в DIRECT (закреплённые туннели активны)");
            return EmitState();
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
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _config.MainVpnEnabled = true;
            _config.MainCountryCode = string.IsNullOrWhiteSpace(countryCode)
                ? "DE"
                : countryCode.Trim().ToUpperInvariant();

            if (!string.IsNullOrWhiteSpace(pinnedServer))
            {
                _config.MainSelectionMode = "PinnedServer";
                _config.MainPinnedServer = pinnedServer.Trim();
            }
            else
            {
                _config.MainSelectionMode = "CountryAuto";
                _config.MainPinnedServer = null;
            }

            await ApplyMainSelectionAsync(ct).ConfigureAwait(false);
            UpdateConnectedSinceForMainVpnState();

            if (!string.IsNullOrWhiteSpace(pinnedServer))
            {
                EmitToast("info", $"Основной выход: {_activeMainNode}");
            }
            else
            {
                string countryRu = _countries
                    .FirstOrDefault(c => string.Equals(c.CountryCode, _config.MainCountryCode, StringComparison.OrdinalIgnoreCase))
                    ?.CountryNameRu ?? _config.MainCountryCode;
                EmitToast("info", $"Основная страна: {countryRu}");
            }

            return EmitState();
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
            await EndPingAsync("Изменился сетевой адаптер").ConfigureAwait(false);
            bool wasEnabled = _config.HotspotLteMode;
            _adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
            _config.HotspotLteMode = enabled;
            if (interfaceName is not null)
            {
                _config.PreferredHotspotInterface = string.IsNullOrWhiteSpace(interfaceName)
                    ? null
                    : interfaceName.Trim();
            }

            if (enabled)
            {
                AdapterCandidate? chosen = string.IsNullOrWhiteSpace(_config.PreferredHotspotInterface)
                    ? null
                    : _adapters.FirstOrDefault(a =>
                        string.Equals(a.Name, _config.PreferredHotspotInterface, StringComparison.OrdinalIgnoreCase));

                if (chosen is null || !chosen.IsUp || !chosen.HasInternetAccess)
                {
                    AdapterCandidate? wifi = _adapters.FirstOrDefault(a => a.Type == "Wi-Fi" && a.IsUp && a.HasInternetAccess)
                        ?? _adapters.FirstOrDefault(a => a.Type == "Wi-Fi" && a.IsUp);
                    if (wifi is not null)
                    {
                        _config.PreferredHotspotInterface = wifi.Name;
                    }
                }
            }

            _configStore.Save(_config);

            if (!wasEnabled && !enabled)
            {
                return EmitState();
            }

            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(
                ct,
                reprobeTunInterface: true).ConfigureAwait(false);
            await CloseMainConnectionsBestEffortAsync(generated.AllSelectorTargets(_config.Tunnels), ct).ConfigureAwait(false);
            EmitToast("info", enabled ? "Режим раздачи / LTE включён" : "Режим раздачи / LTE выключен");
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> RefreshSubscriptionAsync(string? overrideUrl = null, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!string.IsNullOrWhiteSpace(overrideUrl))
            {
                _config.SubscriptionUrl = overrideUrl.Trim();
            }

            int? localPort = _supervisor.IsRunning ? _config.MixedPort : null;
            SubscriptionLoadResult result = await _subscriptionService
                .RefreshAsync(_config.SubscriptionUrl, localPort, _config.CachedMeta, ct)
                .ConfigureAwait(false);

            await EndPingAsync("Список серверов обновлён").ConfigureAwait(false);
            _pingRun = null;
            _nodes = result.Nodes;
            _countries = NodeCatalog.BuildCountries(_nodes);
            _geminiCalibration.PruneUnavailableNodes(_nodes);
            if (!string.IsNullOrWhiteSpace(_config.GeminiCalibrationActiveNode) &&
                !_nodes.Any(n => string.Equals(n.Name, _config.GeminiCalibrationActiveNode, StringComparison.Ordinal)))
            {
                _config.GeminiCalibrationActiveNode = null;
            }
            _config.CachedMeta = result.Meta;
            _configStore.Save(_config);
            _lastError = null;
            _probeNodesSignature = string.Empty;
            await StopProbeSupervisorAsync().ConfigureAwait(false);

            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
            await CloseMainConnectionsBestEffortAsync(generated.AllSelectorTargets(_config.Tunnels), ct).ConfigureAwait(false);
            EmitToast("success", $"Подписка обновлена: {_nodes.Count} серверов");
            return EmitState();
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
            if (_config.CachedMeta is not null)
            {
                _config.CachedMeta.LastError = ex.Message;
            }

            EmitToast("error", $"Ошибка обновления подписки: {ex.Message}");
            throw;
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SaveTunnelAsync(TunnelRule rule, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(rule);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            TunnelRule copy = rule.Clone();
            if (string.IsNullOrWhiteSpace(copy.Id))
            {
                copy.Id = $"custom_{Guid.NewGuid():N}"[..15];
            }

            int idx = _config.Tunnels.FindIndex(t => string.Equals(t.Id, copy.Id, StringComparison.OrdinalIgnoreCase));
            TunnelRule? previousRule = idx >= 0 ? _config.Tunnels[idx].Clone() : null;
            TunnelRuntimeStatus? previousStatus = _rawTunnelStatuses.TryGetValue(copy.Id, out TunnelRuntimeStatus? prevSt)
                ? prevSt.Clone()
                : null;

            if (idx >= 0)
            {
                copy.IsBuiltInPreset = _config.Tunnels[idx].IsBuiltInPreset;
                _config.Tunnels[idx] = copy;
                if (previousRule is not null && HasOnlyVisualFavoriteChanged(previousRule, copy))
                {
                    _configStore.Save(_config);
                    return EmitState();
                }
            }
            else
            {
                copy.IsBuiltInPreset = false;
                _config.Tunnels.Add(copy);
            }

            _configStore.Save(_config);
            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
            generated.InitialTunnelStatuses.TryGetValue(copy.Id, out TunnelRuntimeStatus? updatedStatus);
            await CloseTunnelConnectionsBestEffortAsync(previousRule, previousStatus, copy, updatedStatus, ct).ConfigureAwait(false);
            EmitToast("success", $"Туннель '{copy.Name}' сохранён");
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetTunnelFavoriteAsync(string id, bool isFavorite, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ArgumentException("Идентификатор туннеля не задан.", nameof(id));
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            TunnelRule? existing = _config.Tunnels.FirstOrDefault(
                t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));
            if (existing is null || existing.IsFavorite == isFavorite)
            {
                return EmitState();
            }

            // Visual card pin only: preserve _config.Tunnels rule priority and never hot-reload or drop connections.
            existing.IsFavorite = isFavorite;
            _configStore.Save(_config);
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
            List<string> cleaned = [];
            HashSet<string> seen = new(StringComparer.Ordinal);
            foreach (string raw in serverNames)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                string trimmed = raw.Trim();
                if (seen.Add(trimmed))
                {
                    cleaned.Add(trimmed);
                }
            }

            _config.FavoriteServers = cleaned;
            _configStore.Save(_config);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ReorderTunnelsAsync(IReadOnlyList<string> orderedTunnelIds, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(orderedTunnelIds);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.Tunnels.Count <= 1)
            {
                return EmitState();
            }

            Dictionary<string, TunnelRule> byId = new(StringComparer.OrdinalIgnoreCase);
            foreach (TunnelRule tunnel in _config.Tunnels)
            {
                byId.TryAdd(tunnel.Id, tunnel);
            }

            List<TunnelRule> reordered = new(_config.Tunnels.Count);
            HashSet<string> placed = new(StringComparer.OrdinalIgnoreCase);

            foreach (string rawId in orderedTunnelIds)
            {
                if (string.IsNullOrWhiteSpace(rawId))
                {
                    continue;
                }

                string id = rawId.Trim();
                if (byId.TryGetValue(id, out TunnelRule? tunnel) && placed.Add(tunnel.Id))
                {
                    reordered.Add(tunnel);
                }
            }

            foreach (TunnelRule tunnel in _config.Tunnels)
            {
                if (placed.Add(tunnel.Id))
                {
                    reordered.Add(tunnel);
                }
            }

            _config.Tunnels = reordered;
            _configStore.Save(_config);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetTunnelHiddenAsync(string id, bool isHidden, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new ArgumentException("Идентификатор туннеля не задан.", nameof(id));
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            TunnelRule? existing = _config.Tunnels.FirstOrDefault(
                t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));
            if (existing is null || existing.IsHidden == isHidden)
            {
                return EmitState();
            }

            if (isHidden)
            {
                TunnelRule previousRule = existing.Clone();
                TunnelRuntimeStatus? previousStatus = _rawTunnelStatuses.TryGetValue(existing.Id, out TunnelRuntimeStatus? prevSt)
                    ? prevSt.Clone()
                    : null;

                existing.IsHidden = true;
                bool wasEnabled = existing.Enabled;
                if (wasEnabled)
                {
                    existing.Enabled = false;
                }

                _configStore.Save(_config);
                if (wasEnabled)
                {
                    GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                    generated.InitialTunnelStatuses.TryGetValue(existing.Id, out TunnelRuntimeStatus? updatedStatus);
                    await CloseTunnelConnectionsBestEffortAsync(previousRule, previousStatus, existing, updatedStatus, ct).ConfigureAwait(false);
                }

                EmitToast("info", $"Туннель «{existing.Name}» скрыт в архив");
            }
            else
            {
                existing.IsHidden = false;
                _configStore.Save(_config);
                EmitToast("success", $"Туннель «{existing.Name}» возвращён из архива");
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> DeleteTunnelAsync(string id, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            TunnelRule? existing = _config.Tunnels.FirstOrDefault(
                t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));
            if (existing is null)
            {
                return EmitState();
            }

            TunnelRule previousRule = existing.Clone();
            TunnelRuntimeStatus? previousStatus = _rawTunnelStatuses.TryGetValue(previousRule.Id, out TunnelRuntimeStatus? prevSt)
                ? prevSt.Clone()
                : null;

            _config.Tunnels.Remove(existing);

            _configStore.Save(_config);
            await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
            await CloseTunnelConnectionsBestEffortAsync(previousRule, previousStatus, updatedRule: null, updatedStatus: null, ct).ConfigureAwait(false);
            EmitToast("info", $"Туннель '{existing.Name}' удалён");
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<int?> PingServerAsync(string name, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        if (_pingRun?.Join(name) is { } pending) return await pending.WaitAsync(ct).ConfigureAwait(false);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        try { return await MeasureSingleAsync(name, deadline.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
    }

    private async Task<int?> MeasureSingleAsync(string name, CancellationToken ct)
    {
        await _manualSlots.WaitAsync(ct).ConfigureAwait(false);
        Interlocked.Increment(ref _manualPingInFlight);
        Interlocked.Increment(ref _manualPingVersion);
        try
        {
            int? delay;
            string? resolvedNodeName = ResolvePingTargetNodeName(name);
            MihomoApiClient? api = _supervisor.IsRunning && _supervisor.ApiClient is { } liveApi
                ? liveApi
                : await EnsureProbeApiAsync(ct).ConfigureAwait(false);

            if (api is not null)
            {
                delay = await api.MeasureServerDelayAsync(name, ct).ConfigureAwait(false);
                if (!delay.HasValue && !string.IsNullOrWhiteSpace(resolvedNodeName) && resolvedNodeName != name)
                {
                    delay = await api.MeasureServerDelayAsync(resolvedNodeName, ct).ConfigureAwait(false);
                }

                if (!_supervisor.IsRunning && _probeSupervisor.IsRunning)
                {
                    ResetProbeIdleTimer();
                }
            }
            else
            {
                string lookupName = resolvedNodeName ?? name;
                ServerNode? node = _nodes.FirstOrDefault(n => string.Equals(n.Name, lookupName, StringComparison.Ordinal));
                if (node is null)
                {
                    return null;
                }

                string? localBindIp = await GetBestPhysicalIpv4Async(ct).ConfigureAwait(false);
                delay = await MeasureTcpPingAsync(node.Server, node.Port, localBindIp, 2500, ct).ConfigureAwait(false);
            }

            string targetName = resolvedNodeName ?? name;
            ServerNode? target = _nodes.FirstOrDefault(n => string.Equals(n.Name, targetName, StringComparison.Ordinal));
            if (target is not null)
            {
                target.PingMs = delay;
                _countries = NodeCatalog.BuildCountries(_nodes);
                SyncTunnelStatusMetadata(_lastSelectors);
                EmitState();
            }

            return delay;
        }
        finally
        {
            _manualSlots.Release();
            Interlocked.Decrement(ref _manualPingInFlight);
        }
    }

    public async Task<AppStateSnapshot> PingCountryServersAsync(string? countryCode = null, CancellationToken ct = default)
    {
        List<ServerNode> targets;
        if (!string.IsNullOrWhiteSpace(countryCode))
        {
            targets =
            [
                .. _nodes
                    .Where(n => string.Equals(n.CountryCode, countryCode.Trim(), StringComparison.OrdinalIgnoreCase))
                    .Take(16)
            ];
        }
        else
        {
            HashSet<string> targetNames = new(StringComparer.Ordinal);
            foreach (CountrySummary c in _countries)
            {
                if (!string.IsNullOrWhiteSpace(c.RecommendedServer))
                {
                    targetNames.Add(c.RecommendedServer);
                }

                if (!string.IsNullOrWhiteSpace(c.RecommendedLteServer))
                {
                    targetNames.Add(c.RecommendedLteServer);
                }
            }

            foreach (TunnelRule t in _config.Tunnels.Where(t => t.RouteMode == TunnelRouteMode.PinnedServer && !string.IsNullOrWhiteSpace(t.TargetKey)))
            {
                targetNames.Add(t.TargetKey);
            }

            targets = [.. _nodes.Where(n => targetNames.Contains(n.Name))];
        }

        return await PingTargetNodesAsync(targets, ct).ConfigureAwait(false);
    }

    public async Task<AppStateSnapshot> PingServersBatchAsync(IReadOnlyList<string> names, CancellationToken ct = default)
    {
        if (names is null || names.Count == 0)
        {
            return GetSnapshot();
        }

        HashSet<string> set = new(names.Where(n => !string.IsNullOrWhiteSpace(n)), StringComparer.Ordinal);
        List<ServerNode> targets = [.. _nodes.Where(n => set.Contains(n.Name))];
        return await PingTargetNodesAsync(targets, ct).ConfigureAwait(false);
    }

    private async Task<AppStateSnapshot> PingTargetNodesAsync(List<ServerNode> targets, CancellationToken ct)
    {
        if (targets.Count == 0)
        {
            return GetSnapshot();
        }

        var run = await BeginPingAsync(Guid.NewGuid().ToString("N"), targets.Select(n => n.Name).ToArray(), ct).ConfigureAwait(false);
        using var reg = ct.Register(() => run.Cancel("Проверка отменена"));
        await run.Completion.ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return GetSnapshot();
    }

    public Task<List<RunningAppInfo>> GetRunningAppsAsync(CancellationToken ct = default)
    {
        return Task.Run(RunningAppsScanner.Scan, ct);
    }

    public async Task<List<RadarItem>> GetRadarAsync(CancellationToken ct = default)
    {
        if (IsPreviewMode)
        {
            if (!_previewSimulatedRunning)
            {
                return [];
            }

            return BuildPreviewRadarItems();
        }

        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return [];
        }

        MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        Dictionary<string, RadarAggregate> grouped = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> tunnelConnectionCounts = new(StringComparer.Ordinal);

        foreach (MihomoConnectionItem conn in snap.Connections)
        {
            if (conn.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup))
            {
                continue;
            }

            string procName = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.Process);
            string procPath = conn.Metadata.ProcessPath ?? string.Empty;
            if (string.IsNullOrWhiteSpace(procName) && !string.IsNullOrWhiteSpace(procPath))
            {
                procName = Path.GetFileName(procPath);
            }

            string host = !string.IsNullOrWhiteSpace(conn.Metadata.Host)
                ? conn.Metadata.Host.Trim()
                : conn.Metadata.DestinationIP.Trim();

            string key = $"{procName}|{host}";
            string chain = conn.Chains.Count > 0 ? string.Join(" -> ", conn.Chains.AsEnumerable().Reverse()) : "DIRECT";
            string matchedTunnelId = ResolveMatchedTunnelId(conn.Chains);

            if (!string.IsNullOrEmpty(matchedTunnelId))
            {
                tunnelConnectionCounts[matchedTunnelId] = tunnelConnectionCounts.GetValueOrDefault(matchedTunnelId) + 1;
            }

            if (!grouped.TryGetValue(key, out RadarAggregate? agg))
            {
                agg = new RadarAggregate
                {
                    Key = key,
                    ProcessName = procName,
                    ProcessPath = procPath,
                    Host = host,
                    DestinationIp = conn.Metadata.DestinationIP,
                    CurrentChain = chain,
                    MatchedRule = string.IsNullOrWhiteSpace(conn.RulePayload) ? conn.Rule : $"{conn.Rule}:{conn.RulePayload}",
                    MatchedTunnelId = matchedTunnelId
                };
                grouped[key] = agg;
            }

            agg.UploadBytes += conn.Upload;
            agg.DownloadBytes += conn.Download;
            agg.ConnectionCount++;
        }

        List<RadarItem> items = new(grouped.Count);
        lock (_radarLock)
        {
            double elapsedSec = _lastRadarSampleAt == DateTimeOffset.MinValue
                ? 0
                : Math.Max(0.2, (now - _lastRadarSampleAt).TotalSeconds);

            _hasTrafficSample = elapsedSec > 0 && elapsedSec < 6 && snap.UploadTotal >= _prevTotalUpload && snap.DownloadTotal >= _prevTotalDownload;
            if (_hasTrafficSample)
            {
                _uploadSpeedBps = Math.Max(0, (long)((snap.UploadTotal - _prevTotalUpload) / elapsedSec));
                _downloadSpeedBps = Math.Max(0, (long)((snap.DownloadTotal - _prevTotalDownload) / elapsedSec));
            }

            _totalUploadBytes = snap.UploadTotal;
            _totalDownloadBytes = snap.DownloadTotal;
            _prevTotalUpload = snap.UploadTotal;
            _prevTotalDownload = snap.DownloadTotal;
            _lastRadarSampleAt = now;

            Dictionary<string, long> nextDownloadMap = new(StringComparer.Ordinal);
            foreach (RadarAggregate agg in grouped.Values)
            {
                nextDownloadMap[agg.Key] = agg.DownloadBytes;
                long speed = 0;
                if (elapsedSec > 0 && _prevItemDownloadBytes.TryGetValue(agg.Key, out long prevDl) && agg.DownloadBytes >= prevDl)
                {
                    speed = (long)((agg.DownloadBytes - prevDl) / elapsedSec);
                }

                items.Add(new RadarItem
                {
                    Key = agg.Key,
                    ProcessName = agg.ProcessName,
                    ProcessPath = agg.ProcessPath,
                    IconBase64 = RunningAppsScanner.TryGetIconBase64(agg.ProcessPath),
                    Host = agg.Host,
                    DestinationIp = agg.DestinationIp,
                    CurrentChain = agg.CurrentChain,
                    MatchedRule = agg.MatchedRule,
                    MatchedTunnelId = agg.MatchedTunnelId,
                    UploadBytes = agg.UploadBytes,
                    DownloadBytes = agg.DownloadBytes,
                    DownloadSpeedBps = speed,
                    ConnectionCount = agg.ConnectionCount
                });
            }

            _prevItemDownloadBytes = nextDownloadMap;
        }

        foreach (TunnelRuntimeStatus status in _tunnelStatuses.Values)
        {
            status.ActiveConnectionsCount = tunnelConnectionCounts.GetValueOrDefault(status.TunnelId);
        }

        return
        [
            .. items
                .OrderByDescending(i => i.DownloadSpeedBps)
                .ThenByDescending(i => i.DownloadBytes + i.UploadBytes)
                .Take(50)
        ];
    }

    public async Task<AppStateSnapshot> ReassignRadarItemAsync(
        string processName,
        string host,
        string targetTunnelId,
        TunnelRouteMode? routeMode = null,
        string? targetKey = null,
        string? newTunnelName = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string normProc = MihomoConfigGenerator.NormalizeProcessName(processName);
            string normHost = MihomoConfigGenerator.NormalizeDomain(host);
            bool hostIsIp = IPAddress.TryParse(host?.Trim(), out _);
            string? normalizedCidr = hostIsIp ? MihomoConfigGenerator.NormalizeIpCidr(host!) : null;
            bool shouldAddProc = !string.IsNullOrWhiteSpace(normProc) &&
                                 (string.IsNullOrWhiteSpace(normHost) || !BrowserProcesses.Contains(normProc));

            TunnelRule? target = _config.Tunnels.FirstOrDefault(
                t => string.Equals(t.Id, targetTunnelId, StringComparison.OrdinalIgnoreCase));
            TunnelRule? previousRule = target?.Clone();
            TunnelRuntimeStatus? previousStatus = target is not null &&
                _rawTunnelStatuses.TryGetValue(target.Id, out TunnelRuntimeStatus? prevSt)
                ? prevSt.Clone()
                : null;

            if (target is null)
            {
                string id = string.IsNullOrWhiteSpace(targetTunnelId) || targetTunnelId == "__new__"
                    ? $"custom_{Guid.NewGuid():N}"[..15]
                    : targetTunnelId.Trim();
                string fallbackName = !string.IsNullOrWhiteSpace(newTunnelName)
                    ? newTunnelName.Trim()
                    : (!string.IsNullOrWhiteSpace(normProc) ? normProc : normHost);

                target = new TunnelRule
                {
                    Id = id,
                    Name = fallbackName,
                    Icon = "shield",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = routeMode ?? TunnelRouteMode.MainVpn,
                    TargetKey = targetKey ?? string.Empty
                };
                _config.Tunnels.Add(target);
            }
            else
            {
                if (routeMode.HasValue)
                {
                    target.RouteMode = routeMode.Value;
                }

                if (targetKey is not null)
                {
                    target.TargetKey = targetKey;
                }

                target.Enabled = true;
            }

            foreach (TunnelRule other in _config.Tunnels)
            {
                if (string.Equals(other.Id, target.Id, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (hostIsIp && !string.IsNullOrWhiteSpace(normalizedCidr))
                {
                    other.IpCidrs.RemoveAll(c =>
                        string.Equals(MihomoConfigGenerator.NormalizeIpCidr(c), normalizedCidr, StringComparison.OrdinalIgnoreCase));
                }
                else if (!string.IsNullOrWhiteSpace(normHost))
                {
                    other.Domains.RemoveAll(d =>
                        string.Equals(MihomoConfigGenerator.NormalizeDomain(d), normHost, StringComparison.OrdinalIgnoreCase));
                }

                if (shouldAddProc)
                {
                    other.Processes.RemoveAll(p =>
                        string.Equals(MihomoConfigGenerator.NormalizeProcessName(p), normProc, StringComparison.OrdinalIgnoreCase));
                }
            }

            if (hostIsIp && !string.IsNullOrWhiteSpace(normalizedCidr))
            {
                if (!target.IpCidrs.Contains(normalizedCidr, StringComparer.OrdinalIgnoreCase))
                {
                    target.IpCidrs.Add(normalizedCidr);
                }
            }
            else if (!string.IsNullOrWhiteSpace(normHost))
            {
                if (!target.Domains.Contains(normHost, StringComparer.OrdinalIgnoreCase))
                {
                    target.Domains.Add(normHost);
                }
            }

            if (shouldAddProc)
            {
                if (!target.Processes.Contains(normProc, StringComparer.OrdinalIgnoreCase))
                {
                    target.Processes.Add(normProc);
                }
            }

            _configStore.Save(_config);
            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
            generated.InitialTunnelStatuses.TryGetValue(target.Id, out TunnelRuntimeStatus? updatedStatus);
            await CloseTunnelConnectionsBestEffortAsync(previousRule, previousStatus, target, updatedStatus, ct).ConfigureAwait(false);

            // Close existing connections for this process/host so new routing applies immediately.
            if (_supervisor.IsRunning && _supervisor.ApiClient is { } api)
            {
                try
                {
                    MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
                    foreach (MihomoConnectionItem conn in snap.Connections)
                    {
                        string connProc = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.Process);
                        string connHost = conn.Metadata.Host;
                        string connDestIp = conn.Metadata.DestinationIP;
                        bool matchProc = !string.IsNullOrWhiteSpace(normProc) &&
                                         string.Equals(connProc, normProc, StringComparison.OrdinalIgnoreCase);
                        bool matchHost = !string.IsNullOrWhiteSpace(normHost) &&
                                         (connHost.Contains(normHost, StringComparison.OrdinalIgnoreCase) ||
                                          string.Equals(connDestIp, normHost, StringComparison.OrdinalIgnoreCase));
                        if (matchProc || matchHost)
                        {
                            try
                            {
                                await api.CloseConnectionAsync(conn.Id, ct).ConfigureAwait(false);
                            }
                            catch (OperationCanceledException) when (ct.IsCancellationRequested)
                            {
                                throw;
                            }
                            catch
                            {
                                // Non-fatal if a single connection already closed.
                            }
                        }
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Non-fatal if connection close fails.
                }
            }

            EmitToast("success", $"Трафик переназначен в '{target.Name}'");
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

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
                EmitToast("info", "В режиме превью автозапуск Windows не изменяется");
                return EmitState();
            }

            AutostartService.SetAutostart(enabled, startMinimized);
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
                if (_supervisor.IsRunning && _config.MainVpnEnabled && !IsPreviewMode && !IsSelfTestMode)
                {
                    await _supervisor.SwitchSelectorAsync(MihomoConfigGenerator.ChromeUdpGroup,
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
                if (enabled && _supervisor.IsRunning)
                {
                    StartAutoPingLoop();
                }
                else if (!enabled)
                {
                    StopAutoPingLoop();
                }
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public static int NormalizeAutoUpdateSubscriptionIntervalHours(int hours)
    {
        if (hours < MinAutoUpdateSubscriptionIntervalHours)
        {
            return DefaultAutoUpdateSubscriptionIntervalHours;
        }

        return Math.Min(hours, MaxAutoUpdateSubscriptionIntervalHours);
    }

    public async Task<AppStateSnapshot> SetAutoUpdateSubscriptionAsync(
        bool enabled,
        int? intervalHours = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _config.AutoUpdateSubscriptionEnabled = enabled;
            if (intervalHours.HasValue)
            {
                _config.AutoUpdateSubscriptionIntervalHours =
                    NormalizeAutoUpdateSubscriptionIntervalHours(intervalHours.Value);
            }
            else
            {
                _config.AutoUpdateSubscriptionIntervalHours =
                    NormalizeAutoUpdateSubscriptionIntervalHours(_config.AutoUpdateSubscriptionIntervalHours);
            }

            _configStore.Save(_config);

            if (!IsPreviewMode)
            {
                if (enabled)
                {
                    StartAutoUpdateSubscriptionLoop();
                }
                else
                {
                    StopAutoUpdateSubscriptionLoop();
                }
            }

            EmitToast(
                "info",
                enabled
                    ? $"Автообновление подписки включено (раз в {_config.AutoUpdateSubscriptionIntervalHours} ч)"
                    : "Автообновление подписки выключено");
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
            string? normalizedMoscow = MihomoConfigGenerator.NormalizeFaceitMoscowServer(moscowServer);
            string? normalizedFar = MihomoConfigGenerator.NormalizeFaceitFarServer(farServer);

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
                if (!IsPreviewMode && _supervisor.IsRunning)
                {
                    await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                    hotReloaded = true;
                }
                else
                {
                    GeneratedMihomoConfig preview = MihomoConfigGenerator.Generate(
                        _config,
                        _nodes,
                        enableTun: !IsSelfTestMode,
                        preferredInterfaceIsUp: IsPreferredHotspotInterfaceUp());
                    UpdateGeneratedStatus(preview);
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
                await CloseFaceitMoscowWhitelistConnectionsBestEffortAsync(siteRouteChanged, ct).ConfigureAwait(false);
            }

            if (prevEnabled != enabled)
            {
                EmitToast(
                    "info",
                    enabled
                        ? "Игровой роутинг FACEIT включён"
                        : "Игровой роутинг FACEIT выключен");
            }
            else
            {
                EmitToast("info", "Настройки игрового роутинга FACEIT обновлены");
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetGeminiCalibrationSettingsAsync(
        bool enabled,
        CancellationToken ct = default)
    {
        bool shouldTriggerInitialCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;
        bool shouldTriggerPreviewCalibration = false;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            bool wasEnabled = _config.GeminiCalibrationEnabled;

            if (enabled)
            {
                if (string.IsNullOrWhiteSpace(_config.SubscriptionUrl) && _nodes.Count == 0)
                {
                    throw new InvalidOperationException("Сначала добавьте ссылку подписки.");
                }

                // Restore previously verified node from in-memory hot reserve if still present in subscription.
                GeminiCalibrationStatus cachedStatus = _geminiCalibration.BuildStatusSnapshot(true);
                if (!string.IsNullOrWhiteSpace(cachedStatus.ActiveNode) &&
                    _nodes.Any(n => string.Equals(n.Name, cachedStatus.ActiveNode, StringComparison.Ordinal)))
                {
                    _config.GeminiCalibrationActiveNode = cachedStatus.ActiveNode;
                }
                else if (!string.IsNullOrWhiteSpace(_config.GeminiCalibrationActiveNode) &&
                         _nodes.FirstOrDefault(n => string.Equals(n.Name, _config.GeminiCalibrationActiveNode, StringComparison.Ordinal)) is { } persistedNode)
                {
                    _geminiCalibration.RestorePersistedActiveNode(persistedNode.Name, persistedNode.PingMs);
                }
                else
                {
                    _config.GeminiCalibrationActiveNode = null;
                }

                _config.GeminiCalibrationEnabled = true;
            }
            else
            {
                _config.GeminiCalibrationEnabled = false;
                StopGeminiWatchdogLoop();
                CancelGeminiReserveRefill();
                CancelActiveGeminiCalibration();
                // Preserve in-memory hot reserve so re-enabling is instant.
            }

            _configStore.Save(_config);

            bool enabledChanged = wasEnabled != _config.GeminiCalibrationEnabled;
            if (!IsPreviewMode && _supervisor.IsRunning && enabledChanged)
            {
                await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                await CloseSmartGoogleAiConnectionsBestEffortAsync(includeMatchingSelectors: true, ct)
                    .ConfigureAwait(false);
            }
            else if (!_supervisor.IsRunning || IsPreviewMode)
            {
                GeneratedMihomoConfig preview = MihomoConfigGenerator.Generate(
                    _config,
                    _nodes,
                    enableTun: !IsSelfTestMode,
                    preferredInterfaceIsUp: IsPreferredHotspotInterfaceUp());
                UpdateGeneratedStatus(preview);
            }

            if (IsPreviewMode)
            {
                if (_config.GeminiCalibrationEnabled && NeedsInitialGeminiCalibration())
                {
                    shouldTriggerPreviewCalibration = true;
                }
            }
            else
            {
                SyncGeminiWatchdogForCurrentConfig();
                if (!IsSelfTestMode &&
                    _config.GeminiCalibrationEnabled &&
                    _supervisor.IsRunning &&
                    NeedsInitialGeminiCalibration())
                {
                    shouldTriggerInitialCalibration = true;
                }
                else if ((!IsSelfTestMode || EnableStartupReserveCheckInSelfTest) &&
                         _config.GeminiCalibrationEnabled &&
                         _supervisor.IsRunning &&
                         _geminiCalibration.BuildStatusSnapshot(true).ReserveCount < 2)
                {
                    shouldScheduleStartupReserveCheck = true;
                }
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
            if (shouldTriggerInitialCalibration)
            {
                TriggerBackgroundGeminiCalibration();
            }
            else if (shouldScheduleStartupReserveCheck)
            {
                ScheduleGeminiStartupReserveCheck();
            }
            else if (shouldTriggerPreviewCalibration)
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await RunPreviewGeminiCalibrationAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Preview calibration errors are recorded in GeminiCalibration.LastError.
                    }
                });
            }
        }
    }

    public async Task<AppStateSnapshot> RunGeminiCalibrationNowAsync(CancellationToken ct = default)
    {
        if (IsPreviewMode)
        {
            return await RunPreviewGeminiCalibrationAsync(ct).ConfigureAwait(false);
        }

        List<ServerNode> nodesSnapshot;
        bool hotspotLteMode;
        MihomoApiClient? api;
        List<int> probePorts;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_config.GeminiCalibrationEnabled)
            {
                throw new InvalidOperationException("Сначала включите Умную калибровку Google AI.");
            }

            if (!_supervisor.IsRunning || _supervisor.ApiClient is null || ActivePrimaryProbePort <= 0)
            {
                throw new InvalidOperationException("Запустите ядро CarbonVPN, чтобы выполнить подбор сервера.");
            }

            if (_nodes.Count == 0)
            {
                throw new InvalidOperationException("Список серверов пуст. Сначала загрузите подписку.");
            }

            nodesSnapshot = [.. _nodes];
            hotspotLteMode = _config.HotspotLteMode;
            api = _supervisor.ApiClient;
            probePorts = [.. _activeProbePorts];
        }
        finally
        {
            _opLock.Release();
        }

        CancelGeminiReserveRefill();
        using CancellationTokenSource runCts = CreateGeminiRunCts(ct);
        (IGeminiNodeProber prober, bool ownsProber) = CreateGeminiProber(api, probePorts);
        bool fastReturn = !IsSelfTestMode || EnableFastCalibrationReturnInSelfTest;
        bool shouldRefillReserveInBackground = false;
        try
        {
            List<ServerNode> candidateNodes = await PreFilterGeminiCandidatesByPingAsync(
                nodesSnapshot,
                hotspotLteMode,
                api,
                runCts.Token).ConfigureAwait(false);

            bool foundClean = await _geminiCalibration.CalibrateAsync(
                candidateNodes,
                prober,
                ApplyCalibratedNodeToSmartGoogleAiAsync,
                hotspotLteMode,
                onProgress: () => EmitState(),
                fastReturnOnFirstClean: fastReturn,
                ct: runCts.Token).ConfigureAwait(false);

            GeminiCalibrationStatus status = _geminiCalibration.BuildStatusSnapshot(_config.GeminiCalibrationEnabled);

            if (foundClean && !string.IsNullOrWhiteSpace(status.ActiveNode))
            {
                if (fastReturn && status.ReserveCount < GeminiCalibrationService.TargetCleanPoolSize - 1)
                {
                    shouldRefillReserveInBackground = true;
                }

                EmitToast("success", $"Google AI: подобран чистый сервер {status.ActiveNode} (резерв: {status.ReserveCount})");
            }
            else if (!string.IsNullOrWhiteSpace(status.LastError))
            {
                EmitToast("warning", status.LastError);
            }

            return EmitState();
        }
        finally
        {
            if (ownsProber && prober is IDisposable disposableProber)
            {
                disposableProber.Dispose();
            }

            ClearGeminiRunCts(runCts);
            if (shouldRefillReserveInBackground && !_disposed && _config.GeminiCalibrationEnabled && _supervisor.IsRunning)
            {
                TriggerBackgroundGeminiReserveRefill();
            }
        }
    }

    internal async Task<GeminiWatchdogOutcome> RunGeminiWatchdogTickAsync(CancellationToken ct = default)
    {
        if (_disposed || IsPreviewMode || !_config.GeminiCalibrationEnabled)
        {
            return GeminiWatchdogOutcome.Skipped;
        }

        List<ServerNode> nodesSnapshot;
        bool hotspotLteMode;
        MihomoApiClient? api;
        List<int> probePorts;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_config.GeminiCalibrationEnabled ||
                !_supervisor.IsRunning ||
                _supervisor.ApiClient is null ||
                ActivePrimaryProbePort <= 0 ||
                _nodes.Count == 0)
            {
                return GeminiWatchdogOutcome.Skipped;
            }

            nodesSnapshot = [.. _nodes];
            hotspotLteMode = _config.HotspotLteMode;
            api = _supervisor.ApiClient;
            probePorts = [.. _activeProbePorts];
        }
        finally
        {
            _opLock.Release();
        }

        string? currentLeafNode = await ResolveCurrentGroupLeafNodeAsync(
            api,
            MihomoConfigGenerator.SmartGoogleAiGroupName,
            ct).ConfigureAwait(false);

        (IGeminiNodeProber prober, bool ownsProber) = CreateGeminiProber(api, probePorts);
        Func<string, CancellationToken, Task<int?>>? delayMeasurer = GetGeminiDelayMeasurer(api);
        bool fastReturn = !IsSelfTestMode || EnableFastCalibrationReturnInSelfTest;
        bool shouldRefillReserve = false;
        try
        {
            GeminiWatchdogOutcome outcome = await _geminiCalibration.CheckCurrentAndFailoverAsync(
                currentLeafNode,
                nodesSnapshot,
                prober,
                ApplyCalibratedNodeToSmartGoogleAiAsync,
                hotspotLteMode,
                onProgress: () => EmitState(),
                measureDelayAsync: delayMeasurer,
                fastReturnOnFirstClean: fastReturn,
                ct: ct).ConfigureAwait(false);

            GeminiCalibrationStatus st = _geminiCalibration.BuildStatusSnapshot(_config.GeminiCalibrationEnabled);
            if (outcome is GeminiWatchdogOutcome.FailedOverFromReserve or GeminiWatchdogOutcome.RefilledPool)
            {
                if (!string.IsNullOrWhiteSpace(st.ActiveNode))
                {
                    EmitToast("info", $"Google AI: переключено на чистый сервер {st.ActiveNode}");
                }
            }

            if ((outcome == GeminiWatchdogOutcome.Healthy && st.ReserveCount < 2) ||
                (outcome == GeminiWatchdogOutcome.RefilledPool && fastReturn && st.ReserveCount < GeminiCalibrationService.TargetCleanPoolSize - 1))
            {
                shouldRefillReserve = true;
            }

            EmitState();
            return outcome;
        }
        finally
        {
            if (ownsProber && prober is IDisposable disposableProber)
            {
                disposableProber.Dispose();
            }

            if (shouldRefillReserve && !_disposed && _config.GeminiCalibrationEnabled && _supervisor.IsRunning)
            {
                TriggerBackgroundGeminiReserveRefill();
            }
        }
    }

    internal async Task<int> RunGeminiReserveRefillAsync(CancellationToken ct = default)
    {
        if (_disposed || IsPreviewMode || !_config.GeminiCalibrationEnabled)
        {
            return 0;
        }

        List<ServerNode> nodesSnapshot;
        bool hotspotLteMode;
        MihomoApiClient? api;
        List<int> probePorts;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_config.GeminiCalibrationEnabled ||
                !_supervisor.IsRunning ||
                _supervisor.ApiClient is null ||
                ActivePrimaryProbePort <= 0 ||
                _nodes.Count == 0)
            {
                return 0;
            }

            if (_geminiCalibration.BuildStatusSnapshot(true).ReserveCount >= GeminiCalibrationService.TargetCleanPoolSize - 1)
            {
                return 0;
            }

            nodesSnapshot = [.. _nodes];
            hotspotLteMode = _config.HotspotLteMode;
            api = _supervisor.ApiClient;
            probePorts = [.. _activeProbePorts];
        }
        finally
        {
            _opLock.Release();
        }

        string? currentLeafNode = await ResolveCurrentGroupLeafNodeAsync(
            api,
            MihomoConfigGenerator.SmartGoogleAiGroupName,
            ct).ConfigureAwait(false);

        (IGeminiNodeProber prober, bool ownsProber) = CreateGeminiProber(api, probePorts);
        try
        {
            List<ServerNode> candidateNodes = await PreFilterGeminiCandidatesByPingAsync(
                nodesSnapshot,
                hotspotLteMode,
                api,
                ct).ConfigureAwait(false);

            // Preserve existing in-memory reserve nodes in the available set so a single 1200ms pre-filter miss doesn't drop them.
            GeminiCalibrationStatus currentStatus = _geminiCalibration.BuildStatusSnapshot(true);
            if (currentStatus.ReserveNodes.Count > 0 && candidateNodes.Count < nodesSnapshot.Count)
            {
                HashSet<string> candidateNames = new(candidateNodes.Select(n => n.Name), StringComparer.Ordinal);
                foreach (string reserveName in currentStatus.ReserveNodes)
                {
                    if (!candidateNames.Contains(reserveName) &&
                        nodesSnapshot.FirstOrDefault(n => string.Equals(n.Name, reserveName, StringComparison.Ordinal)) is { } reserveNode)
                    {
                        candidateNodes.Add(reserveNode);
                        candidateNames.Add(reserveName);
                    }
                }
            }

            int added = await _geminiCalibration.RefillReserveAsync(
                currentLeafNode,
                candidateNodes,
                prober,
                hotspotLteMode,
                onProgress: () => EmitState(),
                ct: ct).ConfigureAwait(false);

            if (added > 0)
            {
                EmitState();
            }

            return added;
        }
        finally
        {
            if (ownsProber && prober is IDisposable disposableProber)
            {
                disposableProber.Dispose();
            }
        }
    }

    private async Task<AppStateSnapshot> RunPreviewGeminiCalibrationAsync(CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_config.GeminiCalibrationEnabled)
            {
                throw new InvalidOperationException("Сначала включите Умную калибровку Google AI.");
            }

            List<ServerNode> candidates = GeminiCalibrationService.SelectCandidates(_nodes, _config.HotspotLteMode);
            if (candidates.Count == 0)
            {
                throw new InvalidOperationException("В подписке нет подходящих статичных серверов.");
            }

            PreviewStaticProber previewProber = new();
            await _geminiCalibration.CalibrateAsync(
                _nodes,
                previewProber,
                (nodeName, _) =>
                {
                    _config.GeminiCalibrationActiveNode = nodeName;
                    return Task.CompletedTask;
                },
                _config.HotspotLteMode,
                onProgress: () => EmitState(),
                confirmFirstCandidateOnWeb: false,
                ct: ct).ConfigureAwait(false);

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task ApplyCalibratedNodeToSmartGoogleAiAsync(string cleanNodeName, CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_config.GeminiCalibrationEnabled)
            {
                return;
            }

            bool hadValidNode = !string.IsNullOrWhiteSpace(_config.GeminiCalibrationActiveNode) &&
                _nodes.Any(n => string.Equals(n.Name, _config.GeminiCalibrationActiveNode, StringComparison.Ordinal));

            _config.GeminiCalibrationActiveNode = cleanNodeName;
            _configStore.Save(_config);

            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(
                _config,
                _nodes,
                enableTun: !IsSelfTestMode,
                preferredInterfaceIsUp: GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface: false),
                overrideProbePorts: _activeProbePorts.Count > 0 ? _activeProbePorts : null);

            if (!_supervisor.IsRunning)
            {
                UpdateGeneratedStatus(generated);
                EmitState();
                return;
            }

            bool needsReload = !hadValidNode;
            if (!needsReload)
            {
                try
                {
                    await _supervisor.SwitchSelectorAsync(
                        MihomoConfigGenerator.SmartGoogleAiGroupName,
                        cleanNodeName,
                        ct).ConfigureAwait(false);
                }
                catch (InvalidOperationException) when (!ct.IsCancellationRequested)
                {
                    // Fallback if SMART_GOOGLE_AI in running Mihomo did not yet contain cleanNodeName.
                    needsReload = true;
                }
            }

            if (needsReload)
            {
                await RegenerateAndHotReloadIfRunningAsync(ct, generated).ConfigureAwait(false);
            }
            else
            {
                UpdateGeneratedStatus(generated);
                await RefreshActiveNodeFromApiAsync(ct).ConfigureAwait(false);
            }

            await CloseSmartGoogleAiConnectionsBestEffortAsync(includeMatchingSelectors: !hadValidNode, ct)
                .ConfigureAwait(false);
            EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private static async Task<string?> ResolveCurrentGroupLeafNodeAsync(
        MihomoApiClient api,
        string groupName,
        CancellationToken ct)
    {
        try
        {
            Dictionary<string, MihomoProxyInfo> proxies = await api.GetProxiesAsync(ct).ConfigureAwait(false);
            string current = groupName;
            HashSet<string> visited = new(StringComparer.Ordinal);

            for (int depth = 0; depth < 6; depth++)
            {
                if (!visited.Add(current))
                {
                    break;
                }

                if (!proxies.TryGetValue(current, out MihomoProxyInfo? info))
                {
                    return null;
                }

                if (string.IsNullOrWhiteSpace(info.Now))
                {
                    return current is "DIRECT" or "REJECT" ||
                           string.Equals(current, groupName, StringComparison.Ordinal) ||
                           current.StartsWith("TUNNEL_", StringComparison.Ordinal)
                        ? null
                        : current;
                }

                current = info.Now;
                if (current is "DIRECT" or "REJECT")
                {
                    return null;
                }
            }

            return current is "DIRECT" or "REJECT" ||
                   string.Equals(current, groupName, StringComparison.Ordinal) ||
                   current.StartsWith("TUNNEL_", StringComparison.Ordinal)
                ? null
                : current;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private bool NeedsInitialGeminiCalibration()
    {
        GeminiCalibrationStatus snapshot = _geminiCalibration.BuildStatusSnapshot(_config.GeminiCalibrationEnabled);
        if (string.IsNullOrWhiteSpace(snapshot.ActiveNode))
        {
            return true;
        }

        return !_nodes.Any(n => string.Equals(n.Name, snapshot.ActiveNode, StringComparison.Ordinal));
    }

    private void TriggerBackgroundGeminiCalibration()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await RunGeminiCalibrationNowAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Background initial calibration errors are recorded in GeminiCalibration.LastError.
            }
        });
    }

    private void SyncGeminiWatchdogForCurrentConfig()
    {
        if (_disposed || IsPreviewMode)
        {
            return;
        }

        if (_config.GeminiCalibrationEnabled && _supervisor.IsRunning)
        {
            StartGeminiWatchdogLoop();
        }
        else
        {
            StopGeminiWatchdogLoop();
        }
    }

    private void StartGeminiWatchdogLoop()
    {
        StopGeminiWatchdogLoop();
        if (_disposed || IsPreviewMode || !_config.GeminiCalibrationEnabled || !_supervisor.IsRunning)
        {
            return;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        TimeSpan interval = GeminiWatchdogInterval > TimeSpan.Zero
            ? GeminiWatchdogInterval
            : GeminiCalibrationService.DefaultWatchdogInterval;

        lock (_geminiWatchdogLoopLock)
        {
            if (_disposed)
            {
                cts.Dispose();
                return;
            }

            _geminiWatchdogCts = cts;
            _geminiWatchdogTask = Task.Run(async () =>
            {
                using PeriodicTimer timer = new(interval);
                try
                {
                    while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
                    {
                        if (_disposed || !_supervisor.IsRunning || !_config.GeminiCalibrationEnabled)
                        {
                            break;
                        }

                        try
                        {
                            await RunGeminiWatchdogTickAsync(token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            break;
                        }
                        catch
                        {
                            // Watchdog is best-effort and must not crash the core loop.
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    // Expected on stop or disable.
                }
            }, token);
        }
    }

    private void StopGeminiWatchdogLoop()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_geminiWatchdogLoopLock)
        {
            cts = _geminiWatchdogCts;
            task = _geminiWatchdogTask;
            _geminiWatchdogCts = null;
            _geminiWatchdogTask = null;
        }

        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
            task?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore cancellation wait errors.
        }
        finally
        {
            cts.Dispose();
        }
    }

    private CancellationTokenSource CreateGeminiRunCts(CancellationToken callerCt)
    {
        CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(callerCt);
        CancellationTokenSource? previous;
        lock (_geminiRunLock)
        {
            previous = _geminiRunCts;
            _geminiRunCts = linked;
        }

        try { previous?.Cancel(); } catch { }
        return linked;
    }

    private void ClearGeminiRunCts(CancellationTokenSource current)
    {
        lock (_geminiRunLock)
        {
            if (ReferenceEquals(_geminiRunCts, current))
            {
                _geminiRunCts = null;
            }
        }
    }

    private void CancelActiveGeminiCalibration()
    {
        CancellationTokenSource? active;
        lock (_geminiRunLock)
        {
            active = _geminiRunCts;
            _geminiRunCts = null;
        }

        try { active?.Cancel(); } catch { }
    }

    private (IGeminiNodeProber Prober, bool OwnsProber) CreateGeminiProber(
        MihomoApiClient api,
        IReadOnlyList<int> probePorts)
    {
        if (GeminiMultiPortProberFactory is not null)
        {
            return (GeminiMultiPortProberFactory(api, probePorts), false);
        }

        if (GeminiProberFactory is not null)
        {
            return (GeminiProberFactory(api, probePorts[0]), false);
        }

        return (new MihomoGeminiNodeProber(api, probePorts), true);
    }

    private Func<string, CancellationToken, Task<int?>>? GetGeminiDelayMeasurer(MihomoApiClient api)
    {
        if (GeminiDelayMeasurer is not null)
        {
            return GeminiDelayMeasurer;
        }

        if (IsSelfTestMode && (GeminiProberFactory is not null || GeminiMultiPortProberFactory is not null))
        {
            return null;
        }

        return (nodeName, token) => api.MeasureDelayAsync(nodeName, timeoutMs: 3000, ct: token);
    }

    private async Task<List<ServerNode>> PreFilterGeminiCandidatesByPingAsync(
        List<ServerNode> nodesSnapshot,
        bool hotspotLteMode,
        MihomoApiClient api,
        CancellationToken ct)
    {
        Func<string, CancellationToken, Task<int?>>? delayMeasurer = GeminiDelayMeasurer;
        if (delayMeasurer is null)
        {
            if (IsSelfTestMode && (GeminiProberFactory is not null || GeminiMultiPortProberFactory is not null))
            {
                return nodesSnapshot;
            }

            delayMeasurer = (name, token) =>
                api.MeasureDelayAsync(name, "https://www.gstatic.com/generate_204", timeoutMs: 1200, ct: token);
        }

        List<ServerNode> candidates =
        [
            .. GeminiCalibrationService
                .SelectCandidates(nodesSnapshot, hotspotLteMode)
                .Take(GeminiCalibrationService.MaxCandidatesPerRun)
        ];
        if (candidates.Count == 0)
        {
            return nodesSnapshot;
        }

        List<ServerNode> alive = [];
        object aliveLock = new();
        using SemaphoreSlim gate = new(14, 14);

        Task[] tasks = [.. candidates.Select(async node =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                int? delay = await delayMeasurer(node.Name, ct).ConfigureAwait(false);
                if (delay is > 0)
                {
                    node.PingMs = delay;
                    lock (aliveLock)
                    {
                        alive.Add(node);
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Non-fatal per-node pre-filter failure.
            }
            finally
            {
                gate.Release();
            }
        })];

        await Task.WhenAll(tasks).ConfigureAwait(false);

        // Safe fallback: if every candidate failed ping pre-filter (e.g. offline/blocked gstatic), keep full list.
        return alive.Count > 0 ? alive : nodesSnapshot;
    }

    private CancellationTokenSource ReplaceGeminiReserveCts()
    {
        CancellationTokenSource next = new();
        CancellationTokenSource? previous;
        lock (_geminiReserveLock)
        {
            previous = _geminiReserveCts;
            _geminiReserveCts = next;
        }

        try { previous?.Cancel(); } catch { }
        return next;
    }

    private void ClearGeminiReserveCts(CancellationTokenSource current)
    {
        lock (_geminiReserveLock)
        {
            if (ReferenceEquals(_geminiReserveCts, current))
            {
                _geminiReserveCts = null;
            }
        }
    }

    private void CancelGeminiReserveRefill()
    {
        CancellationTokenSource? active;
        lock (_geminiReserveLock)
        {
            active = _geminiReserveCts;
            _geminiReserveCts = null;
        }

        try { active?.Cancel(); } catch { }
    }

    private void ScheduleGeminiStartupReserveCheck()
    {
        if (_disposed || IsPreviewMode || !_config.GeminiCalibrationEnabled || !_supervisor.IsRunning)
        {
            return;
        }

        CancellationTokenSource cts = ReplaceGeminiReserveCts();
        CancellationToken token = cts.Token;
        TimeSpan delay = GeminiStartupReserveDelay > TimeSpan.Zero
            ? GeminiStartupReserveDelay
            : TimeSpan.FromSeconds(25);

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delay, token).ConfigureAwait(false);
                if (token.IsCancellationRequested ||
                    _disposed ||
                    !_supervisor.IsRunning ||
                    !_config.GeminiCalibrationEnabled)
                {
                    return;
                }

                // First verify current active node via watchdog: if dead/geo-blocked, failover immediately;
                // if healthy and ReserveCount < 2, watchdog triggers silent reserve refill without touching SMART_GOOGLE_AI.
                await RunGeminiWatchdogTickAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when cancelled by StopCore, disable, or manual calibration.
            }
            catch
            {
                // Best-effort startup check must not crash background thread.
            }
            finally
            {
                ClearGeminiReserveCts(cts);
                cts.Dispose();
            }
        }, token);
    }

    private void TriggerBackgroundGeminiReserveRefill()
    {
        if (_disposed || IsPreviewMode || !_config.GeminiCalibrationEnabled || !_supervisor.IsRunning)
        {
            return;
        }

        CancellationTokenSource cts = ReplaceGeminiReserveCts();
        CancellationToken token = cts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                await RunGeminiReserveRefillAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when cancelled by StopCore, disable, or manual calibration.
            }
            catch
            {
                // Background reserve refill is best-effort.
            }
            finally
            {
                ClearGeminiReserveCts(cts);
                cts.Dispose();
            }
        }, token);
    }

    private List<int> ResolveAvailableProbePorts()
    {
        int basePort = _config.ProbePort is > 0 and <= 65535
            ? _config.ProbePort
            : MihomoConfigGenerator.DefaultProbePort;

        List<int> ports = new(MihomoConfigGenerator.DefaultProbeSlotCount);
        HashSet<int> used = [_config.MixedPort, _config.ApiPort];

        for (int slot = 0; slot < MihomoConfigGenerator.DefaultProbeSlotCount; slot++)
        {
            int preferred = basePort + slot;
            if (preferred is > 0 and <= 65535 &&
                !used.Contains(preferred) &&
                IsLoopbackPortAvailable(preferred))
            {
                used.Add(preferred);
                ports.Add(preferred);
                continue;
            }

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

        return ports;
    }

    private static bool IsLoopbackPortAvailable(int port)
    {
        try
        {
            using TcpListener listener = new(IPAddress.Loopback, port);
            listener.Start();
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    internal static bool IsFaceitMoscowWhitelistConnection(MihomoConnectionItem conn, bool siteRouteChanged)
    {
        if (conn?.Metadata is null)
        {
            return false;
        }

        if (conn.Metadata.DestinationIP.StartsWith("127.", StringComparison.Ordinal) ||
            conn.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup))
        {
            return false;
        }

        if (MatchesAnyDomainSuffix(conn.Metadata.Host, MihomoConfigGenerator.FaceitMoscowWhitelistResetDomains) ||
            MatchesAnyDomainSuffix(conn.Metadata.SniffHost, MihomoConfigGenerator.FaceitMoscowWhitelistResetDomains))
        {
            return true;
        }

        string connProc = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.Process);
        if (string.IsNullOrWhiteSpace(connProc) && !string.IsNullOrWhiteSpace(conn.Metadata.ProcessPath))
        {
            connProc = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.ProcessPath);
        }

        if (string.Equals(connProc, MihomoConfigGenerator.FaceitServiceProcessName, StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(conn.Metadata.Network?.Trim(), "udp", StringComparison.OrdinalIgnoreCase);
        }

        // Refresh pooled HTTP/2 and QUIC connections only when the site's route changes.
        return siteRouteChanged && !string.Equals(connProc, "cs2.exe", StringComparison.OrdinalIgnoreCase) &&
            (MihomoConfigGenerator.IsFaceitDomain(MihomoConfigGenerator.NormalizeDomain(conn.Metadata.Host)) ||
             MihomoConfigGenerator.IsFaceitDomain(MihomoConfigGenerator.NormalizeDomain(conn.Metadata.SniffHost)));
    }

    private static bool MatchesAnyDomainSuffix(string? rawHost, IReadOnlyList<string> domains)
    {
        string normalizedHost = MihomoConfigGenerator.NormalizeDomain(rawHost ?? string.Empty);
        if (string.IsNullOrWhiteSpace(normalizedHost))
        {
            return false;
        }

        foreach (string domain in domains)
        {
            if (string.Equals(normalizedHost, domain, StringComparison.OrdinalIgnoreCase) ||
                normalizedHost.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private async Task CloseFaceitMoscowWhitelistConnectionsBestEffortAsync(bool siteRouteChanged, CancellationToken ct)
    {
        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return;
        }

        try
        {
            MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (MihomoConnectionItem conn in snap.Connections)
            {
                if (!IsFaceitMoscowWhitelistConnection(conn, siteRouteChanged))
                {
                    continue;
                }

                try
                {
                    await api.CloseConnectionAsync(conn.Id, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Non-fatal if a single connection already closed.
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Non-fatal cleanup of stale FACEIT routing connections.
        }
    }

    private async Task CloseSmartGoogleAiConnectionsBestEffortAsync(
        bool includeMatchingSelectors,
        CancellationToken ct)
    {
        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return;
        }

        try
        {
            MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (MihomoConnectionItem conn in snap.Connections)
            {
                if (conn.Metadata.DestinationIP.StartsWith("127.", StringComparison.Ordinal) ||
                    conn.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup))
                {
                    continue;
                }

                bool belongsToSmartGroup = conn.Chains.Contains(
                    MihomoConfigGenerator.SmartGoogleAiGroupName,
                    StringComparer.Ordinal);
                bool matchesGoogleAiSelectors = includeMatchingSelectors &&
                    ConnectionMatchesSelectors(
                        conn,
                        MihomoConfigGenerator.SmartGoogleAiProcesses,
                        MihomoConfigGenerator.SmartGoogleAiDomains,
                        []);

                if (belongsToSmartGroup || matchesGoogleAiSelectors)
                {
                    try
                    {
                        await api.CloseConnectionAsync(conn.Id, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch
                    {
                        // Non-fatal if a single connection already closed.
                    }
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Non-fatal cleanup of stale SMART_GOOGLE_AI connections.
        }
    }

    private sealed class PreviewStaticProber : IGeminiNodeProber
    {
        public Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct) =>
            Task.FromResult(new GeminiProbeResult(GeminiProbeVerdict.Clean, 403, "Preview clean"));

        public Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct) =>
            Task.FromResult(GeminiProbeVerdict.Clean);
    }

    private void UpdateConnectedSinceForMainVpnState()
    {
        if (IsCoreEffectivelyRunning && _config.MainVpnEnabled)
        {
            _connectedSinceUtc ??= DateTimeOffset.UtcNow;
        }
        else
        {
            _connectedSinceUtc = null;
        }
    }

    public async Task<AppStateSnapshot> SetSubscriptionUrlAsync(string url, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            _config.SubscriptionUrl = url?.Trim() ?? string.Empty;
            _config.CachedMeta ??= new SubscriptionMeta();
            _config.CachedMeta.HasSourceUrl = !string.IsNullOrWhiteSpace(_config.SubscriptionUrl);
            _config.CachedMeta.MaskedSourceUrl = ConfigStore.MaskUrl(_config.SubscriptionUrl);
            _configStore.Save(_config);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        await _updateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_appUpdate.Status is "downloading" or "installing")
            {
                return EmitState();
            }

            string currentVersion = AppUpdateService.GetCurrentVersion();
            _appUpdate = new AppUpdateInfo
            {
                CurrentVersion = currentVersion,
                Status = "checking"
            };
            EmitState();

            int? localPort = _supervisor.IsRunning ? _config.MixedPort : null;
            _appUpdate = await _updateService
                .CheckForUpdatesAsync(currentVersion, AppContext.BaseDirectory, localPort, ct)
                .ConfigureAwait(false);
            return EmitState();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _appUpdate = new AppUpdateInfo
            {
                CurrentVersion = AppUpdateService.GetCurrentVersion(),
                Status = "error",
                CheckedAt = DateTimeOffset.UtcNow,
                Error = ex.Message
            };
            return EmitState();
        }
        finally
        {
            _updateLock.Release();
        }
    }

    public async Task<PreparedAppUpdate?> PrepareAppUpdateAsync(CancellationToken ct = default)
    {
        if (IsPreviewMode || IsSelfTestMode)
        {
            _appUpdate.Status = "error";
            _appUpdate.Error = "Установка обновлений отключена в режиме превью и самопроверки.";
            EmitState();
            return null;
        }

        await _updateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_appUpdate.UpdateAvailable || string.IsNullOrWhiteSpace(_appUpdate.DownloadUrl))
            {
                throw new InvalidOperationException("Нет доступного обновления. Сначала нажмите «Проверить обновления».");
            }

            AppUpdateInfo targetUpdate = _appUpdate.Clone();
            _appUpdate.Status = "downloading";
            _appUpdate.DownloadProgress = 0;
            _appUpdate.DownloadedBytes = 0;
            _appUpdate.Error = null;
            EmitState();

            int? localPort = _supervisor.IsRunning ? _config.MixedPort : null;
            bool coreWasRunning = _supervisor.IsRunning;

            PreparedAppUpdate prepared = await _updateService.DownloadAndPrepareUpdateAsync(
                targetUpdate,
                AppContext.BaseDirectory,
                coreWasRunning,
                Environment.ProcessId,
                localPort,
                (pct, downloaded, total) =>
                {
                    _appUpdate.DownloadProgress = pct;
                    _appUpdate.DownloadedBytes = downloaded;
                    if (total > 0)
                    {
                        _appUpdate.TotalBytes = total;
                    }

                    EmitState();
                },
                ct).ConfigureAwait(false);

            _appUpdate.Status = "installing";
            _appUpdate.DownloadProgress = 100;
            EmitState();
            return prepared;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _appUpdate.Status = _appUpdate.UpdateAvailable ? "available" : "idle";
            _appUpdate.DownloadProgress = null;
            EmitState();
            throw;
        }
        catch (Exception ex)
        {
            _appUpdate.Status = "error";
            _appUpdate.DownloadProgress = null;
            _appUpdate.Error = ex.Message;
            EmitState();
            throw;
        }
        finally
        {
            _updateLock.Release();
        }
    }

    public AppStateSnapshot MarkUpdateFailed(string errorMessage)
    {
        _appUpdate.Status = "error";
        _appUpdate.DownloadProgress = null;
        _appUpdate.Error = errorMessage;
        return EmitState();
    }

    private async Task ApplyMainSelectionAsync(CancellationToken ct)
    {
        _configStore.Save(_config);
        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(
            _config,
            _nodes,
            enableTun: !IsSelfTestMode,
            preferredInterfaceIsUp: GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface: false),
            overrideProbePorts: _activeProbePorts.Count > 0 ? _activeProbePorts : null);
        if (!_supervisor.IsRunning)
        {
            UpdateGeneratedStatus(generated);
            return;
        }

        var targets = generated.MainSelectorTargets(_config.Tunnels);
        bool needsReload = _config.MainVpnEnabled && !_coreStartedWithVpnDns;
        if (!needsReload)
        {
            try
            {
                foreach ((string group, string target) in targets)
                {
                    await _supervisor.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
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
            UpdateGeneratedStatus(generated);
            await RefreshActiveNodeFromApiAsync(ct).ConfigureAwait(false);
        }
        await CloseMainConnectionsBestEffortAsync(targets, ct).ConfigureAwait(false);
    }

    private void UpdateGeneratedStatus(GeneratedMihomoConfig generated)
    {
        _configWarnings = generated.Warnings;
        _hasMoscowServers = generated.HasMoscowServers;
        _faceitWebBlocked = generated.FaceitWeb == "REJECT";
        _lastSelectors = null;
        _mainDirect = false;
        _mainConfirmed = false;
        _mainBlocked = generated.ActiveMainNode == "REJECT";
        var special = new Dictionary<string, string>();
        if (generated.FaceitWeb != null) special["FACEIT · сайт и Москва"] = generated.FaceitWeb;
        if (generated.FaceitFar != null) special["FACEIT · остальные пробы"] = generated.FaceitFar;
        if (generated.ActiveSmartGoogleAiNode != null) special["Google AI"] = generated.ActiveSmartGoogleAiNode;
        _specialRoutes = special;
        _activeMainNode = HumanizeTargetName(generated.ActiveMainNode);
        _rawTunnelStatuses = CloneTunnelStatuses(generated.InitialTunnelStatuses);
        _tunnelStatuses = CloneTunnelStatuses(generated.InitialTunnelStatuses);
        SyncTunnelStatusMetadata();
    }

    private static Dictionary<string, TunnelRuntimeStatus> CloneTunnelStatuses(
        IReadOnlyDictionary<string, TunnelRuntimeStatus> source)
    {
        Dictionary<string, TunnelRuntimeStatus> copy = new(source.Count, StringComparer.Ordinal);
        foreach ((string key, TunnelRuntimeStatus value) in source)
        {
            copy[key] = value.Clone();
        }

        return copy;
    }

    private bool GetEffectivePreferredHotspotInterfaceIsUp(bool reprobeTunInterface) =>
        _supervisor.IsRunning && !reprobeTunInterface
            ? _runningPreferredHotspotInterfaceIsUp
            : IsPreferredHotspotInterfaceUp();

    private async Task<GeneratedMihomoConfig> RegenerateAndHotReloadIfRunningAsync(
        CancellationToken ct,
        GeneratedMihomoConfig? generated = null,
        bool reprobeTunInterface = false)
    {
        bool preferredInterfaceIsUp = GetEffectivePreferredHotspotInterfaceIsUp(reprobeTunInterface);
        generated ??= MihomoConfigGenerator.Generate(
            _config,
            _nodes,
            enableTun: !IsSelfTestMode,
            preferredInterfaceIsUp: preferredInterfaceIsUp,
            overrideProbePorts: _activeProbePorts.Count > 0 ? _activeProbePorts : null);
        if (!_supervisor.IsRunning)
        {
            UpdateGeneratedStatus(generated);
            return generated;
        }

        string mihomoExe = Path.Combine(_runtimeDir, "mihomo.exe");
        SyncGeoAssets(_runtimeDir, _workDir);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, generated.Yaml, _workDir, ct)
            .ConfigureAwait(false);
        await _supervisor.HotReloadAsync(generated.Yaml, force: false, ct).ConfigureAwait(false);
        _coreStartedWithVpnDns = _config.MainVpnEnabled;
        if (reprobeTunInterface)
        {
            _runningPreferredHotspotInterfaceIsUp = preferredInterfaceIsUp;
        }
        await SyncSelectorsAfterReloadAsync(generated, ct).ConfigureAwait(false);
        UpdateGeneratedStatus(generated);
        await RefreshActiveNodeFromApiAsync(ct).ConfigureAwait(false);
        return generated;
    }

    private async Task SyncSelectorsAfterReloadAsync(GeneratedMihomoConfig generated, CancellationToken ct)
    {
        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return;
        }

        try
        {
            Dictionary<string, MihomoProxyInfo> proxies = await api.GetProxiesAsync(ct).ConfigureAwait(false);
            foreach ((string group, string expectedTarget) in generated.AllSelectorTargets(_config.Tunnels))
            {
                if (proxies.TryGetValue(group, out MihomoProxyInfo? info) &&
                    !string.Equals(info.Now, expectedTarget, StringComparison.Ordinal) &&
                    info.All.Contains(expectedTarget, StringComparer.Ordinal))
                {
                    await _supervisor.SwitchSelectorAsync(group, expectedTarget, ct).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Non-fatal selector sync fallback.
        }
    }

    // A selector may reference another selector, e.g. tunnel -> MAIN-VPN -> country.
    private static string ResolveLiveSelector(string name, Dictionary<string, MihomoProxyInfo>? selectors)
    {
        if (selectors == null) return name;
        for (int i = 0; i < 8 && selectors.TryGetValue(name, out var group); i++)
        {
            if (string.IsNullOrWhiteSpace(group.Now) || group.Now == name) break;
            name = group.Now;
        }
        return name;
    }

    private Dictionary<string, string> SpecialRoutes()
    {
        var selectors = _lastSelectors;
        return _specialRoutes.ToDictionary(pair => pair.Key, pair =>
        {
            var name = ResolveLiveSelector(pair.Value, selectors);
            return name switch
            {
                "FACEIT-FAR-UDP" => "Автовыбор",
                "FACEIT-MOSCOW" => _config.FaceitMoscowServer ?? "Москва",
                _ => HumanizeTargetName(name)
            };
        });
    }

    private async Task RefreshActiveNodeFromApiAsync(CancellationToken ct)
    {
        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return;
        }

        try
        {
            Dictionary<string, MihomoProxyInfo> proxies = await api.GetProxiesAsync(ct).ConfigureAwait(false);
            if (proxies.TryGetValue("MAIN-VPN", out MihomoProxyInfo? mainInfo) && !string.IsNullOrWhiteSpace(mainInfo.Now))
            {
                _lastSelectors = proxies;
                string resolved = ResolveLiveSelector(mainInfo.Now, proxies);
                _mainBlocked = resolved == "REJECT";
                _mainDirect = resolved == "DIRECT";
                _mainConfirmed = _mainBlocked || _mainDirect || _nodes.Any(n => n.Name == resolved);
                _activeMainNode = HumanizeTargetName(resolved);
            }

            SyncTunnelStatusMetadata(proxies);
        }
        catch
        {
            // Keep locally computed ActiveMainNode on transient error.
        }
    }

    private string? ResolvePingTargetNodeName(string nameOrGroup)
    {
        if (string.Equals(nameOrGroup, "MOSCOW-AUTO", StringComparison.OrdinalIgnoreCase))
        {
            return NodeCatalog.GetCleanMoscowNodes(_nodes, _config.HotspotLteMode).FirstOrDefault()?.Name;
        }

        if (nameOrGroup.StartsWith("COUNTRY_LTE_", StringComparison.OrdinalIgnoreCase))
        {
            string cc = nameOrGroup["COUNTRY_LTE_".Length..];
            CountrySummary? c = _countries.FirstOrDefault(x => string.Equals(x.CountryCode, cc, StringComparison.OrdinalIgnoreCase));
            return c?.RecommendedLteServer ?? c?.RecommendedServer;
        }

        if (nameOrGroup.StartsWith("COUNTRY_", StringComparison.OrdinalIgnoreCase))
        {
            string cc = nameOrGroup["COUNTRY_".Length..];
            CountrySummary? c = _countries.FirstOrDefault(x => string.Equals(x.CountryCode, cc, StringComparison.OrdinalIgnoreCase));
            return _config.HotspotLteMode ? (c?.RecommendedLteServer ?? c?.RecommendedServer) : c?.RecommendedServer;
        }

        return _nodes.FirstOrDefault(n => string.Equals(n.Name, nameOrGroup, StringComparison.Ordinal))?.Name;
    }

    private string HumanizeTargetName(string? target)
    {
        if (string.IsNullOrWhiteSpace(target))
        {
            return "Автовыбор";
        }

        if (string.Equals(target, "DIRECT", StringComparison.Ordinal))
        {
            return "Напрямую (без VPN)";
        }

        if (string.Equals(target, "REJECT", StringComparison.Ordinal))
        {
            return "Заблокировано (Kill-Switch)";
        }

        if (string.Equals(target, "MOSCOW-AUTO", StringComparison.Ordinal))
        {
            return "Авто-Москва (лучший пинг)";
        }

        if (string.Equals(target, "MAIN-VPN", StringComparison.Ordinal))
        {
            return _config.MainVpnEnabled
                ? (_activeMainNode ?? $"Как общий VPN ({_config.MainCountryCode})")
                : "Напрямую (общий VPN выкл.)";
        }

        if (target.StartsWith("COUNTRY_LTE_", StringComparison.Ordinal))
        {
            string cc = target["COUNTRY_LTE_".Length..];
            string ruName = _countries.FirstOrDefault(c => string.Equals(c.CountryCode, cc, StringComparison.OrdinalIgnoreCase))?.CountryNameRu ?? cc;
            return $"LTE-обход ({ruName})";
        }

        if (target.StartsWith("COUNTRY_", StringComparison.Ordinal))
        {
            string cc = target["COUNTRY_".Length..];
            string ruName = _countries.FirstOrDefault(c => string.Equals(c.CountryCode, cc, StringComparison.OrdinalIgnoreCase))?.CountryNameRu ?? cc;
            return $"Автовыбор ({ruName})";
        }

        return target;
    }

    private void SyncTunnelStatusMetadata(Dictionary<string, MihomoProxyInfo>? liveProxies = null)
    {
        Dictionary<string, ServerNode> byName = _nodes.ToDictionary(n => n.Name, StringComparer.Ordinal);
        List<ServerNode> cleanMoscow = NodeCatalog.GetCleanMoscowNodes(_nodes, _config.HotspotLteMode);
        int? bestMoscowPing = cleanMoscow.Where(n => n.PingMs is > 0).Select(n => n.PingMs).Min();

        foreach (TunnelRule tunnel in _config.Tunnels)
        {
            if (!_tunnelStatuses.TryGetValue(tunnel.Id, out TunnelRuntimeStatus? status))
            {
                continue;
            }

            if (status.IsBlockedKillSwitch)
            {
                status.EffectiveTarget = "Заблокировано (Kill-Switch)";
                status.PingMs = null;
                continue;
            }

            if (!tunnel.AlwaysOn && !_config.MainVpnEnabled)
            {
                status.EffectiveTarget = HumanizeTargetName("DIRECT");
                status.PingMs = null;
                continue;
            }

            string rawGroup = $"TUNNEL_{tunnel.Id}";
            if (liveProxies is not null && liveProxies.TryGetValue(rawGroup, out MihomoProxyInfo? liveGroup) && !string.IsNullOrWhiteSpace(liveGroup.Now))
            {
                status.EffectiveTarget = HumanizeTargetName(ResolveLiveSelector(liveGroup.Now, liveProxies));
            }
            else
            {
                string rawTarget = tunnel.RouteMode switch
                {
                    TunnelRouteMode.Direct => "DIRECT",
                    TunnelRouteMode.Block => "REJECT",
                    TunnelRouteMode.MainVpn => "MAIN-VPN",
                    TunnelRouteMode.MoscowAuto => "MOSCOW-AUTO",
                    TunnelRouteMode.CountryAuto => ResolveCountryTargetName(tunnel.TargetKey),
                    TunnelRouteMode.PinnedServer => tunnel.TargetKey,
                    _ => status.EffectiveTarget
                };
                status.EffectiveTarget = HumanizeTargetName(rawTarget);
            }

            if (byName.TryGetValue(status.EffectiveTarget, out var active))
            {
                status.PingMs = active.PingMs;
                continue;
            }

            status.PingMs = tunnel.RouteMode switch
            {
                TunnelRouteMode.PinnedServer => byName.TryGetValue(tunnel.TargetKey, out ServerNode? pinned) ? pinned.PingMs : null,
                TunnelRouteMode.MoscowAuto => bestMoscowPing,
                TunnelRouteMode.CountryAuto => _countries.FirstOrDefault(c => string.Equals(c.CountryCode, tunnel.TargetKey, StringComparison.OrdinalIgnoreCase))?.BestPingMs,
                TunnelRouteMode.MainVpn => _config.MainVpnEnabled
                    ? _countries.FirstOrDefault(c => string.Equals(c.CountryCode, _config.MainCountryCode, StringComparison.OrdinalIgnoreCase))?.BestPingMs
                    : null,
                _ => null
            };
        }
    }

    private void StartRadarPolling()
    {
        StopRadarPolling();
        lock (_radarLock)
        {
            _lastRadarSampleAt = DateTimeOffset.MinValue;
            _hasTrafficSample = false;
        }
        _radarPollingCts = new CancellationTokenSource();
        CancellationToken token = _radarPollingCts.Token;

        _radarPollingTask = Task.Run(async () =>
        {
            int ticks = 0;
            using PeriodicTimer timer = new(TimeSpan.FromSeconds(2));
            try
            {
                while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
                {
                    if (!_supervisor.IsRunning)
                    {
                        break;
                    }

                    try
                    {
                        List<RadarItem> items = await GetRadarAsync(token).ConfigureAwait(false);
                        RadarUpdated?.Invoke(items);
                        if ((++ticks % 5 == 0 || !_mainConfirmed) && await _opLock.WaitAsync(0, token).ConfigureAwait(false))
                        {
                            try
                            {
                                using var refresh = CancellationTokenSource.CreateLinkedTokenSource(token);
                                refresh.CancelAfter(900);
                                var previous = (_mainConfirmed, _mainBlocked, _mainDirect, _activeMainNode);
                                await RefreshActiveNodeFromApiAsync(refresh.Token).ConfigureAwait(false);
                                if (previous != (_mainConfirmed, _mainBlocked, _mainDirect, _activeMainNode))
                                    EmitState(); // Also refresh the native tray when an automatic selector switches.
                            }
                            finally { _opLock.Release(); }
                        }
                        token.ThrowIfCancellationRequested();
                        TelemetryUpdated?.Invoke(new
                        {
                            sampledAt = _hasTrafficSample ? _lastRadarSampleAt.ToUnixTimeMilliseconds() : (long?)null,
                            uploadSpeedBps = _uploadSpeedBps, downloadSpeedBps = _downloadSpeedBps,
                            totalUploadBytes = _totalUploadBytes, totalDownloadBytes = _totalDownloadBytes,
                            activeMainNode = _activeMainNode, mainBlocked = _mainBlocked,
                            mainConfirmed = _mainConfirmed, mainDirect = _mainDirect, specialRoutes = SpecialRoutes(),
                            tunnelStatuses = CloneTunnelStatuses(_tunnelStatuses)
                        });
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        break;
                    }
                    catch
                    {
                        // Ignore transient API polling errors.
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Expected on stop.
            }
        }, token);
    }

    private void StopRadarPolling()
    {
        if (_radarPollingCts is null)
        {
            return;
        }

        try
        {
            _radarPollingCts.Cancel();
            _radarPollingTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore task cancellation wait errors.
        }
        finally
        {
            _radarPollingCts.Dispose();
            _radarPollingCts = null;
            _radarPollingTask = null;
        }
    }

    internal static List<ServerNode> SelectAutoPingTargets(
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<string> favoriteServers,
        string? activeMainNode,
        string? mainPinnedServer,
        int fullPingThreshold = AutoPingFullThreshold,
        int fallbackTopCount = AutoPingFallbackTopCount)
    {
        if (nodes is null || nodes.Count == 0)
        {
            return [];
        }

        if (nodes.Count <= fullPingThreshold)
        {
            return [.. nodes];
        }

        Dictionary<string, ServerNode> byName = new(StringComparer.Ordinal);
        foreach (ServerNode node in nodes)
        {
            byName.TryAdd(node.Name, node);
        }

        HashSet<string> added = new(StringComparer.Ordinal);
        List<ServerNode> selected = [];

        void TryAddByName(string? name)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                return;
            }

            string trimmed = name.Trim();
            if (byName.TryGetValue(trimmed, out ServerNode? match) && added.Add(match.Name))
            {
                selected.Add(match);
            }
        }

        if (favoriteServers is not null)
        {
            foreach (string fav in favoriteServers)
            {
                TryAddByName(fav);
            }
        }

        TryAddByName(activeMainNode);
        TryAddByName(mainPinnedServer);

        foreach (ServerNode node in nodes.Take(Math.Max(0, fallbackTopCount)))
        {
            if (added.Add(node.Name))
            {
                selected.Add(node);
            }
        }

        return selected;
    }

    private void StartAutoPingLoop()
    {
        StopAutoPingLoop();
        if (_disposed || IsPreviewMode || !_config.AutoPingEnabled || !_supervisor.IsRunning)
        {
            return;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        TimeSpan interval = AutoPingInterval > TimeSpan.Zero ? AutoPingInterval : DefaultAutoPingInterval;

        lock (_autoPingLoopLock)
        {
            if (_disposed)
            {
                cts.Dispose();
                return;
            }

            _autoPingCts = cts;
            _autoPingSummary = null;
            _autoPingTask = Task.Run(() => BackgroundChecks.RunPingLoopAsync(interval,
                () => !_disposed && _supervisor.IsRunning && _config.AutoPingEnabled,
                RunAutoPingTickAsync, token), token);
        }
    }

    private TimeSpan SubscriptionInterval =>
        TimeSpan.FromHours(NormalizeAutoUpdateSubscriptionIntervalHours(_config.AutoUpdateSubscriptionIntervalHours));

    private void StartAutoUpdateSubscriptionLoop()
    {
        StopAutoUpdateSubscriptionLoop();
        if (_disposed || IsPreviewMode || !_config.AutoUpdateSubscriptionEnabled)
        {
            return;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        TimeSpan checkInterval = AutoUpdateSubscriptionCheckIntervalOverride is { } ov && ov > TimeSpan.Zero
            ? ov
            : AutoUpdateSubscriptionCheckInterval;

        lock (_autoSubUpdateLoopLock)
        {
            if (_disposed)
            {
                cts.Dispose();
                return;
            }

            _autoSubUpdateCts = cts;
            _autoSubUpdateTask = Task.Run(async () =>
            {
                bool first = true;
                try
                {
                    while (!token.IsCancellationRequested)
                    {
                        var delay = BackgroundChecks.SubscriptionDelay(DateTimeOffset.UtcNow,
                            _config.CachedMeta?.UpdatedAt, SubscriptionInterval, checkInterval, first);
                        first = false;
                        await Task.Delay(delay < TimeSpan.FromMilliseconds(1) ? TimeSpan.FromMilliseconds(1) : delay, token)
                            .ConfigureAwait(false);
                        if (_disposed || !_config.AutoUpdateSubscriptionEnabled)
                        {
                            break;
                        }

                        try
                        {
                            await RunAutoUpdateSubscriptionTickAsync(token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            break;
                        }
                        catch
                        {
                            // Background subscription auto-update must stay silent on transient network errors.
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    // Expected on stop or disable.
                }
            }, token);
        }
    }

    private void StopAutoUpdateSubscriptionLoop()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_autoSubUpdateLoopLock)
        {
            cts = _autoSubUpdateCts;
            task = _autoSubUpdateTask;
            _autoSubUpdateCts = null;
            _autoSubUpdateTask = null;
        }

        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
            task?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore cancellation wait errors.
        }
        finally
        {
            cts.Dispose();
        }
    }

    private async Task RunAutoUpdateSubscriptionTickAsync(CancellationToken ct)
    {
        if (_disposed ||
            IsPreviewMode ||
            !_config.AutoUpdateSubscriptionEnabled ||
            string.IsNullOrWhiteSpace(_config.SubscriptionUrl))
        {
            return;
        }

        TimeSpan dueAge = SubscriptionInterval;
        DateTimeOffset? lastUpdated = _config.CachedMeta?.UpdatedAt;
        if (lastUpdated.HasValue && (DateTimeOffset.UtcNow - lastUpdated.Value) < dueAge)
        {
            return;
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_disposed ||
                IsPreviewMode ||
                !_config.AutoUpdateSubscriptionEnabled ||
                string.IsNullOrWhiteSpace(_config.SubscriptionUrl))
            {
                return;
            }

            DateTimeOffset? recheckUpdated = _config.CachedMeta?.UpdatedAt;
            if (recheckUpdated.HasValue && (DateTimeOffset.UtcNow - recheckUpdated.Value) < dueAge)
            {
                return;
            }

            int? localPort = _supervisor.IsRunning ? _config.MixedPort : null;
            SubscriptionLoadResult result = await _subscriptionService
                .RefreshAsync(_config.SubscriptionUrl, localPort, _config.CachedMeta, ct)
                .ConfigureAwait(false);

            await EndPingAsync("Список серверов обновлён").ConfigureAwait(false);
            _pingRun = null;
            _nodes = result.Nodes;
            _countries = NodeCatalog.BuildCountries(_nodes);
            _geminiCalibration.PruneUnavailableNodes(_nodes);
            if (!string.IsNullOrWhiteSpace(_config.GeminiCalibrationActiveNode) &&
                !_nodes.Any(n => string.Equals(n.Name, _config.GeminiCalibrationActiveNode, StringComparison.Ordinal)))
            {
                _config.GeminiCalibrationActiveNode = null;
            }
            _config.CachedMeta = result.Meta;
            _configStore.Save(_config);
            _lastError = null;
            _probeNodesSignature = string.Empty;
            await StopProbeSupervisorAsync().ConfigureAwait(false);

            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
            await CloseMainConnectionsBestEffortAsync(generated.AllSelectorTargets(_config.Tunnels), ct).ConfigureAwait(false);
            EmitState();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (_config.CachedMeta is not null)
            {
                _config.CachedMeta.LastError = ex.Message;
            }

            EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private void StopAutoPingLoop()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_autoPingLoopLock)
        {
            cts = _autoPingCts;
            task = _autoPingTask;
            _autoPingCts = null;
            _autoPingTask = null;
        }

        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
            task?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore cancellation wait errors.
        }
        finally
        {
            cts.Dispose();
        }
    }

    private async Task<bool> RunAutoPingTickAsync(CancellationToken ct)
    {
        if (_supervisor.ApiClient is not { } api || !await _autoPingRunLock.WaitAsync(0, ct).ConfigureAwait(false))
            return false;
        try
        {
            var catalog = _nodes;
            var version = Volatile.Read(ref _manualPingVersion);
            bool Superseded() => _disposed || ct.IsCancellationRequested || !_config.AutoPingEnabled ||
                !_supervisor.IsRunning || catalog != _nodes || Volatile.Read(ref _manualPingInFlight) > 0 ||
                Volatile.Read(ref _manualPingVersion) != version;

            if (Superseded()) return false;
            var targets = SelectAutoPingTargets(catalog, [.. _config.FavoriteServers], _activeMainNode, _config.MainPinnedServer);
            if (targets.Count == 0) return false;

            var results = await BackgroundChecks.MeasureAsync(targets, Superseded,
                api.MeasureServerDelayAsync, ct).ConfigureAwait(false);
            if (results is null || !await _opLock.WaitAsync(0, ct).ConfigureAwait(false)) return false;
            try
            {
                if (Superseded()) return false;
                for (int i = 0; i < targets.Count; i++) targets[i].PingMs = results[i];
                _countries = NodeCatalog.BuildCountries(catalog);
                SyncTunnelStatusMetadata(_lastSelectors);
                _autoPingSummary = new(DateTimeOffset.UtcNow, targets.Count);
                EmitState();
                return true;
            }
            finally { _opLock.Release(); }
        }
        finally { _autoPingRunLock.Release(); }
    }

    private static string ResolveMatchedTunnelId(List<string> chains)
    {
        for (int i = chains.Count - 1; i >= 0; i--)
        {
            string c = chains[i];
            if (c.StartsWith("TUNNEL_", StringComparison.Ordinal))
            {
                return c["TUNNEL_".Length..];
            }
        }

        for (int i = chains.Count - 1; i >= 0; i--)
        {
            string c = chains[i];
            if (string.Equals(c, "MAIN-VPN", StringComparison.Ordinal))
            {
                return "main";
            }

            if (string.Equals(c, "DIRECT", StringComparison.Ordinal))
            {
                return "direct";
            }

            if (string.Equals(c, "REJECT", StringComparison.Ordinal))
            {
                return "reject";
            }
        }

        return string.Empty;
    }

    private string ResolveCountryTargetName(string? targetKey)
    {
        string cc = string.IsNullOrWhiteSpace(targetKey)
            ? _config.MainCountryCode
            : targetKey.Trim().ToUpperInvariant();
        if (_config.HotspotLteMode &&
            _nodes.Any(n => string.Equals(n.CountryCode, cc, StringComparison.OrdinalIgnoreCase) && n.IsLte))
        {
            return $"COUNTRY_LTE_{cc}";
        }

        return $"COUNTRY_{cc}";
    }

    private bool IsPreferredHotspotInterfaceUp()
    {
        if (string.IsNullOrWhiteSpace(_config.PreferredHotspotInterface) || _adapters.Count == 0)
        {
            return true;
        }

        AdapterCandidate? match = _adapters.FirstOrDefault(a =>
            string.Equals(a.Name, _config.PreferredHotspotInterface, StringComparison.OrdinalIgnoreCase));
        return match is not null && match.IsUp && match.HasInternetAccess;
    }

    private void OnSupervisorUnexpectedExit(int exitCode, string recentLog)
    {
        if (_disposed)
        {
            return;
        }

        _pingRun?.Cancel("Ядро остановлено");
        StopGeminiWatchdogLoop();
        CancelGeminiReserveRefill();
        CancelActiveGeminiCalibration();
        StopAutoPingLoop();
        StopRadarPolling();
        _activeProbePorts = [];
        _connectedSinceUtc = null;
        _uploadSpeedBps = 0;
        _downloadSpeedBps = 0;
        _coreStartedWithVpnDns = false;
        _runningPreferredHotspotInterfaceIsUp = true;

        string tail = string.IsNullOrWhiteSpace(recentLog)
            ? string.Empty
            : string.Join(" | ", recentLog.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries).TakeLast(3));
        if (tail.Length > 260)
        {
            tail = tail[^260..];
        }

        string msg = string.IsNullOrWhiteSpace(tail)
            ? $"Ядро mihomo неожиданно завершилось (код {exitCode})."
            : $"Ядро mihomo неожиданно завершилось (код {exitCode}): {tail}";

        _lastError = msg;
        EmitToast("error", msg);
        EmitState();
    }

    internal static bool UsesPreviousSelection(List<string> chains, IReadOnlyDictionary<string, string> targets) =>
        chains.Any(group => targets.TryGetValue(group, out string? target) && !chains.Contains(target));

    internal static bool ShouldCloseConnectionForTunnelChange(
        MihomoConnectionItem conn,
        TunnelRule? previousRule,
        TunnelRuntimeStatus? previousStatus,
        TunnelRule? updatedRule,
        TunnelRuntimeStatus? updatedStatus,
        string? subscriptionHost)
    {
        if (conn.Metadata.DestinationIP.StartsWith("127.", StringComparison.Ordinal))
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(subscriptionHost) &&
            string.Equals(conn.Metadata.Host, subscriptionHost, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string tunnelId = updatedRule?.Id ?? previousRule?.Id ?? string.Empty;
        if (string.IsNullOrWhiteSpace(tunnelId))
        {
            return false;
        }

        string groupName = $"TUNNEL_{tunnelId}";
        bool inTunnelGroup = conn.Chains.Contains(groupName, StringComparer.Ordinal);

        if (updatedRule is null || !updatedRule.Enabled)
        {
            return previousRule is { Enabled: true } && inTunnelGroup;
        }

        string newTarget = updatedStatus?.EffectiveTarget ?? string.Empty;

        if (previousRule is null || !previousRule.Enabled)
        {
            if (inTunnelGroup)
            {
                return !string.IsNullOrWhiteSpace(newTarget) &&
                       !conn.Chains.Contains(newTarget, StringComparer.Ordinal);
            }

            return ConnectionMatchesTunnel(conn, updatedRule);
        }

        string? previousTarget = previousStatus?.EffectiveTarget;
        bool routeChanged =
            !string.Equals(previousTarget, newTarget, StringComparison.Ordinal) ||
            previousStatus?.IsBlockedKillSwitch != updatedStatus?.IsBlockedKillSwitch ||
            previousRule.RouteMode != updatedRule.RouteMode ||
            !string.Equals(previousRule.TargetKey, updatedRule.TargetKey, StringComparison.Ordinal);

        if (routeChanged)
        {
            if (inTunnelGroup)
            {
                bool missingNewTarget = string.IsNullOrWhiteSpace(newTarget) ||
                                        !conn.Chains.Contains(newTarget, StringComparer.Ordinal);
                bool stillOnOldGroupTarget = !string.IsNullOrWhiteSpace(previousTarget) &&
                                             !string.Equals(previousTarget, newTarget, StringComparison.Ordinal) &&
                                             conn.Chains.Contains(previousTarget, StringComparer.Ordinal);
                if (missingNewTarget || stillOnOldGroupTarget)
                {
                    return true;
                }
            }
            else if (ConnectionMatchesTunnel(conn, updatedRule))
            {
                return true;
            }
        }

        (List<string> removedProcs, List<string> addedProcs) = DiffNormalized(
            previousRule.Processes, updatedRule.Processes, MihomoConfigGenerator.NormalizeProcessName);
        (List<string> removedDomains, List<string> addedDomains) = DiffNormalized(
            previousRule.Domains, updatedRule.Domains, MihomoConfigGenerator.NormalizeDomain);
        (List<string> removedCidrs, List<string> addedCidrs) = DiffNormalized(
            previousRule.IpCidrs, updatedRule.IpCidrs, MihomoConfigGenerator.NormalizeIpCidr);

        if (inTunnelGroup && ConnectionMatchesSelectors(conn, removedProcs, removedDomains, removedCidrs))
        {
            return true;
        }

        if (!inTunnelGroup && ConnectionMatchesSelectors(conn, addedProcs, addedDomains, addedCidrs))
        {
            return true;
        }

        return false;
    }

    private static bool HasOnlyVisualFavoriteChanged(TunnelRule previous, TunnelRule updated) =>
        string.Equals(previous.Id, updated.Id, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(previous.Name, updated.Name, StringComparison.Ordinal) &&
        string.Equals(previous.Icon, updated.Icon, StringComparison.Ordinal) &&
        previous.Enabled == updated.Enabled &&
        previous.AlwaysOn == updated.AlwaysOn &&
        previous.KillSwitch == updated.KillSwitch &&
        previous.RouteMode == updated.RouteMode &&
        string.Equals(previous.TargetKey, updated.TargetKey, StringComparison.Ordinal) &&
        previous.IsBuiltInPreset == updated.IsBuiltInPreset &&
        previous.IsHidden == updated.IsHidden &&
        previous.Processes.SequenceEqual(updated.Processes, StringComparer.OrdinalIgnoreCase) &&
        previous.Domains.SequenceEqual(updated.Domains, StringComparer.OrdinalIgnoreCase) &&
        previous.IpCidrs.SequenceEqual(updated.IpCidrs, StringComparer.OrdinalIgnoreCase);

    private static bool ConnectionMatchesTunnel(MihomoConnectionItem conn, TunnelRule rule)
    {
        List<string> procs = NormalizeDistinct(rule.Processes, MihomoConfigGenerator.NormalizeProcessName);
        List<string> domains = NormalizeDistinct(rule.Domains, MihomoConfigGenerator.NormalizeDomain);
        List<string> cidrs = NormalizeDistinct(rule.IpCidrs, MihomoConfigGenerator.NormalizeIpCidr);
        return ConnectionMatchesSelectors(conn, procs, domains, cidrs);
    }

    private static bool ConnectionMatchesSelectors(
        MihomoConnectionItem conn,
        IReadOnlyList<string> processes,
        IReadOnlyList<string> domains,
        IReadOnlyList<string> cidrs)
    {
        if (processes.Count > 0)
        {
            string connProc = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.Process);
            if (string.IsNullOrWhiteSpace(connProc) && !string.IsNullOrWhiteSpace(conn.Metadata.ProcessPath))
            {
                connProc = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.ProcessPath);
            }

            if (!string.IsNullOrWhiteSpace(connProc) &&
                processes.Any(p => string.Equals(p, connProc, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        if (domains.Count > 0)
        {
            string connHost = MihomoConfigGenerator.NormalizeDomain(conn.Metadata.Host);
            if (!string.IsNullOrWhiteSpace(connHost) &&
                domains.Any(d => string.Equals(connHost, d, StringComparison.OrdinalIgnoreCase) ||
                                 connHost.EndsWith("." + d, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        if (cidrs.Count > 0 && IPAddress.TryParse(conn.Metadata.DestinationIP, out IPAddress? destIp))
        {
            if (cidrs.Any(cidr => IsIpInCidr(destIp, cidr)))
            {
                return true;
            }
        }

        return false;
    }

    private static List<string> NormalizeDistinct(IEnumerable<string> items, Func<string, string> normalizer)
    {
        List<string> result = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string item in items)
        {
            string norm = normalizer(item);
            if (!string.IsNullOrWhiteSpace(norm) && seen.Add(norm))
            {
                result.Add(norm);
            }
        }

        return result;
    }

    private static (List<string> Removed, List<string> Added) DiffNormalized(
        IEnumerable<string> previous,
        IEnumerable<string> updated,
        Func<string, string> normalizer)
    {
        HashSet<string> prevSet = NormalizeDistinct(previous, normalizer).ToHashSet(StringComparer.OrdinalIgnoreCase);
        HashSet<string> nextSet = NormalizeDistinct(updated, normalizer).ToHashSet(StringComparer.OrdinalIgnoreCase);
        List<string> removed = [.. prevSet.Where(item => !nextSet.Contains(item))];
        List<string> added = [.. nextSet.Where(item => !prevSet.Contains(item))];
        return (removed, added);
    }

    private static bool IsIpInCidr(IPAddress address, string cidr)
    {
        int slash = cidr.IndexOf('/');
        if (slash <= 0 ||
            !IPAddress.TryParse(cidr[..slash], out IPAddress? network) ||
            !int.TryParse(cidr[(slash + 1)..], out int prefixLength))
        {
            return false;
        }

        if (address.AddressFamily != network.AddressFamily)
        {
            return false;
        }

        byte[] addrBytes = address.GetAddressBytes();
        byte[] netBytes = network.GetAddressBytes();
        int maxBits = addrBytes.Length * 8;
        if (prefixLength < 0 || prefixLength > maxBits)
        {
            return false;
        }

        int fullBytes = prefixLength / 8;
        int remainingBits = prefixLength % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (addrBytes[i] != netBytes[i])
            {
                return false;
            }
        }

        if (remainingBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remainingBits));
            if ((addrBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask))
            {
                return false;
            }
        }

        return true;
    }

    private string? GetSubscriptionHost() =>
        Uri.TryCreate(_config.SubscriptionUrl, UriKind.Absolute, out Uri? subUri) &&
        !string.IsNullOrWhiteSpace(subUri.Host)
            ? subUri.Host
            : null;

    private async Task CloseTunnelConnectionsBestEffortAsync(
        TunnelRule? previousRule,
        TunnelRuntimeStatus? previousStatus,
        TunnelRule? updatedRule,
        TunnelRuntimeStatus? updatedStatus,
        CancellationToken ct)
    {
        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return;
        }

        string? subHost = GetSubscriptionHost();
        try
        {
            MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (MihomoConnectionItem conn in snap.Connections)
            {
                if (!ShouldCloseConnectionForTunnelChange(conn, previousRule, previousStatus, updatedRule, updatedStatus, subHost))
                {
                    continue;
                }

                try
                {
                    await api.CloseConnectionAsync(conn.Id, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch
                {
                    // Non-fatal if a single connection already closed.
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Non-fatal cleanup of stale tunnel connections.
        }
    }

    private async Task CloseMainConnectionsBestEffortAsync(IReadOnlyDictionary<string, string> targets, CancellationToken ct)
    {
        MihomoApiClient? api = _supervisor.ApiClient;
        if (api is null || !_supervisor.IsRunning)
        {
            return;
        }

        string? subHost = GetSubscriptionHost();

        try
        {
            MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (MihomoConnectionItem conn in snap.Connections)
            {
                if (conn.Metadata.DestinationIP.StartsWith("127.", StringComparison.Ordinal))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(subHost) &&
                    string.Equals(conn.Metadata.Host, subHost, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (UsesPreviousSelection(conn.Chains, targets))
                {
                    try
                    {
                        await api.CloseConnectionAsync(conn.Id, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch
                    {
                        // Non-fatal if a single connection already closed.
                    }
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Non-fatal cleanup of stale main/direct connections.
        }
    }

    private void CleanupOrphanedOwnMihomoProcesses()
    {
        string ownExe = Path.GetFullPath(Path.Combine(_runtimeDir, "mihomo.exe"));
        int? activePid = _supervisor.ProcessId;
        int? probePid = _probeSupervisor.ProcessId;

        try
        {
            using ManagementObjectSearcher searcher = new(
                "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name = 'mihomo.exe'");
            foreach (ManagementBaseObject obj in searcher.Get())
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
        catch
        {
            // WMI query failure is non-fatal.
        }
    }

    internal static bool HasCoreWorkArguments(string commandLine, string workDir)
    {
        string dir = Path.GetFullPath(workDir);
        string expected = $" -d \"{dir}\" -f \"{Path.Combine(dir, "config.yaml")}\"";
        return commandLine.EndsWith(expected, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<MihomoApiClient?> EnsureProbeApiAsync(CancellationToken ct)
    {
        if (_disposed || _nodes.Count == 0)
        {
            return null;
        }

        string mihomoExe = Path.Combine(_runtimeDir, "mihomo.exe");
        if (!File.Exists(mihomoExe))
        {
            return null;
        }

        string sig = $"{_nodes.Count}:{_nodes[0].Name}:{_nodes[^1].Name}:{_config.HotspotLteMode}:{_config.PreferredHotspotInterface}";

        await _probeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_probeSupervisor.IsRunning &&
                _probeSupervisor.ApiClient is { } existing &&
                string.Equals(_probeNodesSignature, sig, StringComparison.Ordinal))
            {
                ResetProbeIdleTimer();
                return existing;
            }

            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
            _adapters = adapters;
            string? uplinkName = _config.HotspotLteMode && !string.IsNullOrWhiteSpace(_config.PreferredHotspotInterface)
                ? _config.PreferredHotspotInterface
                : (adapters.FirstOrDefault(a => a.HasInternetAccess)?.Name
                   ?? adapters.FirstOrDefault(a => a.IsUp)?.Name);

            int probeApiPort = GetFreeLoopbackPort();
            SyncGeoAssets(_runtimeDir, _probeWorkDir);

            GeneratedMihomoConfig probeCfg = MihomoConfigGenerator.Generate(
                _config,
                _nodes,
                enableTun: false,
                overrideMixedPort: 0,
                overrideApiPort: probeApiPort,
                overrideInterfaceName: uplinkName,
                preferredInterfaceIsUp: IsPreferredHotspotInterfaceUp(),
                overrideProbePort: 0);

            await _probeSupervisor.StartAsync(
                probeCfg.Yaml,
                _probeWorkDir,
                mihomoExe,
                probeApiPort,
                _config.ApiSecret,
                ct).ConfigureAwait(false);

            _probeNodesSignature = sig;
            ResetProbeIdleTimer();
            return _probeSupervisor.ApiClient;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            return null;
        }
        finally
        {
            _probeLock.Release();
        }
    }

    private async Task StopProbeSupervisorAsync()
    {
        CancelProbeIdleTimer();
        await _probeLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _probeNodesSignature = string.Empty;
            await _probeSupervisor.StopAsync().ConfigureAwait(false);
        }
        finally
        {
            _probeLock.Release();
        }
    }

    private void ResetProbeIdleTimer()
    {
        CancellationTokenSource nextCts = new();
        CancellationTokenSource? prevCts;
        lock (_probeTimerLock)
        {
            if (_disposed)
            {
                nextCts.Dispose();
                return;
            }

            prevCts = _probeIdleCts;
            _probeIdleCts = nextCts;
        }

        try { prevCts?.Cancel(); } catch { }
        prevCts?.Dispose();

        CancellationToken token = nextCts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                do
                {
                    await Task.Delay(TimeSpan.FromSeconds(60), token).ConfigureAwait(false);
                } while (Volatile.Read(ref _manualPingInFlight) > 0);
                if (!token.IsCancellationRequested && !_disposed)
                {
                    await StopProbeSupervisorAsync().ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Expected when reset or disposed.
            }
            catch
            {
                // Ignore idle cleanup failures.
            }
        }, token);
    }

    private void CancelProbeIdleTimer()
    {
        CancellationTokenSource? prevCts;
        lock (_probeTimerLock)
        {
            prevCts = _probeIdleCts;
            _probeIdleCts = null;
        }

        try { prevCts?.Cancel(); } catch { }
        prevCts?.Dispose();
    }

    private static int GetFreeLoopbackPort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private async Task<string?> GetBestPhysicalIpv4Async(CancellationToken ct)
    {
        List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
        _adapters = adapters;
        return adapters
            .FirstOrDefault(a => a.IsUp && a.HasDefaultGateway && !string.IsNullOrWhiteSpace(a.IpAddress))
            ?.IpAddress;
    }

    private static async Task<int?> MeasureTcpPingAsync(
        string host,
        int port,
        string? localBindIp,
        int timeoutMs,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host) || port is <= 0 or > 65535)
        {
            return null;
        }

        try
        {
            IPAddress? targetIp = null;
            if (!IPAddress.TryParse(host, out targetIp))
            {
                IPAddress[] resolved = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, ct).ConfigureAwait(false);
                targetIp = resolved.FirstOrDefault();
            }

            if (targetIp is null)
            {
                return null;
            }

            using Socket socket = new(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            if (!string.IsNullOrWhiteSpace(localBindIp) &&
                IPAddress.TryParse(localBindIp, out IPAddress? bindIp) &&
                bindIp.AddressFamily == targetIp.AddressFamily)
            {
                socket.Bind(new IPEndPoint(bindIp, 0));
            }

            using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            Stopwatch sw = Stopwatch.StartNew();
            await socket.ConnectAsync(targetIp, port, cts.Token).ConfigureAwait(false);
            sw.Stop();
            return Math.Max(1, (int)sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static void SyncGeoAssets(string runtimeDir, string workDir)
    {
        Directory.CreateDirectory(workDir);
        foreach (string asset in GeoAssets)
        {
            string src = Path.Combine(runtimeDir, asset);
            string dst = Path.Combine(workDir, asset);
            if (File.Exists(src) && !File.Exists(dst))
            {
                File.Copy(src, dst, overwrite: false);
            }
        }
    }

    private static string ResolveRuntimeDir(string? explicitDir)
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

    private static bool IsProcessElevated()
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

    private AppStateSnapshot EmitState()
    {
        AppStateSnapshot snap = GetSnapshot();
        StateChanged?.Invoke(snap);
        return snap;
    }

    private void EmitToast(string level, string message)
    {
        _lastToast = message;
        ToastEmitted?.Invoke(level, message);
    }

    private List<RadarItem> BuildPreviewRadarItems()
    {
        List<RadarItem> items =
        [
            new RadarItem
            {
                Key = "browser.exe|example.com",
                ProcessName = "browser.exe",
                Host = "example.com",
                DestinationIp = "93.184.216.34",
                CurrentChain = _config.MainVpnEnabled
                    ? $"MAIN-VPN -> {HumanizeTargetName($"COUNTRY_{_config.MainCountryCode}")}"
                    : "DIRECT",
                MatchedRule = "DOMAIN-SUFFIX:example.com",
                MatchedTunnelId = _config.MainVpnEnabled ? "main" : "direct",
                UploadBytes = 128_400,
                DownloadBytes = 1_450_200,
                DownloadSpeedBps = 24_500,
                ConnectionCount = 2
            },
            new RadarItem
            {
                Key = "app.exe|api.example.org",
                ProcessName = "app.exe",
                Host = "api.example.org",
                DestinationIp = "198.51.100.42",
                CurrentChain = "DIRECT",
                MatchedRule = "PROCESS-NAME:app.exe",
                MatchedTunnelId = "direct",
                UploadBytes = 42_100,
                DownloadBytes = 685_000,
                DownloadSpeedBps = 12_800,
                ConnectionCount = 3
            },
            new RadarItem
            {
                Key = "browser.exe|docs.example.net",
                ProcessName = "browser.exe",
                Host = "docs.example.net",
                DestinationIp = "203.0.113.15",
                CurrentChain = _config.MainVpnEnabled
                    ? $"MAIN-VPN -> {HumanizeTargetName($"COUNTRY_{_config.MainCountryCode}")}"
                    : "DIRECT",
                MatchedRule = "MATCH",
                MatchedTunnelId = _config.MainVpnEnabled ? "main" : "direct",
                UploadBytes = 84_500,
                DownloadBytes = 1_920_000,
                DownloadSpeedBps = 48_200,
                ConnectionCount = 4
            }
        ];

        foreach (RunningAppInfo app in RunningAppsScanner.Scan().Take(2))
        {
            if (items.Any(i => string.Equals(i.ProcessName, app.ProcessName, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            items.Add(new RadarItem
            {
                Key = $"{app.ProcessName}|preview-demo",
                ProcessName = app.ProcessName,
                ProcessPath = app.ExecutablePath ?? string.Empty,
                IconBase64 = app.IconBase64,
                Host = "api.github.com",
                DestinationIp = "140.82.121.6",
                CurrentChain = _config.MainVpnEnabled
                    ? $"MAIN-VPN -> {HumanizeTargetName($"COUNTRY_{_config.MainCountryCode}")}"
                    : "DIRECT",
                MatchedRule = "MATCH (превью)",
                MatchedTunnelId = _config.MainVpnEnabled ? "main" : "direct",
                UploadBytes = 15_200,
                DownloadBytes = 210_400,
                DownloadSpeedBps = 6_400,
                ConnectionCount = 1
            });
        }

        return items;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        EndPingAsync("Приложение закрывается").GetAwaiter().GetResult();
        _supervisor.UnexpectedExit -= OnSupervisorUnexpectedExit;
        CancelProbeIdleTimer();
        StopGeminiWatchdogLoop();
        CancelGeminiReserveRefill();
        CancelActiveGeminiCalibration();
        StopAutoUpdateSubscriptionLoop();
        StopAutoPingLoop();
        StopRadarPolling();
        _geminiCalibration.Dispose();
        _probeSupervisor.Dispose();
        _probeLock.Dispose();
        _autoPingRunLock.Dispose();
        _updateLock.Dispose();
        _supervisor.Dispose();
        _opLock.Dispose();
    }

    private sealed class RadarAggregate
    {
        public string Key { get; set; } = string.Empty;
        public string ProcessName { get; set; } = string.Empty;
        public string ProcessPath { get; set; } = string.Empty;
        public string Host { get; set; } = string.Empty;
        public string DestinationIp { get; set; } = string.Empty;
        public string CurrentChain { get; set; } = string.Empty;
        public string MatchedRule { get; set; } = string.Empty;
        public string MatchedTunnelId { get; set; } = string.Empty;
        public long UploadBytes { get; set; }
        public long DownloadBytes { get; set; }
        public int ConnectionCount { get; set; }
    }
}
