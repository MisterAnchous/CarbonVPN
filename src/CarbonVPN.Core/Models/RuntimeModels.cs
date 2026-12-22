using System.Text.Json.Serialization;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Models;

public sealed class ForeignVpnWarning
{
    public bool HasConflict { get; set; }
    public string Summary { get; set; } = string.Empty;
    public List<string> ActiveAdapters { get; set; } = [];
    public List<string> ActiveProcesses { get; set; } = [];

    internal bool BlocksStart(bool bypassForeignCheck, bool enableTun) =>
        (enableTun && ActiveAdapters.Count > 0) || (HasConflict && !bypassForeignCheck);
}

public sealed class AdapterCandidate
{
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string Type { get; set; } = "Other"; // "Wi-Fi" | "Ethernet" | "Other"
    public bool IsUp { get; set; }
    public bool HasDefaultGateway { get; set; }
    public bool HasInternetAccess { get; set; }
    public string? IpAddress { get; set; }
}

public sealed class TunnelRuntimeStatus
{
    public string TunnelId { get; set; } = string.Empty;
    public string EffectiveTarget { get; set; } = string.Empty;
    public int? PingMs { get; set; }
    public bool IsDirect { get; set; }
    public bool IsBlockedKillSwitch { get; set; }
    public string? Warning { get; set; }
    public int ActiveConnectionsCount { get; set; }

    public TunnelRuntimeStatus Clone() => new()
    {
        TunnelId = TunnelId,
        EffectiveTarget = EffectiveTarget,
        PingMs = PingMs,
        IsDirect = IsDirect,
        IsBlockedKillSwitch = IsBlockedKillSwitch,
        Warning = Warning,
        ActiveConnectionsCount = ActiveConnectionsCount
    };
}

public sealed class RadarItem
{
    public string Key { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public string? IconBase64 { get; set; }
    public string Host { get; set; } = string.Empty;
    public string DestinationIp { get; set; } = string.Empty;
    public string Network { get; set; } = "";
    public string DestinationPort { get; set; } = "";
    public string DnsMode { get; set; } = "";
    public string CurrentChain { get; set; } = string.Empty;
    public string MatchedRule { get; set; } = string.Empty;
    public string MatchedTunnelId { get; set; } = string.Empty;
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long DownloadSpeedBps { get; set; }
    public int ConnectionCount { get; set; }
}

public sealed class RunningAppInfo
{
    public string ProcessName { get; set; } = string.Empty;
    public string DisplayTitle { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public string? IconBase64 { get; set; }
}

public sealed record UpdatePackage(string Version, string Sha256);

public sealed class AppUpdateInfo
{
    public string CurrentVersion { get; set; } = "2.1.4";
    public string? LatestVersion { get; set; }
    public bool UpdateAvailable { get; set; }
    public bool InstallAtBoot { get; set; }
    public bool BootInstallAttempted { get; set; }
    public string Status { get; set; } = "idle"; // "idle" | "checking" | "up_to_date" | "available" | "downloading" | "verifying" | "ready" | "installing" | "error"
    public int? DownloadProgress { get; set; }
    public long DownloadedBytes { get; set; }
    public long TotalBytes { get; set; }
    public string? AssetName { get; set; }
    public string? AssetKind { get; set; } // "installer" | "portable"
    public string? DownloadUrl { get; set; }
    public string? ExpectedSha256 { get; set; }
    public string? ManifestUrl { get; set; }
    public string? SignatureUrl { get; set; }
    internal long? PackageAssetId { get; set; }
    internal long? ManifestAssetId { get; set; }
    internal long? SignatureAssetId { get; set; }
    public string? VerifiedKeyId { get; set; }
    public DateTimeOffset? ManifestExpiresAt { get; set; }
    [JsonIgnore]
    internal byte[]? ManifestBytes { get; set; }
    [JsonIgnore]
    internal byte[]? SignatureBytes { get; set; }
    public string? ReleaseUrl { get; set; }
    public string? ReleaseNotes { get; set; }
    public DateTimeOffset? PublishedAt { get; set; }
    public DateTimeOffset? CheckedAt { get; set; }
    public bool CheckUnavailable { get; set; }
    public string? Error { get; set; }

    public AppUpdateInfo Clone() => new()
    {
        CurrentVersion = CurrentVersion,
        LatestVersion = LatestVersion,
        UpdateAvailable = UpdateAvailable,
        InstallAtBoot = InstallAtBoot,
        BootInstallAttempted = BootInstallAttempted,
        Status = Status,
        DownloadProgress = DownloadProgress,
        DownloadedBytes = DownloadedBytes,
        TotalBytes = TotalBytes,
        AssetName = AssetName,
        AssetKind = AssetKind,
        DownloadUrl = DownloadUrl,
        ExpectedSha256 = ExpectedSha256,
        ManifestUrl = ManifestUrl,
        SignatureUrl = SignatureUrl,
        PackageAssetId = PackageAssetId,
        ManifestAssetId = ManifestAssetId,
        SignatureAssetId = SignatureAssetId,
        VerifiedKeyId = VerifiedKeyId,
        ManifestExpiresAt = ManifestExpiresAt,
        ManifestBytes = ManifestBytes is null ? null : (byte[])ManifestBytes.Clone(),
        SignatureBytes = SignatureBytes is null ? null : (byte[])SignatureBytes.Clone(),
        ReleaseUrl = ReleaseUrl,
        ReleaseNotes = ReleaseNotes,
        PublishedAt = PublishedAt,
        CheckedAt = CheckedAt,
        CheckUnavailable = CheckUnavailable,
        Error = Error
    };
}

public sealed record GoogleRouteStatus(string State, string? ActiveNode = null, string? Standby = null,
    int Checked = 0, int Total = 0, DateTimeOffset? CheckedAt = null);

public sealed class GeminiCalibrationStatus
{
    public GoogleRouteStatus? WebCheck { get; set; }
    public GoogleRouteStatus? CodeCheck { get; set; }
    public bool Enabled { get; set; }
    public string Status { get; set; } = "idle"; // "idle" | "calibrating" | "ready" | "error"
    public string? ActiveNode { get; set; }
    public int? ActiveNodePingMs { get; set; }
    public int ReserveCount { get; set; }
    public List<string> ReserveNodes { get; set; } = [];
    public int ProbedCount { get; set; }
    public int TotalCandidates { get; set; }
    public DateTimeOffset? LastCheckedAt { get; set; }
    public DateTimeOffset? LastSwitchedAt { get; set; }
    public string? LastError { get; set; }

    public GeminiCalibrationStatus Clone() => new()
    {
        WebCheck = WebCheck,
        CodeCheck = CodeCheck,
        Enabled = Enabled,
        Status = Status,
        ActiveNode = ActiveNode,
        ActiveNodePingMs = ActiveNodePingMs,
        ReserveCount = ReserveCount,
        ReserveNodes = [.. ReserveNodes],
        ProbedCount = ProbedCount,
        TotalCandidates = TotalCandidates,
        LastCheckedAt = LastCheckedAt,
        LastSwitchedAt = LastSwitchedAt,
        LastError = LastError
    };
}

public sealed record ConnectionIssue(string Kind, DateTimeOffset ObservedAt, bool Active);

public sealed class AppStateSnapshot
{
    public ConnectionIssue? RecentIssue { get; set; }
    public long Sequence { get; init; }
    public bool FirstRun { get; set; }
    public bool InitialSetupPending { get; set; }
    public string AppMaintenance { get; set; } = "manual";
    public bool OfferAppMaintenance { get; set; }
    public bool SubscriptionRequestsPaused { get; set; }
    public string? AppMaintenancePaused { get; set; }
    public int RecoverableProfiles { get; set; }
    internal Services.SubscriptionCheck? LastSubscriptionCheck { get; set; }
    public bool CustomDataFolder { get; set; }
    public bool CoreRunning { get; set; }
    public bool WaitingForNetwork { get; set; }
    public bool Starting { get; set; }
    public string Language { get; set; } = AppLanguages.Ru;
    public DateTimeOffset? ConnectedSinceUtc { get; set; }
    public string ConnectionMode { get; set; } = ConnectionModes.Tun;
    public string? ActiveConnectionMode { get; set; }
    public bool SystemProxyActive { get; set; }
    public int? SystemProxyPort { get; set; }
    public bool SuggestSystemProxyFallback { get; set; }
    public bool IsElevated { get; set; }
    public bool ServiceModeAvailable { get; set; }
    public bool IsSelfTestMode { get; set; }
    public bool IsPreviewMode { get; set; }
    public bool MainVpnEnabled { get; set; }
    public string MainSelectionMode { get; set; } = "CountryAuto";
    public string MainCountryCode { get; set; } = "DE";
    public string? MainPinnedServer { get; set; }
    public RecoveryPolicy MainRecovery { get; set; } = new();
    public bool SimpleMode { get; set; }
    public bool ExpiryReminders { get; set; }
    public string? GameServer { get; set; }
    public string? GameRegion { get; set; }
    public AppSpeedLimit? GamePriority { get; set; }
    public bool GamePriorityActive { get; set; }
    public Services.ZapretStatus? Zapret { get; set; }
    public RouteHealth[] RouteHealth { get; set; } = [];
    public bool MainDirect { get; set; }
    public bool MainBlocked { get; set; }
    public bool MainAccessWithdrawn { get; set; }
    public bool MainConfirmed { get; set; }
    public Dictionary<string, string> SpecialRoutes { get; set; } = [];
    public string? ActiveMainNode { get; set; }
    public bool HotspotLteMode { get; set; }
    public string? PreferredHotspotInterface { get; set; }
    public List<AdapterCandidate> NetworkAdapters { get; set; } = [];
    public bool AutostartEnabled { get; set; }
    public string AutostartStatus { get; set; } = "off";
    public string? AutostartPreviousPath { get; set; }
    public string? AutostartPreviousVersion { get; set; }
    public string? AutostartCurrentPath { get; set; }
    public bool CanMoveAutostart { get; set; }
    public bool GuardEnabled { get; set; }
    public string GuardState { get; set; } = "off";
    public bool StartMinimizedToTray { get; set; } = true;
    public DateTimeOffset? LastAutoPingAt { get; set; }
    public int LastAutoPingCount { get; set; }
    public bool ChromeCompatibilityEnabled { get; set; } = true;
    public bool ProviderRulesEnabled { get; set; }
    public SmartRuleStatus RuDirect { get; set; } = new();
    public AppSpeedLimit[] SpeedLimits { get; set; } = [];
    public SmartRuleStatus AdBlock { get; set; } = new();
    public string DnsPreset { get; set; } = "auto";
    public List<string> CustomDnsServers { get; set; } = [];
    public string RegionalDnsPreset { get; set; } = "none";
    public bool DnsFakeIpEnabled { get; set; }
    public bool Ipv6Enabled { get; set; }
    public bool AllowLanEnabled { get; set; }
    public bool HideDeviceHwid { get; set; }
    public bool TlsFragmentEnabled { get; set; }
    public string TlsFragmentPreset { get; set; } = "balanced";
    public string TlsFragmentLength { get; set; } = "10-30";
    public string TlsFragmentInterval { get; set; } = "5-15";
    public bool EchEnabled { get; set; }
    public string EchQueryServerName { get; set; } = string.Empty;
    public string EchConfig { get; set; } = string.Empty;
    public bool SmuxEnabled { get; set; }
    public string SmuxProtocol { get; set; } = "h2mux";
    public int SmuxMaxConnections { get; set; } = 4;
    public bool SmuxPadding { get; set; } = true;
    public bool SmuxOnlyTcp { get; set; }
    public int MixedPort { get; set; } = 28757;
    public bool AutoPingEnabled { get; set; } = true;
    public bool AutoUpdateSubscriptionEnabled { get; set; }
    public int AutoUpdateSubscriptionIntervalHours { get; set; } = 12;
    public bool FaceitMoscowWhitelistEnabled { get; set; }
    public string? FaceitMoscowServer { get; set; }
    public string? FaceitFarServer { get; set; }
    public bool HasMoscowServers { get; set; }
    public bool FaceitWebBlocked { get; set; }
    public bool FaceitHasAutoFarUdpNodes { get; set; }
    public SubscriptionMeta Subscription { get; set; } = new();
    public List<SubscriptionView> Subscriptions { get; set; } = [];
    public List<CountrySummary> Countries { get; set; } = [];
    public List<ServerNodeDto> Servers { get; set; } = [];
    public IReadOnlyList<string> FavoriteServers { get; init; } = [];
    public string[] GeminiConflicts { get; set; } = [];
    public bool CanUndoRoute { get; set; }
    public string[] TunnelPriority { get; set; } = [];
    public List<UserChain> UserChains { get; set; } = [];
    public List<TunnelRule> Tunnels { get; set; } = [];
    public Dictionary<string, TunnelRuntimeStatus> TunnelStatuses { get; set; } = new(StringComparer.Ordinal);
    public ForeignVpnWarning ForeignVpn { get; set; } = new();
    public List<string> ConfigWarnings { get; set; } = [];
    public long TotalUploadBytes { get; set; }
    public long TotalDownloadBytes { get; set; }
    public long UploadSpeedBps { get; set; }
    public long DownloadSpeedBps { get; set; }
    public AppUpdateInfo AppUpdate { get; set; } = new();
    public GeminiCalibrationStatus GeminiCalibration { get; set; } = new();
    public CloudBackupStatus CloudBackup { get; set; } = new();
    public string? LastError { get; set; }
    public string? LastToast { get; set; }
}
