using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Models;

public static class ConnectionModes
{
    public const string Tun = "Tun";
    public const string SystemProxy = "SystemProxy";

    public static string Normalize(string? value) =>
        string.Equals(value?.Trim(), SystemProxy, StringComparison.OrdinalIgnoreCase)
            ? SystemProxy
            : Tun;

    public static bool IsSystemProxy(string? value) =>
        string.Equals(value?.Trim(), SystemProxy, StringComparison.OrdinalIgnoreCase);
}

public sealed record SubscriptionMeta
{
    public string MaskedSourceUrl { get; set; } = string.Empty;
    public bool HasSourceUrl { get; set; }
    public string Title
    {
        get;
        set => field = Services.ProviderLinks.DisplayText(value);
    } = AppLocalization.T("sub.defaultTitle");
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long TotalBytes { get; set; }
    public long ExpireUnix { get; set; }
    public DateTimeOffset? ExpiryConfirmedAt { get; set; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? RetryAfter { get; set; }
    public string AnnounceText
    {
        get;
        set => field = Services.ProviderLinks.DisplayText(value);
    } = string.Empty;
    public DateTimeOffset? UpdatedAt { get; set; }
    public int NodeCount { get; set; }
    public string? LastError { get; set; }
    public string? AccessIssue { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public string? ProviderWebPageUrl { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public string? SupportUrl { get; set; }
    public string? ProviderOrigin => Services.ProviderLinks.Origin(ProviderWebPageUrl, support: false);
    public string? SupportOrigin => Services.ProviderLinks.Origin(SupportUrl, support: true);
    public string? RenewLabel { get; set; }
    public int? DeviceLimit { get; set; }
    public int? ActiveDevices { get; set; }
    public bool DeviceLimitReached { get; set; }
    public bool HwidActive { get; set; }
    public bool HwidConsentNeeded { get; set; }
    public int? SuggestedUpdateIntervalHours { get; set; }
    public long? RefillUnix { get; set; }
    public SubscriptionImportReport? ImportReport { get; set; }
    public ProviderRoutingOffer? RoutingOffer { get; set; }
}

internal sealed class ConfigGeneration(string digest)
{
    internal string Digest { get; set; } = digest;
}

public sealed record RecoveryCandidate(string Id, string Revision);

public sealed class AppConfig
{
    // Shared only by in-process drafts of the same loaded settings.
    internal ConfigGeneration? Generation { get; set; }
    public List<RecoveryCandidate>? RecoveryCandidates { get; set; }

    // Null identifies the single-source format. An empty list means the user
    // removed every profile, so an old cache must never be imported again.
    public List<SubscriptionProfile>? Profiles { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public string[] SubscriptionHosts { get; set; } = [];
    // Raw single-source configurations predate the profile catalog. A saved
    // profile URL never grants other applications a host-wide bypass.
    internal bool LegacyPanelBypass => Profiles == null && !GuardEnabled && !SubscriptionRequestsPaused;
    // Machine-wide policy is owned by the service, never imported from a profile.
    [System.Text.Json.Serialization.JsonIgnore]
    public bool GuardEnabled { get; set; }
    public string SubscriptionUrl { get; set; } = string.Empty;
    public string Language { get; set; } = string.Empty; // "ru" | "en" | "zh-CN"
    public string ConnectionMode { get; set; } = ConnectionModes.Tun; // "Tun" | "SystemProxy"
    public bool MainVpnEnabled { get; set; } = true;
    public string MainSelectionMode { get; set; } = "CountryAuto"; // "CountryAuto" | "PinnedServer"
    public string MainCountryCode { get; set; } = "DE";
    public string? MainPinnedServer { get; set; }
    // A preference for automatic startup only. It never authorizes or confirms an exit.
    public string? LastVerifiedAutoServer { get; set; }
    public RecoveryPolicy MainRecovery { get; set; } = new();
    public bool SimpleMode { get; set; }
    public bool InitialSetupPending { get; set; }
    // Old profiles used manual checks. Only a genuinely new installation opts in.
    public string AppMaintenance { get; set; } = "manual";
    public bool OfferAppMaintenance { get; set; }
    // Preserve the wire key so an older client also blocks direct requests on rollback.
    [System.Text.Json.Serialization.JsonPropertyName("subscriptionViaVpnOnly")]
    public bool SubscriptionRequestsPaused { get; set; }
    public string? GameServer { get; set; }
    public string? GameRegion { get; set; }
    public AppSpeedLimit? GamePriority { get; set; }
    // User consent is local to this machine. Never import direct access from
    // backups. Running mode requires confirmation from the installed service.
    public int ZapretPreference { get; set; }
    // Keep consent readable by older clients. This optional hint cannot enable a site.
    public byte ZapretVideoProfile { get; set; }
    // A lost stop acknowledgement must not turn a restart into fresh consent.
    public string? ZapretPendingAction { get; set; }
    public Services.ZapretCatalog? ZapretCatalog { get; set; }
    internal int RunningZapret { get; set; }
    public bool HotspotLteMode { get; set; }
    public string? PreferredHotspotInterface { get; set; }
    public bool AutostartEnabled { get; set; }
    public bool ExpiryReminders { get; set; } = true;
    public bool StartMinimizedToTray { get; set; } = true;
    public bool ChromeCompatibilityEnabled { get; set; } = true;
    public bool ProviderRulesEnabled { get; set; }
    // A null list is migrated once from the former all-profiles setting.
    public string[]? ProviderRuleApprovals { get; set; }
    public bool RuDirectEnabled { get; set; }
    public AppSpeedLimit[] SpeedLimits { get; set; } = [];
    public bool AdBlockEnabled { get; set; }
    // Runtime lists stay out of settings, backups and WebView snapshots.
    internal SmartRuleLists SmartLists { get; set; } = new();
    public string DnsPreset { get; set; } = "auto"; // "auto" | "cloudflare" | "cloudflare-dot" | "google" | "quad9" | "adguard" | "custom"
    public List<string> CustomDnsServers { get; set; } = [];
    public string RegionalDnsPreset { get; set; } = "none"; // "none" | "ru"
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
    public bool AutoPingEnabled { get; set; } = true;
    public bool AutoUpdateSubscriptionEnabled { get; set; }
    public int AutoUpdateSubscriptionIntervalHours { get; set; } = 12;
    public bool FaceitMoscowWhitelistEnabled { get; set; }
    public string? FaceitMoscowServer { get; set; }
    public string? FaceitFarServer { get; set; }
    public int MixedPort { get; set; } = 28757;
    public int ApiPort { get; set; } = 28756;
    public int ProbePort { get; set; } = 17891;
    // Ephemeral runtime-only controller secret; never persisted to config.json.
    [System.Text.Json.Serialization.JsonIgnore]
    public string ApiSecret { get; set; } = string.Empty;
    public bool GeminiCalibrationEnabled { get; set; }
    public string? GeminiCalibrationActiveNode { get; set; }
    // Settings edits replace scalar fields or the whole favorites list. Collections
    // shared with the live profile must never be edited in place on this draft.
    // A standalone config has no controller to supervise failover. Never persist
    // service overrides or infer their validity from the legacy node hint.
    internal Services.GoogleRoutes? Google { get; set; }
    internal bool ManagedGoogle => MainVpnEnabled && Google != null;

    internal AppConfig CopyForSettings() => (AppConfig)MemberwiseClone();

    // A route edit owns only the tunnel graph. Preserve non-serialized session data
    // (Guard, smart lists, subscription hosts and ephemeral controller secret).
    internal AppConfig CopyForRoutes()
    {
        var copy = (AppConfig)MemberwiseClone();
        copy.Tunnels = [.. Tunnels.Select(t => t.Clone())];
        copy.NodeCompatibilityOverrides = NodeCompatibilityOverrides is null
            ? new(StringComparer.Ordinal)
            : new(NodeCompatibilityOverrides, StringComparer.Ordinal);
        return copy;
    }

    public List<UserChain> UserChains { get; set; } = [];
    public List<TunnelRule> Tunnels { get; set; } = [];
    public List<string> FavoriteServers { get; set; } = [];
    public Dictionary<string, NodeCompatibilityOverride> NodeCompatibilityOverrides { get; set; } = new(StringComparer.Ordinal);
    public SubscriptionMeta? CachedMeta { get; set; }
}
