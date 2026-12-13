namespace CarbonVPN.Core.Models;

public sealed record SubscriptionMeta
{
    public string MaskedSourceUrl { get; set; } = string.Empty;
    public bool HasSourceUrl { get; set; }
    public string Title { get; set; } = "Подписка VPN";
    public long UploadBytes { get; set; }
    public long DownloadBytes { get; set; }
    public long TotalBytes { get; set; }
    public long ExpireUnix { get; set; }
    public string AnnounceText { get; set; } = string.Empty;
    public DateTimeOffset? UpdatedAt { get; set; }
    public int NodeCount { get; set; }
    public string? LastError { get; set; }
}

public sealed class AppConfig
{
    // Null identifies the single-source format. An empty list means the user
    // removed every profile, so an old cache must never be imported again.
    public List<SubscriptionProfile>? Profiles { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public string[] SubscriptionHosts { get; set; } = [];
    // Machine-wide policy is owned by the service, never imported from a profile.
    [System.Text.Json.Serialization.JsonIgnore]
    public bool GuardEnabled { get; set; }
    public string SubscriptionUrl { get; set; } = string.Empty;
    public bool MainVpnEnabled { get; set; } = true;
    public string MainSelectionMode { get; set; } = "CountryAuto"; // "CountryAuto" | "PinnedServer"
    public string MainCountryCode { get; set; } = "DE";
    public string? MainPinnedServer { get; set; }
    public bool HotspotLteMode { get; set; }
    public string? PreferredHotspotInterface { get; set; }
    public bool AutostartEnabled { get; set; }
    public bool StartMinimizedToTray { get; set; } = true;
    public bool ChromeCompatibilityEnabled { get; set; } = true;
    public bool AutoPingEnabled { get; set; } = true;
    public bool AutoUpdateSubscriptionEnabled { get; set; }
    public int AutoUpdateSubscriptionIntervalHours { get; set; } = 12;
    public bool FaceitMoscowWhitelistEnabled { get; set; }
    public string? FaceitMoscowServer { get; set; }
    public string? FaceitFarServer { get; set; }
    public int MixedPort { get; set; } = 28757;
    public int ApiPort { get; set; } = 28756;
    public int ProbePort { get; set; } = 17891;
    public string ApiSecret { get; set; } = string.Empty;
    public bool GeminiCalibrationEnabled { get; set; }
    public string? GeminiCalibrationActiveNode { get; set; }
    public List<TunnelRule> Tunnels { get; set; } = [];
    public List<string> FavoriteServers { get; set; } = [];
    public SubscriptionMeta? CachedMeta { get; set; }
}
