namespace CarbonVPN.Core.Models;

/// <summary>
/// Compact runtime projection for the native Windows tray icon, tooltip, and fast background notifications.
/// Constructed without cloning the server catalog, tunnel rules, or querying elevated/service state.
/// </summary>
public sealed record TrayState(
    bool CoreRunning,
    bool MainVpnEnabled,
    bool MainBlocked,
    bool MainConfirmed,
    bool MainDirect,
    bool GuardEnabled,
    string GuardState,
    string ConnectionMode,
    string Language,
    string MainSelectionMode,
    string MainCountryCode,
    string? MainPinnedServer,
    string? ActiveMainNode,
    string ActiveCountryCode,
    string ActiveCountryNameRu,
    string? LastError,
    bool SimpleMode = false,
    bool WaitingForNetwork = false,
    string? RecoveryIssue = null,
    string? UpdateReady = null,
    bool Starting = false,
    bool AutostartEnabled = false,
    bool SystemProxyActive = false);

public enum TrayRefreshOutcomeKind
{
    Started,
    Succeeded,
    SavedServers,
    Failed
}

public sealed record TrayRefreshUpdate(
    TrayRefreshOutcomeKind Kind,
    string? Message = null,
    bool OpenProfiles = false);

public sealed record TrayFavoriteServerItem(
    string ServerKey,
    string DisplayName,
    string CountryCode,
    string? ProviderTitle,
    int? PingMs,
    bool IsSelected);

public sealed record TrayCountryItem(
    string CountryCode,
    string CountryNameRu,
    int ServerCount,
    int? BestPingMs,
    bool IsSelected);

/// <summary>
/// On-demand menu model built only when the user opens the native tray context menu.
/// </summary>
public sealed record TrayQuickSelectData(
    string MainSelectionMode,
    string MainCountryCode,
    string? MainPinnedServer,
    string ActiveCountryCode,
    string ActiveCountryNameRu,
    bool HasNodes,
    IReadOnlyList<TrayFavoriteServerItem> FavoriteServers,
    IReadOnlyList<TrayCountryItem> Countries);
