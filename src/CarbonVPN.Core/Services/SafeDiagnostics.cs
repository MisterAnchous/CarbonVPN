using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal enum SubscriptionCheckResult { Validated, Failed, Timeout, Cancelled, Review }

internal sealed record SubscriptionCheck(SubscriptionCheckResult Result, SubscriptionIssue? Issue,
    int? HttpStatus, bool IdentityRequested, bool? IdentitySent, bool CrossOrigin);

// A closed schema. Never serialize the snapshot, logs, exception messages, user strings
// or provider metadata, even if an earlier layer describes them as masked or safe.
public static class SafeDiagnostics
{
    public static string Render(AppStateSnapshot state) => JsonSerializer.Serialize(new
    {
        schema = 3,
        customDataFolder = state.CustomDataFolder,
        autostart = state.AutostartStatus switch
        {
            "off" or "current" or "otherRun" or "otherTask" or "conflict" or "unavailable" => state.AutostartStatus,
            _ => "unknown"
        },
        lastSubscriptionCheck = state.LastSubscriptionCheck is { } check ? new
        {
            result = check.Issue?.ToString() ?? check.Result.ToString(),
            httpStatus = check.HttpStatus,
            deviceIdRequested = check.IdentityRequested,
            deviceIdSent = check.IdentitySent,
            crossOrigin = check.CrossOrigin
        } : null,
        storage = new
        {
            missing = state.Subscriptions.Count(p => p.StorageStatus == "missing"),
            locked = state.Subscriptions.Count(p => p.StorageStatus == "locked"),
            invalid = state.Subscriptions.Count(p => p.StorageStatus == "invalid"),
            decryptionFailed = state.Subscriptions.Count(p => p.StorageStatus == "decryptionFailed"),
            unlinked = state.Subscriptions.Count(p => p.NeedsSource),
            disabled = state.Subscriptions.Count(p => !p.Enabled),
            pendingRecovery = state.RecoverableProfiles
        },
        installation = AppUpdateService.DetectInstallMode(AppContext.BaseDirectory),
        bundledRuntime = File.Exists(Path.Combine(AppContext.BaseDirectory, "coreclr.dll")),
        updateStage = state.AppUpdate?.Status switch
        {
            "idle" or "checking" or "available" or "up_to_date" or "downloading" or "verifying"
                or "ready" or "installing" or "error" => state.AppUpdate.Status,
            _ => "unknown"
        },
        recoveredProfiles = state.Subscriptions.Count(p => p.StorageStatus == "recovered"),
        unreadableProfiles = state.Subscriptions.Count(p => p.StorageStatus is "missing" or "locked" or "invalid" or "decryptionFailed"),
        version = typeof(SafeDiagnostics).Assembly.GetName().Version?.ToString(),
        windowsBuild = Environment.OSVersion.Version.Build,
        mode = state.ConnectionMode switch { "Tun" => "tun", "SystemProxy" => "proxy", _ => "unknown" },
        serviceAvailable = state.ServiceModeAvailable,
        elevated = state.IsElevated,
        running = state.CoreRunning,
        proxyApplied = state.SystemProxyActive,
        mainEnabled = state.MainVpnEnabled,
        mainConfirmed = state.MainConfirmed,
        blocked = state.MainBlocked,
        direct = state.MainDirect,
        guardEnabled = state.GuardEnabled,
        guard = state.GuardState switch
        {
            "off" or "connected" or "locked" or "checking" or "error" => state.GuardState,
            _ => "unknown"
        },
        fakeIp = state.DnsFakeIpEnabled,
        ipv6 = state.Ipv6Enabled,
        profiles = state.Subscriptions.Count,
        servers = state.Servers.Count,
        tunnels = state.Tunnels.Count,
        hasError = !string.IsNullOrEmpty(state.LastError)
    }, new JsonSerializerOptions { WriteIndented = true });
}
