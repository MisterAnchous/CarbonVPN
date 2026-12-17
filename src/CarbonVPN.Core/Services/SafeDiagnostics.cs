using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// A closed schema. Never serialize the snapshot, logs, exception messages, user strings
// or provider metadata, even if an earlier layer describes them as masked or safe.
public static class SafeDiagnostics
{
    public static string Render(AppStateSnapshot state) => JsonSerializer.Serialize(new
    {
        schema = 2,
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
