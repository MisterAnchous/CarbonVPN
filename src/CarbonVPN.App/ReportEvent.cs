using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;

namespace CarbonVPN.App;

internal enum ReportKind
{
    Launch, Enabled, Exit, Interrupted, State, Start, Blocked, Profiles, CoreStart, Route, Ready,
    StartFailed, Stop, CoreExit, Network, Suspend, Resume, UiOpen, UiReady, UiClose, UiFailed,
    BrowserExit, RenderExit, RenderHang, WebFault, PromiseFault, UiStall, DispatcherFault, IpcFault, IpcSlow, Crash
}

internal enum ReportArea { None, Connect, Routing, Import, Settings, Monitor, Update, Window, Other }
internal enum Failure { None, Timeout, Cancelled, Access, Network, IO, Invalid, State, Other }

// Capture volatile route state immediately, including while only the tray is alive.
// Never retain a node, country, message, exception or IPC payload in the queue.
internal sealed record RouteSample(bool Running, bool Enabled, bool Confirmed, bool Direct, bool Blocked,
    bool Error, bool GuardEnabled, string Guard, string Mode)
{
    internal static RouteSample From(TrayState state) => new(state.CoreRunning, state.MainVpnEnabled,
        state.MainConfirmed, state.MainDirect, state.MainBlocked, !string.IsNullOrEmpty(state.LastError),
        state.GuardEnabled, state.GuardState switch
        {
            "off" or "connected" or "locked" or "checking" or "error" => state.GuardState,
            _ => "unknown"
        }, state.ConnectionMode switch { "Tun" => "tun", "SystemProxy" => "proxy", _ => "unknown" });
}

internal sealed record ReportEvent(ReportKind Kind, ReportArea Area, Failure Failure, int Value,
    long Minute, long ElapsedMs, RouteSample Route, int WebView, string Screen)
{
    internal static Failure Classify(Exception? error) => error switch
    {
        null => Failure.None,
        TimeoutException or TaskCanceledException { InnerException: TimeoutException } => Failure.Timeout,
        OperationCanceledException => Failure.Cancelled,
        UnauthorizedAccessException => Failure.Access,
        HttpRequestException or SocketException => Failure.Network,
        InvalidDataException or ArgumentException or FormatException => Failure.Invalid,
        IOException => Failure.IO,
        InvalidOperationException => Failure.State,
        _ => Failure.Other
    };

    internal static ReportArea CommandArea(string action) => action switch
    {
        "startCore" or "stopCore" or "toggleMainVpn" or "selectMainCountry" or "verifyFirstConnection" => ReportArea.Connect,
        "setGuard" or "saveTunnel" or "deleteTunnel" or "setSmartRule" or "applyPriority" => ReportArea.Routing,
        "reviewImport" or "acceptImport" or "manageSubscription" or "refreshSubscription" or "inspectSource" => ReportArea.Import,
        "getTraffic" or "getDns" or "getRadar" or "pingServersBatch" => ReportArea.Monitor,
        "checkAppUpdate" or "downloadAppUpdate" or "installAppUpdate" => ReportArea.Update,
        "getState" or "windowAction" or "uiReady" or "syncUiSessionState" => ReportArea.Window,
        _ when action.StartsWith("set", StringComparison.Ordinal) => ReportArea.Settings,
        _ => ReportArea.Other
    };

    // Deliberately project individual scalars. Never serialize the snapshot itself.
    internal object Project(AppStateSnapshot state, Guid session, int seq)
    {
        static int Count(int n) => Math.Clamp(n, 0, 10000);
        using var process = Process.GetCurrentProcess();
        return new
        {
            schema = 1, id = Guid.NewGuid().ToString("N"), session = session.ToString("N"), seq,
            minute = Minute, elapsedMs = ElapsedMs, kind = Kind.ToString(), area = Area.ToString(),
            failure = Failure.ToString(), value = Value,
            screen = Screen is "dashboard" or "tunnels" or "radar" or "settings" ? Screen : "none",
            version = typeof(ReportEvent).Assembly.GetName().Version!.ToString(3),
            windows = Environment.OSVersion.Version.Build,
            arch = RuntimeInformation.OSArchitecture switch { Architecture.X64 => "X64", Architecture.Arm64 => "Arm64", _ => "Other" },
            dotnet = Environment.Version.Major, webview = WebView,
            memoryMb = Math.Min(65536, process.WorkingSet64 / (16 << 20) * 16),
            threads = Count(process.Threads.Count),
            elevated = state.IsElevated, service = state.ServiceModeAvailable,
            customFolder = state.CustomDataFolder, bundled = File.Exists(Path.Combine(AppContext.BaseDirectory, "coreclr.dll")),
            mode = Route.Mode, running = Route.Running, proxy = state.SystemProxyActive, enabled = Route.Enabled,
            confirmed = Route.Confirmed, direct = Route.Direct, blocked = Route.Blocked, error = Route.Error,
            guardEnabled = Route.GuardEnabled, guard = Route.Guard, foreignVpn = state.ForeignVpn.HasConflict,
            adapters = Count(state.NetworkAdapters.Count), online = Count(state.NetworkAdapters.Count(a => a.HasInternetAccess)),
            wifi = state.NetworkAdapters.Any(a => a.IsUp && a.Type == "Wi-Fi"),
            ethernet = state.NetworkAdapters.Any(a => a.IsUp && a.Type == "Ethernet"),
            fakeIp = state.DnsFakeIpEnabled, ipv6 = state.Ipv6Enabled, hotspot = state.HotspotLteMode,
            fragment = state.TlsFragmentEnabled, ech = state.EchEnabled, mux = state.SmuxEnabled,
            providerRules = state.ProviderRulesEnabled, profiles = Count(state.Subscriptions.Count),
            unreadable = Count(state.Subscriptions.Count(p => p.StorageStatus is "missing" or "locked" or "invalid" or "decryptionFailed")),
            servers = Count(state.Servers.Count), tunnels = Count(state.Tunnels.Count),
            killSwitches = Count(state.TunnelStatuses.Values.Count(t => t.IsBlockedKillSwitch)),
            warnings = Count(state.ConfigWarnings.Count)
        };
    }
}
