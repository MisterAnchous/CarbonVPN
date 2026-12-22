using System.Net;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

internal sealed record SaveTunnelMutation(
    TunnelRule SavedRule,
    TunnelRule? PreviousRule,
    TunnelRuntimeStatus? PreviousStatus,
    bool VisualFavoriteOnly);

internal sealed record DeleteTunnelMutation(
    TunnelRule? RemovedRule,
    TunnelRuntimeStatus? PreviousStatus);

internal sealed record RadarReassignMutation(
    TunnelRule Target,
    TunnelRule? PreviousRule,
    TunnelRuntimeStatus? PreviousStatus,
    string NormalizedProcess,
    string NormalizedHost);

internal sealed record DnsSettingsMutation(
    bool Changed,
    string PrevPreset,
    List<string> PrevCustom,
    string PrevRegional,
    string NextPreset,
    List<string> NextCustom,
    string NextRegional)
{
    public void Apply(AppConfig config)
    {
        config.DnsPreset = NextPreset;
        config.CustomDnsServers = [.. NextCustom];
        config.RegionalDnsPreset = NextRegional;
    }

    public void Revert(AppConfig config)
    {
        config.DnsPreset = PrevPreset;
        config.CustomDnsServers = [.. PrevCustom];
        config.RegionalDnsPreset = PrevRegional;
    }
}

internal sealed record AntiDpiSettingsMutation(
    bool Changed,
    bool PrevTlsFragmentEnabled,
    string PrevTlsFragmentPreset,
    string PrevTlsFragmentLength,
    string PrevTlsFragmentInterval,
    bool PrevEchEnabled,
    string PrevEchQueryServerName,
    string PrevEchConfig,
    bool PrevSmuxEnabled,
    string PrevSmuxProtocol,
    int PrevSmuxMaxConnections,
    bool PrevSmuxPadding,
    bool PrevSmuxOnlyTcp,
    bool NextTlsFragmentEnabled,
    string NextTlsFragmentPreset,
    string NextTlsFragmentLength,
    string NextTlsFragmentInterval,
    bool NextEchEnabled,
    string NextEchQueryServerName,
    string NextEchConfig,
    bool NextSmuxEnabled,
    string NextSmuxProtocol,
    int NextSmuxMaxConnections,
    bool NextSmuxPadding,
    bool NextSmuxOnlyTcp)
{
    public void Apply(AppConfig config)
    {
        config.TlsFragmentEnabled = NextTlsFragmentEnabled;
        config.TlsFragmentPreset = NextTlsFragmentPreset;
        config.TlsFragmentLength = NextTlsFragmentLength;
        config.TlsFragmentInterval = NextTlsFragmentInterval;
        config.EchEnabled = NextEchEnabled;
        config.EchQueryServerName = NextEchQueryServerName;
        config.EchConfig = NextEchConfig;
        config.SmuxEnabled = NextSmuxEnabled;
        config.SmuxProtocol = NextSmuxProtocol;
        config.SmuxMaxConnections = NextSmuxMaxConnections;
        config.SmuxPadding = NextSmuxPadding;
        config.SmuxOnlyTcp = NextSmuxOnlyTcp;
    }

    public void Revert(AppConfig config)
    {
        config.TlsFragmentEnabled = PrevTlsFragmentEnabled;
        config.TlsFragmentPreset = PrevTlsFragmentPreset;
        config.TlsFragmentLength = PrevTlsFragmentLength;
        config.TlsFragmentInterval = PrevTlsFragmentInterval;
        config.EchEnabled = PrevEchEnabled;
        config.EchQueryServerName = PrevEchQueryServerName;
        config.EchConfig = PrevEchConfig;
        config.SmuxEnabled = PrevSmuxEnabled;
        config.SmuxProtocol = PrevSmuxProtocol;
        config.SmuxMaxConnections = PrevSmuxMaxConnections;
        config.SmuxPadding = PrevSmuxPadding;
        config.SmuxOnlyTcp = PrevSmuxOnlyTcp;
    }
}

/// <summary>
/// Owns live routing status projection, selector resolution, split-tunneling rule mutations,
/// routing setting validations, and selective connection pruning on route changes.
/// </summary>
internal sealed class RoutingEngine
{
    private static readonly HashSet<string> BrowserProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "yandex.exe", "vivaldi.exe"
    };

    private Dictionary<string, TunnelRuntimeStatus> _rawTunnelStatuses = new(StringComparer.Ordinal);
    private Dictionary<string, TunnelRuntimeStatus> _tunnelStatuses = new(StringComparer.Ordinal);
    private Dictionary<string, string>? _lastSelectors;
    private string? _rawFaceitWeb;
    private string? _rawFaceitFar;
    private string? _rawSmartGoogleAi;
    private List<string> _configWarnings = [];
    private bool _hasMoscowServers;
    private bool _faceitWebBlocked;
    private string? _rawActiveMainNode;
    private string? _activeMainNode;
    private bool _mainBlocked;
    private bool _mainDirect;
    private bool _mainConfirmed;

    public string? ActiveMainNode => _activeMainNode;
    public string[] GeminiConflicts { get; private set; } = [];
    public bool MainBlocked => _mainBlocked;
    public bool AdBlockApplied { get; private set; }
    public bool RuDirectApplied { get; private set; }
    public bool MainDirect => _mainDirect;
    public bool MainConfirmed => _mainConfirmed;
    internal RecoveryRoute[] RecoveryRoutes { get; private set; } = [];
    internal string? MainSelector => _rawActiveMainNode;
    public bool HasMoscowServers => _hasMoscowServers;
    public bool FaceitWebBlocked => _faceitWebBlocked;
    public IReadOnlyList<string> ConfigWarnings => _configWarnings;
    public IReadOnlyDictionary<string, string>? LastSelectors => _lastSelectors;

    internal IReadOnlyDictionary<string, string> GoogleSelectors { get; private set; } = new Dictionary<string, string>();
    internal RoutePlan CurrentPlan { get; private set; } = new();
    internal int RouteGeneration { get; private set; }

    internal void UpdateServiceRoutes(GeneratedMihomoConfig generated, AppConfig config)
    {
        CurrentPlan = generated.Plan;
        GoogleSelectors = generated.GoogleSelectors;
        _rawSmartGoogleAi = config.ManagedGoogle
            ? config.GeminiCalibrationEnabled ? config.Google!.Web ?? generated.ActiveMainNode : null
            : generated.ActiveSmartGoogleAiNode;
    }

    public void UpdateGeneratedStatus(
        GeneratedMihomoConfig generated,
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<CountrySummary> countries)
    {
        RouteGeneration++;
        GeminiConflicts = new RouteAnalyzer(generated.Plan).GeminiConflicts();
        RecoveryRoutes = generated.RecoveryRoutes;
        _configWarnings = generated.Warnings;
        AdBlockApplied = generated.AdBlockApplied;
        RuDirectApplied = generated.RuDirectApplied;
        _hasMoscowServers = generated.HasMoscowServers;
        _faceitWebBlocked = generated.FaceitWeb == "REJECT";
        _lastSelectors = null;
        _mainDirect = false;
        _mainConfirmed = false;
        _mainBlocked = generated.ActiveMainNode == "REJECT";

        _rawFaceitWeb = generated.FaceitWeb;
        _rawFaceitFar = generated.FaceitFar;
        UpdateServiceRoutes(generated, config);

        _rawActiveMainNode = generated.ActiveMainNode;
        _activeMainNode = HumanizeTargetName(generated.ActiveMainNode, config, countries);
        _rawTunnelStatuses = CloneTunnelStatuses(generated.InitialTunnelStatuses);
        _tunnelStatuses = CloneTunnelStatuses(generated.InitialTunnelStatuses);
        SyncTunnelStatusMetadata(config, nodes, countries);
    }

    public void RefreshLocalizedMetadata(
        GeneratedMihomoConfig preview,
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<CountrySummary> countries)
    {
        _configWarnings = preview.Warnings;
        foreach ((string id, TunnelRuntimeStatus previewStatus) in preview.InitialTunnelStatuses)
        {
            if (_rawTunnelStatuses.TryGetValue(id, out TunnelRuntimeStatus? rawStatus))
            {
                rawStatus.Warning = previewStatus.Warning;
            }

            if (_tunnelStatuses.TryGetValue(id, out TunnelRuntimeStatus? liveStatus))
            {
                liveStatus.Warning = previewStatus.Warning;
            }
        }

        if (_rawActiveMainNode is not null)
        {
            _activeMainNode = HumanizeTargetName(_rawActiveMainNode, config, countries);
        }

        SyncTunnelStatusMetadata(config, nodes, countries, _lastSelectors);
    }

    public Dictionary<string, TunnelRuntimeStatus> CloneTunnelStatuses() => CloneTunnelStatuses(_tunnelStatuses);

    public Dictionary<string, TunnelRuntimeStatus> CloneRawTunnelStatuses() => CloneTunnelStatuses(_rawTunnelStatuses);

    public TunnelRuntimeStatus? CloneRawTunnelStatus(string tunnelId) =>
        _rawTunnelStatuses.TryGetValue(tunnelId, out TunnelRuntimeStatus? status)
            ? status.Clone()
            : null;

    public static Dictionary<string, TunnelRuntimeStatus> CloneTunnelStatuses(
        IReadOnlyDictionary<string, TunnelRuntimeStatus> source)
    {
        Dictionary<string, TunnelRuntimeStatus> copy = new(source.Count, StringComparer.Ordinal);
        foreach ((string key, TunnelRuntimeStatus value) in source)
        {
            copy[key] = value.Clone();
        }

        return copy;
    }

    public void UpdateTunnelConnectionCounts(IReadOnlyDictionary<string, int> tunnelConnectionCounts)
    {
        foreach (TunnelRuntimeStatus status in _tunnelStatuses.Values)
        {
            status.ActiveConnectionsCount = tunnelConnectionCounts.GetValueOrDefault(status.TunnelId);
        }
    }

    public void RefreshTunnelStatusMetadata(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<CountrySummary> countries) =>
        SyncTunnelStatusMetadata(config, nodes, countries, _lastSelectors);

    public void SyncTunnelStatusMetadata(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<CountrySummary> countries,
        IReadOnlyDictionary<string, string>? liveSelectors = null)
    {
        using IDisposable? scope = AppLanguages.TryNormalize(config.Language, out string configLang)
            ? AppLocalization.PushScope(configLang)
            : null;
        Dictionary<string, ServerNode> byName = nodes.ToDictionary(n => n.Name, StringComparer.Ordinal);
        List<ServerNode> cleanMoscow = NodeCatalog.GetCleanMoscowNodes(nodes, config.HotspotLteMode);
        int? bestMoscowPing = cleanMoscow.Where(n => n.PingMs is > 0).Select(n => n.PingMs).Min();

        foreach (TunnelRule tunnel in config.Tunnels)
        {
            if (!_tunnelStatuses.TryGetValue(tunnel.Id, out TunnelRuntimeStatus? status))
            {
                continue;
            }

            if (status.IsBlockedKillSwitch)
            {
                status.IsDirect = false;
                status.EffectiveTarget = AppLocalization.T("routing.target.blockedKillSwitch");
                status.PingMs = null;
                continue;
            }

            // The generated selector already encodes the main-off action, including
            // provider chains that cannot be identified from a leaf key alone.
            string rawGroup = $"TUNNEL_{tunnel.Id}";
            string target = liveSelectors != null && liveSelectors.TryGetValue(rawGroup, out string? liveTarget) &&
                !string.IsNullOrWhiteSpace(liveTarget)
                ? ResolveLiveSelector(liveTarget, liveSelectors) : _rawTunnelStatuses[tunnel.Id].EffectiveTarget;
            status.IsDirect = target == "DIRECT" || target == "MAIN-VPN" && !config.MainVpnEnabled;
            status.EffectiveTarget = HumanizeTargetName(target, config, countries);
            if (status.IsDirect || target == "REJECT")
            {
                status.PingMs = null;
                continue;
            }

            if (byName.TryGetValue(status.EffectiveTarget, out ServerNode? active))
            {
                status.PingMs = active.PingMs;
                continue;
            }

            status.PingMs = tunnel.RouteMode switch
            {
                TunnelRouteMode.PinnedServer => byName.TryGetValue(tunnel.TargetKey, out ServerNode? pinned) ? pinned.PingMs : null,
                TunnelRouteMode.MoscowAuto => bestMoscowPing,
                TunnelRouteMode.CountryAuto => countries.FirstOrDefault(c => string.Equals(c.CountryCode, tunnel.TargetKey, StringComparison.OrdinalIgnoreCase))?.BestPingMs,
                TunnelRouteMode.MainVpn => config.MainVpnEnabled
                    ? countries.FirstOrDefault(c => string.Equals(c.CountryCode, config.MainCountryCode, StringComparison.OrdinalIgnoreCase))?.BestPingMs
                    : null,
                _ => null
            };
        }
    }

    public async Task<bool> RefreshActiveNodeFromApiAsync(
        CoreSessionService core,
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<CountrySummary> countries,
        CancellationToken ct)
    {
        MihomoApiClient? api = core.ApiClient;
        if (api is null || !core.IsRunning)
        {
            return false;
        }

        var previous = (_mainConfirmed, _mainBlocked, _mainDirect, _activeMainNode);
        try
        {
            Dictionary<string, string> selectors = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
            ApplyLiveSelectors(selectors, config, nodes, countries);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            // Keep locally computed ActiveMainNode on transient error.
        }

        return previous != (_mainConfirmed, _mainBlocked, _mainDirect, _activeMainNode);
    }

    internal void ApplyLiveSelectors(Dictionary<string, string> selectors, AppConfig config,
        IReadOnlyList<ServerNode> nodes, IReadOnlyList<CountrySummary> countries)
    {
        if (selectors.TryGetValue("MAIN-VPN", out string? mainTarget) && !string.IsNullOrWhiteSpace(mainTarget))
        {
            _lastSelectors = selectors;
            string resolved = ResolveLiveSelector(mainTarget, selectors);
            _mainBlocked = resolved == "REJECT";
            _mainDirect = resolved == "DIRECT";
            _mainConfirmed = _mainBlocked || _mainDirect || nodes.Any(n => n.Name == resolved);
            _rawActiveMainNode = resolved;
            _activeMainNode = HumanizeTargetName(resolved, config, countries);
        }

        SyncTunnelStatusMetadata(config, nodes, countries, selectors);
    }

    public Dictionary<string, string> BuildSpecialRoutes(AppConfig config, IReadOnlyList<CountrySummary> countries)
    {
        using IDisposable? scope = AppLanguages.TryNormalize(config.Language, out string configLang)
            ? AppLocalization.PushScope(configLang)
            : null;
        IReadOnlyDictionary<string, string>? selectors = _lastSelectors;
        Dictionary<string, string> result = new(StringComparer.Ordinal);

        string FormatRoute(string raw)
        {
            string name = ResolveLiveSelector(raw, selectors);
            return name switch
            {
                "FACEIT-FAR-UDP" => AppLocalization.T("routing.target.auto"),
                "FACEIT-MOSCOW" => config.FaceitMoscowServer ?? AppLocalization.T("routing.target.moscow"),
                _ => HumanizeTargetName(name, config, countries)
            };
        }

        if (_rawFaceitWeb != null) result[AppLocalization.T("routing.special.faceitWeb")] = FormatRoute(_rawFaceitWeb);
        if (_rawFaceitFar != null) result[AppLocalization.T("routing.special.faceitFar")] = FormatRoute(_rawFaceitFar);
        if (_rawSmartGoogleAi != null) result["Google Gemini"] = FormatRoute(_rawSmartGoogleAi);
        return result;
    }

    public string HumanizeTargetName(
        string? target,
        AppConfig config,
        IReadOnlyList<CountrySummary> countries)
    {
        using IDisposable? scope = AppLanguages.TryNormalize(config.Language, out string configLang)
            ? AppLocalization.PushScope(configLang)
            : null;
        if (string.IsNullOrWhiteSpace(target))
        {
            return AppLocalization.T("routing.target.auto");
        }

        if (string.Equals(target, "DIRECT", StringComparison.Ordinal))
        {
            return AppLocalization.T("routing.target.direct");
        }

        if (string.Equals(target, "REJECT", StringComparison.Ordinal))
        {
            return AppLocalization.T("routing.target.blockedKillSwitch");
        }

        if (string.Equals(target, "MOSCOW-AUTO", StringComparison.Ordinal))
        {
            return AppLocalization.T("routing.target.moscowAuto");
        }

        if (string.Equals(target, "MAIN-VPN", StringComparison.Ordinal))
        {
            return config.MainVpnEnabled
                ? (_activeMainNode ?? AppLocalization.F("routing.target.asMainVpn", config.MainCountryCode))
                : AppLocalization.T("routing.target.directMainOff");
        }

        if (target.StartsWith("COUNTRY_LTE_", StringComparison.Ordinal))
        {
            string cc = target["COUNTRY_LTE_".Length..];
            string ruName = countries.FirstOrDefault(c => string.Equals(c.CountryCode, cc, StringComparison.OrdinalIgnoreCase))?.CountryNameRu ?? cc;
            return AppLocalization.F("routing.target.lteBypass", AppLocalization.CountryName(cc, ruName));
        }

        if (target.StartsWith("COUNTRY_", StringComparison.Ordinal))
        {
            string cc = target["COUNTRY_".Length..];
            string ruName = countries.FirstOrDefault(c => string.Equals(c.CountryCode, cc, StringComparison.OrdinalIgnoreCase))?.CountryNameRu ?? cc;
            return AppLocalization.F("routing.target.countryAuto", AppLocalization.CountryName(cc, ruName));
        }

        return target;
    }

    // A selector may reference another selector, e.g. tunnel -> MAIN-VPN -> country.
    public static string ResolveLiveSelector(string name, IReadOnlyDictionary<string, string>? selectors)
    {
        if (selectors == null) return name;
        for (int i = 0; i < 8 && selectors.TryGetValue(name, out string? target); i++)
        {
            if (string.IsNullOrWhiteSpace(target) || target == name) break;
            name = target;
        }

        return name;
    }

    public static string ResolveLiveSelector(string name, Dictionary<string, MihomoProxyInfo>? selectors)
    {
        if (selectors == null) return name;
        for (int i = 0; i < 8 && selectors.TryGetValue(name, out MihomoProxyInfo? group); i++)
        {
            if (string.IsNullOrWhiteSpace(group.Now) || group.Now == name) break;
            name = group.Now;
        }

        return name;
    }

    public static async Task<string?> ResolveCurrentGroupLeafNodeAsync(
        MihomoApiClient api,
        string groupName,
        CancellationToken ct)
    {
        try
        {
            Dictionary<string, string> selectors = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
            string current = groupName;
            HashSet<string> visited = new(StringComparer.Ordinal);

            for (int depth = 0; depth < 6; depth++)
            {
                if (!visited.Add(current))
                {
                    break;
                }

                if (!selectors.TryGetValue(current, out string? next) || string.IsNullOrWhiteSpace(next))
                {
                    return current is "DIRECT" or "REJECT" ||
                           string.Equals(current, groupName, StringComparison.Ordinal) ||
                           current.StartsWith("TUNNEL_", StringComparison.Ordinal)
                        ? null
                        : current;
                }

                current = next;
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

    public static bool IsPreferredHotspotInterfaceUp(AppConfig config, IReadOnlyList<AdapterCandidate> adapters)
    {
        if (string.IsNullOrWhiteSpace(config.PreferredHotspotInterface) || adapters.Count == 0)
        {
            return true;
        }

        AdapterCandidate? match = adapters.FirstOrDefault(a =>
            string.Equals(a.Name, config.PreferredHotspotInterface, StringComparison.OrdinalIgnoreCase));
        return match is not null && match.IsUp && match.HasInternetAccess;
    }

    public bool NeedsFullReloadForMainSelection(
        AppConfig config,
        GeneratedMihomoConfig generated,
        bool coreStartedWithVpnDns)
    {
        // Switching only MAIN-VPN would leave independent provider routes active when turning VPN off.
        return config.MainVpnEnabled != coreStartedWithVpnDns ||
               ((config.ProviderRulesEnabled || config.AdBlockEnabled || config.RuDirectEnabled) &&
                _mainBlocked != (generated.ActiveMainNode == "REJECT"));
    }

    public SaveTunnelMutation ApplySaveTunnel(
        AppConfig config,
        TunnelRule rule,
        Func<string?, string?> resolveServerKey)
    {
        if (!Enum.IsDefined(rule.RouteMode)) throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
        if (!RecoveryPolicy.Valid(rule.Recovery)) throw new ArgumentException(AppLocalization.T("recovery.invalid"));
        TunnelRule copy = rule.Clone();
        if (copy.RouteMode is TunnelRouteMode.CountryAuto or TunnelRouteMode.MoscowAuto)
            copy.Recovery = copy.Recovery.BindCountry(config.Profiles);
        if (copy.RouteMode == TunnelRouteMode.PinnedServer)
        {
            copy.TargetKey = resolveServerKey(copy.TargetKey) ?? "";
            if (UserChains.IsChain(copy.TargetKey)) copy.KillSwitch = copy.AlwaysOn = true;
        }

        if (string.IsNullOrWhiteSpace(copy.Id))
        {
            copy.Id = $"custom_{Guid.NewGuid():N}"[..15];
        }
        else
        {
            copy.Id = copy.Id.Trim();
            if (!CoreConfigSchema.IsValidTunnelId(copy.Id))
            {
                throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
            }
        }

        copy.Processes = ValidateAndNormalizeRouteEntries(
            copy.Processes,
            MihomoConfigGenerator.NormalizeProcessName,
            "routing.invalidProcessEntry");
        copy.ProcessPaths = ValidateAndNormalizeRouteEntries(
            copy.ProcessPaths, CoreConfigSchema.NormalizeProcessPath, "routing.invalidProcessEntry");
        copy.Domains = ValidateAndNormalizeRouteEntries(
            copy.Domains,
            MihomoConfigGenerator.NormalizeDomain,
            "routing.invalidDomainEntry");
        copy.IpCidrs = ValidateAndNormalizeRouteEntries(
            copy.IpCidrs,
            MihomoConfigGenerator.NormalizeIpCidr,
            "routing.invalidIpCidrEntry");

        int idx = config.Tunnels.FindIndex(t => string.Equals(t.Id, copy.Id, StringComparison.OrdinalIgnoreCase));
        TunnelRule? previousRule = idx >= 0 ? config.Tunnels[idx].Clone() : null;
        if (previousRule != null && copy.RouteMode == previousRule.RouteMode && copy.TargetKey == previousRule.TargetKey &&
            copy.Recovery.SameRules(previousRule.Recovery))
            copy.Recovery = previousRule.Recovery.Copy();
        TunnelRuntimeStatus? previousStatus = CloneRawTunnelStatus(copy.Id);

        if (idx >= 0)
        {
            copy.Id = config.Tunnels[idx].Id;
            copy.IsBuiltInPreset = config.Tunnels[idx].IsBuiltInPreset;
            config.Tunnels[idx] = copy;
            if (previousRule is not null && HasOnlyVisualFavoriteChanged(previousRule, copy))
            {
                return new SaveTunnelMutation(copy, previousRule, previousStatus, VisualFavoriteOnly: true);
            }
        }
        else
        {
            copy.IsBuiltInPreset = false;
            config.Tunnels.Add(copy);
        }

        return new SaveTunnelMutation(copy, previousRule, previousStatus, VisualFavoriteOnly: false);
    }

    public static bool ApplySetTunnelFavorite(AppConfig config, string id, bool isFavorite)
    {
        TunnelRule? existing = config.Tunnels.FirstOrDefault(
            t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));
        if (existing is null || existing.IsFavorite == isFavorite)
        {
            return false;
        }

        // Visual card pin only: preserve config.Tunnels rule priority and never hot-reload or drop connections.
        existing.IsFavorite = isFavorite;
        return true;
    }

    public static void ApplySetFavoriteServers(
        AppConfig config,
        IReadOnlyList<string> serverNames,
        Func<string?, string?> resolveServerKey)
    {
        List<string> cleaned = [];
        HashSet<string> seen = new(StringComparer.Ordinal);
        foreach (string raw in serverNames)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string trimmed = resolveServerKey(raw.Trim())!;
            if (seen.Add(trimmed))
            {
                cleaned.Add(trimmed);
            }
        }

        config.FavoriteServers = cleaned;
    }

    public static bool ApplyReorderTunnels(AppConfig config, IReadOnlyList<string> orderedTunnelIds)
    {
        if (config.Tunnels.Count <= 1)
        {
            return false;
        }

        if (orderedTunnelIds.Count != config.Tunnels.Count ||
            !config.Tunnels.Select(t => t.Id).ToHashSet(StringComparer.Ordinal).SetEquals(orderedTunnelIds))
            throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
        var byId = config.Tunnels.ToDictionary(t => t.Id);
        config.Tunnels = [.. orderedTunnelIds.Select(id => byId[id])];
        return true;
    }

    public DeleteTunnelMutation ApplyDeleteTunnel(AppConfig config, string id)
    {
        TunnelRule? existing = config.Tunnels.FirstOrDefault(
            t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return new DeleteTunnelMutation(null, null);
        }

        TunnelRule previousRule = existing.Clone();
        TunnelRuntimeStatus? previousStatus = CloneRawTunnelStatus(previousRule.Id);
        config.Tunnels.Remove(existing);
        return new DeleteTunnelMutation(previousRule, previousStatus);
    }

    public RadarReassignMutation ApplyReassignRadarItem(
        AppConfig config,
        string processName,
        string host,
        string targetTunnelId,
        TunnelRouteMode? routeMode,
        string? targetKey,
        string? newTunnelName,
        string? processPath = null,
        bool exactDomains = false,
        string? profileId = null)
    {
        string path = CoreConfigSchema.NormalizeProcessPath(processPath);
        if (!string.IsNullOrEmpty(processPath))
        {
            if (path.Length == 0) throw new ArgumentException(AppLocalization.T("routing.invalidProcessEntry"));
            processName = "";
            host = "";
        }
        string normProc = MihomoConfigGenerator.NormalizeProcessName(processName);
        string normHost = MihomoConfigGenerator.NormalizeDomain(host);
        bool hostIsIp = IPAddress.TryParse(host?.Trim(), out _);
        string? normalizedCidr = hostIsIp ? MihomoConfigGenerator.NormalizeIpCidr(host!) : null;
        string effectiveHost = hostIsIp ? host!.Trim() : normHost;
        bool shouldAddProc = !string.IsNullOrWhiteSpace(normProc) &&
                             (string.IsNullOrWhiteSpace(effectiveHost) || !BrowserProcesses.Contains(normProc));

        TunnelRule? target = config.Tunnels.FirstOrDefault(
            t => string.Equals(t.Id, targetTunnelId, StringComparison.OrdinalIgnoreCase));
        TunnelRule? previousRule = target?.Clone();
        TunnelRuntimeStatus? previousStatus = target is not null ? CloneRawTunnelStatus(target.Id) : null;

        if (target is null)
        {
            string id = string.IsNullOrWhiteSpace(targetTunnelId) || targetTunnelId == "__new__"
                ? $"custom_{Guid.NewGuid():N}"[..15]
                : targetTunnelId.Trim();
            string fallbackName = !string.IsNullOrWhiteSpace(newTunnelName)
                ? newTunnelName.Trim()
                : path.Length > 0 ? Path.GetFileName(path) : normProc.Length > 0 ? normProc : effectiveHost;

            target = new TunnelRule
            {
                Id = id,
                Name = fallbackName,
                Icon = effectiveHost.Length > 0 ? "globe" : normProc.Equals("discord.exe", StringComparison.OrdinalIgnoreCase) ? "message" : "shield",
                Enabled = true,
                AlwaysOn = true,
                ExactDomains = exactDomains,
                RouteMode = routeMode ?? TunnelRouteMode.MainVpn,
                TargetKey = targetKey ?? string.Empty
            };
            config.Tunnels.Add(target);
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

        if (profileId != null)
        {
            if (target.RouteMode != TunnelRouteMode.CountryAuto || previousRule != null ||
                !Guid.TryParseExact(profileId, "N", out _) ||
                config.Profiles?.Any(p => p.Id == profileId && p.Enabled && !p.AccessWithdrawn) != true)
                throw new ArgumentException(AppLocalization.T("recovery.invalid"));
            target.Recovery = new RecoveryPolicy { ProfileIds = [profileId] };
        }
        else if (target.RouteMode is TunnelRouteMode.CountryAuto or TunnelRouteMode.MoscowAuto)
            target.Recovery = target.Recovery.BindCountry(config.Profiles);
        if (target.RouteMode == TunnelRouteMode.PinnedServer && UserChains.IsChain(target.TargetKey))
            target.AlwaysOn = target.KillSwitch = true;

        foreach (TunnelRule other in config.Tunnels)
        {
            // Moving traffic from a monitor must not dismantle a saved prohibition.
            if (other.RouteMode == TunnelRouteMode.Block && target.RouteMode != TunnelRouteMode.Block) continue;
            if (string.Equals(other.Id, target.Id, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (path.Length > 0)
                other.ProcessPaths.RemoveAll(p => string.Equals(p, path, StringComparison.OrdinalIgnoreCase));
            if (hostIsIp && !string.IsNullOrWhiteSpace(normalizedCidr))
            {
                other.IpCidrs.RemoveAll(c =>
                    string.Equals(MihomoConfigGenerator.NormalizeIpCidr(c), normalizedCidr, StringComparison.OrdinalIgnoreCase));
            }
            else if (!string.IsNullOrWhiteSpace(normHost) && target.ExactDomains == other.ExactDomains)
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

        if (path.Length > 0 && !target.ProcessPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
            target.ProcessPaths.Add(path);
        if (path.Length == 0 && !shouldAddProc && string.IsNullOrEmpty(effectiveHost))
            throw new ArgumentException(AppLocalization.T("routing.invalidDomainEntry"));
        if (!CoreConfigSchema.IsValidTunnelId(target.Id) || !Enum.IsDefined(target.RouteMode))
            throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
        return new RadarReassignMutation(
            target,
            previousRule,
            previousStatus,
            shouldAddProc ? normProc : string.Empty,
            effectiveHost);
    }

    public static bool ApplyHotspotLte(
        AppConfig config,
        IReadOnlyList<AdapterCandidate> adapters,
        bool enabled,
        string? interfaceName)
    {
        bool wasEnabled = config.HotspotLteMode;
        config.HotspotLteMode = enabled;
        if (interfaceName is not null)
        {
            config.PreferredHotspotInterface = string.IsNullOrWhiteSpace(interfaceName)
                ? null
                : interfaceName.Trim();
        }

        if (enabled)
        {
            AdapterCandidate? chosen = string.IsNullOrWhiteSpace(config.PreferredHotspotInterface)
                ? null
                : adapters.FirstOrDefault(a =>
                    string.Equals(a.Name, config.PreferredHotspotInterface, StringComparison.OrdinalIgnoreCase));

            if (chosen is null || !chosen.IsUp || !chosen.HasInternetAccess)
            {
                AdapterCandidate? wifi = adapters.FirstOrDefault(a => a.Type == "Wi-Fi" && a.IsUp && a.HasInternetAccess)
                    ?? adapters.FirstOrDefault(a => a.Type == "Wi-Fi" && a.IsUp);
                if (wifi is not null)
                {
                    config.PreferredHotspotInterface = wifi.Name;
                }
            }
        }

        return wasEnabled || enabled;
    }

    public static DnsSettingsMutation PrepareDnsSettingsChange(
        AppConfig config,
        string? dnsPreset,
        IReadOnlyList<string>? customServers,
        string? regionalDnsPreset)
    {
        string prevPreset = DnsSettings.NormalizePresetId(config.DnsPreset);
        List<string> prevCustom = [.. config.CustomDnsServers];
        string prevRegional = PresetCatalog.Dns.NormalizeRegionalPresetId(config.RegionalDnsPreset);

        string nextPreset = prevPreset;
        if (!string.IsNullOrWhiteSpace(dnsPreset))
        {
            if (!DnsSettings.IsValidPresetId(dnsPreset))
            {
                throw new InvalidOperationException(AppLocalization.T("routing.unknownDnsPreset"));
            }

            nextPreset = DnsSettings.NormalizePresetId(dnsPreset);
        }

        List<string> nextCustom = [.. prevCustom];
        if (customServers is not null)
        {
            if (!DnsSettings.TryNormalizeCustomServerList(customServers, out List<string> parsedCustom, out string? customError))
            {
                throw new InvalidOperationException(customError ?? AppLocalization.T("routing.invalidDnsServer"));
            }

            nextCustom = parsedCustom;
        }

        if (string.Equals(nextPreset, DnsPresetsCatalog.CustomProfileId, StringComparison.OrdinalIgnoreCase) &&
            nextCustom.Count == 0)
        {
            throw new InvalidOperationException(AppLocalization.T("routing.emptyCustomDns"));
        }

        string nextRegional = prevRegional;
        if (!string.IsNullOrWhiteSpace(regionalDnsPreset))
        {
            if (!PresetCatalog.Dns.TryGetRegionalPreset(regionalDnsPreset, out RegionalDnsPreset matchedRegional))
            {
                throw new InvalidOperationException(AppLocalization.T("routing.unknownRegionalDns"));
            }

            nextRegional = matchedRegional.Id;
        }

        bool changed = !string.Equals(prevPreset, nextPreset, StringComparison.Ordinal) ||
                       !string.Equals(prevRegional, nextRegional, StringComparison.Ordinal) ||
                       !prevCustom.SequenceEqual(nextCustom, StringComparer.Ordinal);

        return new DnsSettingsMutation(
            changed,
            prevPreset,
            prevCustom,
            prevRegional,
            nextPreset,
            nextCustom,
            nextRegional);
    }

    public static AntiDpiSettingsMutation PrepareAntiDpiSettingsChange(
        AppConfig config,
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
        bool? smuxOnlyTcp = null)
    {
        bool prevFrag = config.TlsFragmentEnabled;
        string prevFragPreset = AntiDpiSettings.NormalizeTlsFragmentPreset(config.TlsFragmentPreset);
        string prevFragLen = config.TlsFragmentLength;
        string prevFragInt = config.TlsFragmentInterval;
        bool prevEch = config.EchEnabled;
        string prevEchQuery = config.EchQueryServerName;
        string prevEchConfig = config.EchConfig;
        bool prevSmux = config.SmuxEnabled;
        string prevSmuxProto = AntiDpiSettings.NormalizeSmuxProtocol(config.SmuxProtocol);
        int prevSmuxMax = AntiDpiSettings.NormalizeSmuxMaxConnections(config.SmuxMaxConnections);
        bool prevSmuxPad = config.SmuxPadding;
        bool prevSmuxOnlyTcp = config.SmuxOnlyTcp;

        bool nextFrag = tlsFragmentEnabled ?? prevFrag;
        string nextFragPreset = prevFragPreset;
        if (!string.IsNullOrWhiteSpace(tlsFragmentPreset))
        {
            if (!AntiDpiSettings.IsValidTlsFragmentPreset(tlsFragmentPreset))
            {
                throw new InvalidOperationException(AppLocalization.T("routing.unknownTlsPreset"));
            }

            nextFragPreset = AntiDpiSettings.NormalizeTlsFragmentPreset(tlsFragmentPreset);
        }

        string nextFragLen = prevFragLen;
        if (tlsFragmentLength is not null)
        {
            if (!AntiDpiSettings.TryNormalizeRange(
                    tlsFragmentLength,
                    AntiDpiSettings.MinFragmentLength,
                    AntiDpiSettings.MaxFragmentLength,
                    out string normLen,
                    out string? lenErr))
            {
                throw new InvalidOperationException(lenErr ?? AppLocalization.T("routing.invalidTlsLength"));
            }

            nextFragLen = normLen;
        }
        else if (nextFragPreset != AntiDpiSettings.FragmentPresetCustom && tlsFragmentPreset is not null)
        {
            (nextFragLen, _) = AntiDpiSettings.GetPresetFragmentRanges(nextFragPreset);
        }

        string nextFragInt = prevFragInt;
        if (tlsFragmentInterval is not null)
        {
            if (!AntiDpiSettings.TryNormalizeRange(
                    tlsFragmentInterval,
                    AntiDpiSettings.MinFragmentIntervalMs,
                    AntiDpiSettings.MaxFragmentIntervalMs,
                    out string normInt,
                    out string? intErr))
            {
                throw new InvalidOperationException(intErr ?? AppLocalization.T("routing.invalidTlsInterval"));
            }

            nextFragInt = normInt;
        }
        else if (nextFragPreset != AntiDpiSettings.FragmentPresetCustom && tlsFragmentPreset is not null)
        {
            (_, nextFragInt) = AntiDpiSettings.GetPresetFragmentRanges(nextFragPreset);
        }

        bool nextEch = echEnabled ?? prevEch;
        string nextEchQuery = prevEchQuery;
        if (echQueryServerName is not null)
        {
            if (!AntiDpiSettings.TryNormalizeEchQueryServerName(echQueryServerName, out string normQuery, out string? qErr))
            {
                throw new InvalidOperationException(qErr ?? AppLocalization.T("routing.invalidEchDomain"));
            }

            nextEchQuery = normQuery;
        }

        string nextEchConfig = prevEchConfig;
        if (echConfig is not null)
        {
            if (!AntiDpiSettings.TryNormalizeEchConfig(echConfig, out string normCfg, out string? cfgErr))
            {
                throw new InvalidOperationException(cfgErr ?? AppLocalization.T("routing.invalidEchConfig"));
            }

            nextEchConfig = normCfg;
        }

        bool nextSmux = smuxEnabled ?? prevSmux;
        string nextSmuxProto = prevSmuxProto;
        if (!string.IsNullOrWhiteSpace(smuxProtocol))
        {
            if (!AntiDpiSettings.IsValidSmuxProtocol(smuxProtocol))
            {
                throw new InvalidOperationException(AppLocalization.T("routing.unknownSmuxProtocol"));
            }

            nextSmuxProto = AntiDpiSettings.NormalizeSmuxProtocol(smuxProtocol);
        }

        int nextSmuxMax = smuxMaxConnections.HasValue
            ? AntiDpiSettings.NormalizeSmuxMaxConnections(smuxMaxConnections.Value)
            : prevSmuxMax;
        bool nextSmuxPad = smuxPadding ?? prevSmuxPad;
        bool nextSmuxOnlyTcp = smuxOnlyTcp ?? prevSmuxOnlyTcp;

        bool changed =
            prevFrag != nextFrag ||
            !string.Equals(prevFragPreset, nextFragPreset, StringComparison.Ordinal) ||
            !string.Equals(prevFragLen, nextFragLen, StringComparison.Ordinal) ||
            !string.Equals(prevFragInt, nextFragInt, StringComparison.Ordinal) ||
            prevEch != nextEch ||
            !string.Equals(prevEchQuery, nextEchQuery, StringComparison.Ordinal) ||
            !string.Equals(prevEchConfig, nextEchConfig, StringComparison.Ordinal) ||
            prevSmux != nextSmux ||
            !string.Equals(prevSmuxProto, nextSmuxProto, StringComparison.Ordinal) ||
            prevSmuxMax != nextSmuxMax ||
            prevSmuxPad != nextSmuxPad ||
            prevSmuxOnlyTcp != nextSmuxOnlyTcp;

        return new AntiDpiSettingsMutation(
            changed,
            prevFrag, prevFragPreset, prevFragLen, prevFragInt,
            prevEch, prevEchQuery, prevEchConfig,
            prevSmux, prevSmuxProto, prevSmuxMax, prevSmuxPad, prevSmuxOnlyTcp,
            nextFrag, nextFragPreset, nextFragLen, nextFragInt,
            nextEch, nextEchQuery, nextEchConfig,
            nextSmux, nextSmuxProto, nextSmuxMax, nextSmuxPad, nextSmuxOnlyTcp);
    }

    public static bool UsesPreviousSelection(List<string> chains, IReadOnlyDictionary<string, string> targets) =>
        chains.Any(group => targets.TryGetValue(group, out string? target) && !chains.Contains(target));

    public static bool ShouldCloseConnectionForTunnelChange(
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

    public static bool IsFaceitMoscowWhitelistConnection(MihomoConnectionItem conn, bool siteRouteChanged)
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
        return siteRouteChanged && !string.Equals(connProc, PresetCatalog.Faceit.GameProcessName, StringComparison.OrdinalIgnoreCase) &&
            (MihomoConfigGenerator.IsFaceitDomain(MihomoConfigGenerator.NormalizeDomain(conn.Metadata.Host)) ||
             MihomoConfigGenerator.IsFaceitDomain(MihomoConfigGenerator.NormalizeDomain(conn.Metadata.SniffHost)));
    }

    public static bool HasOnlyVisualFavoriteChanged(TunnelRule previous, TunnelRule updated) =>
        string.Equals(previous.Id, updated.Id, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(previous.Name, updated.Name, StringComparison.Ordinal) &&
        string.Equals(previous.Icon, updated.Icon, StringComparison.Ordinal) &&
        previous.Enabled == updated.Enabled &&
        previous.AlwaysOn == updated.AlwaysOn &&
        previous.KillSwitch == updated.KillSwitch &&
        previous.Recovery.SameRules(updated.Recovery) &&
        previous.RouteMode == updated.RouteMode &&
        string.Equals(previous.TargetKey, updated.TargetKey, StringComparison.Ordinal) &&
        previous.IsBuiltInPreset == updated.IsBuiltInPreset &&
        previous.IsHidden == updated.IsHidden &&
        previous.Processes.SequenceEqual(updated.Processes, StringComparer.OrdinalIgnoreCase) &&
        previous.ProcessPaths.SequenceEqual(updated.ProcessPaths, StringComparer.OrdinalIgnoreCase) &&
        previous.ExactDomains == updated.ExactDomains &&
        previous.Domains.SequenceEqual(updated.Domains, StringComparer.OrdinalIgnoreCase) &&
        previous.IpCidrs.SequenceEqual(updated.IpCidrs, StringComparer.OrdinalIgnoreCase);

    public static bool ConnectionMatchesSelectors(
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

    public static bool IsIpInCidr(IPAddress address, string cidr)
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

    public static string? GetSubscriptionHost(AppConfig config) =>
        config.LegacyPanelBypass && Uri.TryCreate(config.SubscriptionUrl, UriKind.Absolute, out Uri? subUri) &&
        !string.IsNullOrWhiteSpace(subUri.Host)
            ? subUri.Host
            : null;

    public async Task CloseTunnelConnectionsBestEffortAsync(
        MihomoApiClient? api,
        bool isRunning,
        AppConfig config,
        TunnelRule? previousRule,
        TunnelRuntimeStatus? previousStatus,
        TunnelRule? updatedRule,
        TunnelRuntimeStatus? updatedStatus,
        CancellationToken ct)
    {
        if (api is null || !isRunning)
        {
            return;
        }

        string? subHost = GetSubscriptionHost(config);
        await CloseMatchingConnectionsBestEffortAsync(
            api,
            conn => (!config.LegacyPanelBypass || !config.SubscriptionHosts.Contains(conn.Metadata.Host, StringComparer.OrdinalIgnoreCase)) &&
                    ShouldCloseConnectionForTunnelChange(conn, previousRule, previousStatus, updatedRule, updatedStatus, subHost),
            ct).ConfigureAwait(false);
    }

    public async Task CloseMainConnectionsBestEffortAsync(
        MihomoApiClient? api,
        bool isRunning,
        AppConfig config,
        IReadOnlyDictionary<string, string> targets,
        CancellationToken ct,
        IReadOnlySet<string>? modifiedNodes = null)
    {
        if (api is null || !isRunning)
        {
            return;
        }

        string? subHost = GetSubscriptionHost(config);
        await CloseMatchingConnectionsBestEffortAsync(
            api,
            conn =>
            {
                if (conn.Metadata.DestinationIP.StartsWith("127.", StringComparison.Ordinal))
                {
                    return false;
                }

                if (config.LegacyPanelBypass && config.SubscriptionHosts.Contains(conn.Metadata.Host, StringComparer.OrdinalIgnoreCase) ||
                    (!string.IsNullOrWhiteSpace(subHost) && string.Equals(conn.Metadata.Host, subHost, StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }

                if (modifiedNodes is { Count: > 0 } && conn.Chains.Any(modifiedNodes.Contains))
                {
                    return true;
                }

                return UsesPreviousSelection(conn.Chains, targets);
            },
            ct).ConfigureAwait(false);
    }

    public async Task CloseFaceitMoscowWhitelistConnectionsBestEffortAsync(
        MihomoApiClient? api,
        bool isRunning,
        bool siteRouteChanged,
        CancellationToken ct)
    {
        if (api is null || !isRunning)
        {
            return;
        }

        await CloseMatchingConnectionsBestEffortAsync(
            api,
            conn => IsFaceitMoscowWhitelistConnection(conn, siteRouteChanged),
            ct).ConfigureAwait(false);
    }

    public async Task CloseSmartGoogleAiConnectionsBestEffortAsync(
        MihomoApiClient? api,
        bool isRunning,
        bool includeMatchingSelectors,
        CancellationToken ct,
        string? keepNode = null)
    {
        if (api is null || !isRunning)
        {
            return;
        }

        await CloseMatchingConnectionsBestEffortAsync(
            api,
            conn =>
            {
                if (conn.Metadata.DestinationIP.StartsWith("127.", StringComparison.Ordinal) ||
                    conn.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup))
                {
                    return false;
                }

                bool belongsToSmartGroup = conn.Chains.Contains(
                    MihomoConfigGenerator.SmartGoogleAiGroupName,
                    StringComparer.Ordinal);
                if (belongsToSmartGroup && keepNode != null && conn.Chains.Contains(keepNode, StringComparer.Ordinal))
                    return false;
                bool matchesGoogleAiSelectors = includeMatchingSelectors &&
                    ConnectionMatchesSelectors(
                        conn,
                        MihomoConfigGenerator.SmartGoogleAiProcesses,
                        MihomoConfigGenerator.SmartGoogleAiDomains,
                        []);

                return belongsToSmartGroup || matchesGoogleAiSelectors;
            },
            ct).ConfigureAwait(false);
    }

    public async Task CloseRadarItemConnectionsBestEffortAsync(
        MihomoApiClient? api,
        bool isRunning,
        string normProc,
        string normHost,
        CancellationToken ct)
    {
        if (api is null || !isRunning)
        {
            return;
        }

        await CloseMatchingConnectionsBestEffortAsync(
            api,
            conn => MatchesRadarItemConnection(conn, normProc, normHost),
            ct).ConfigureAwait(false);
    }

    internal static bool MatchesRadarItemConnection(
        MihomoConnectionItem conn,
        string normProc,
        string normHost)
    {
        string connProc = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.Process);
        bool matchProc = !string.IsNullOrWhiteSpace(normProc) &&
                         string.Equals(connProc, normProc, StringComparison.OrdinalIgnoreCase);
        if (matchProc)
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(normHost))
        {
            return false;
        }

        string trimmedTarget = normHost.Trim();
        if (IPAddress.TryParse(trimmedTarget, out IPAddress? targetIp))
        {
            return (IPAddress.TryParse(conn.Metadata.DestinationIP, out IPAddress? destIp) && destIp.Equals(targetIp)) ||
                   (IPAddress.TryParse(conn.Metadata.Host, out IPAddress? hostIp) && hostIp.Equals(targetIp));
        }

        string targetDomain = MihomoConfigGenerator.NormalizeDomain(trimmedTarget);
        if (string.IsNullOrWhiteSpace(targetDomain))
        {
            return false;
        }

        string connDomain = MihomoConfigGenerator.NormalizeDomain(conn.Metadata.Host ?? string.Empty);
        if (string.IsNullOrWhiteSpace(connDomain))
        {
            return false;
        }

        return string.Equals(connDomain, targetDomain, StringComparison.OrdinalIgnoreCase) ||
               connDomain.EndsWith("." + targetDomain, StringComparison.OrdinalIgnoreCase);
    }

    private static async Task CloseMatchingConnectionsBestEffortAsync(
        MihomoApiClient api,
        Func<MihomoConnectionItem, bool> predicate,
        CancellationToken ct)
    {
        try
        {
            MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (MihomoConnectionItem conn in snap.Connections)
            {
                if (!predicate(conn))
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
            // Non-fatal cleanup of stale connections.
        }
    }

    private static bool ConnectionMatchesTunnel(MihomoConnectionItem conn, TunnelRule rule)
    {
        List<string> procs = NormalizeDistinct(rule.Processes, MihomoConfigGenerator.NormalizeProcessName);
        List<string> domains = NormalizeDistinct(rule.Domains, MihomoConfigGenerator.NormalizeDomain);
        List<string> cidrs = NormalizeDistinct(rule.IpCidrs, MihomoConfigGenerator.NormalizeIpCidr);
        return ConnectionMatchesSelectors(conn, procs, domains, cidrs);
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

    private static List<string> ValidateAndNormalizeRouteEntries(
        IEnumerable<string>? items,
        Func<string, string> normalizer,
        string errorLocalizationKey)
    {
        List<string> result = [];
        if (items is null)
        {
            return result;
        }

        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in items)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            string normalized = normalizer(raw);
            if (string.IsNullOrEmpty(normalized))
            {
                throw new ArgumentException(AppLocalization.T(errorLocalizationKey));
            }

            if (seen.Add(normalized))
            {
                result.Add(normalized);
            }
        }

        return result;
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
}
