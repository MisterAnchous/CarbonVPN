using System.Diagnostics;
using System.Net;
using System.Text;
using CarbonVPN.Core.Models;
using YamlDotNet.Serialization;

namespace CarbonVPN.Core.Services;

public sealed record GeneratedMihomoConfig(
    string Yaml,
    List<string> Warnings,
    string ActiveMainNode,
    Dictionary<string, TunnelRuntimeStatus> InitialTunnelStatuses,
    int EffectiveProbePort = 0,
    string? ActiveSmartGoogleAiNode = null,
    IReadOnlyList<int>? EffectiveProbePorts = null,
    IReadOnlyDictionary<string, string>? RawTunnelTargets = null,
    string? FaceitWeb = null,
    string? FaceitFar = null,
    bool HasMoscowServers = false,
    string ChromeUdpTarget = "MAIN-VPN")
{
    private string? ResolveRawTunnelTarget(string tunnelId)
    {
        if (RawTunnelTargets is not null && RawTunnelTargets.TryGetValue(tunnelId, out string? raw))
        {
            return raw;
        }

        return InitialTunnelStatuses.TryGetValue(tunnelId, out TunnelRuntimeStatus? status)
            ? status.EffectiveTarget
            : null;
    }

    internal Dictionary<string, string> MainSelectorTargets(IEnumerable<TunnelRule> tunnels)
    {
        Dictionary<string, string> targets = new(StringComparer.Ordinal)
        {
            ["MAIN-VPN"] = ActiveMainNode,
            [MihomoConfigGenerator.ChromeUdpGroup] = ChromeUdpTarget
        };
        foreach (TunnelRule tunnel in tunnels.Where(t => t.Enabled && !t.AlwaysOn))
        {
            if (ResolveRawTunnelTarget(tunnel.Id) is { } target)
            {
                targets[$"TUNNEL_{tunnel.Id}"] = target;
            }
        }
        return targets;
    }

    internal Dictionary<string, string> AllSelectorTargets(IEnumerable<TunnelRule> tunnels)
    {
        Dictionary<string, string> targets = new(StringComparer.Ordinal)
        {
            ["MAIN-VPN"] = ActiveMainNode,
            [MihomoConfigGenerator.ChromeUdpGroup] = ChromeUdpTarget
        };
        if (!string.IsNullOrWhiteSpace(ActiveSmartGoogleAiNode))
        {
            targets[MihomoConfigGenerator.SmartGoogleAiGroupName] = ActiveSmartGoogleAiNode;
        }
        foreach (TunnelRule tunnel in tunnels.Where(t => t.Enabled))
        {
            if (ResolveRawTunnelTarget(tunnel.Id) is { } target)
            {
                targets[$"TUNNEL_{tunnel.Id}"] = target;
            }
        }
        return targets;
    }
}

/// <summary>
/// Generates production (TUN) and isolated test (no-TUN) Mihomo YAML configurations
/// using redir-host DNS, country url-test groups, per-tunnel selectors, and kill-switch rules.
/// </summary>
public static class MihomoConfigGenerator
{
    internal const string ChromeUdpGroup = "CHROME-UDP-443";
    internal static string ChromeTarget(bool vpnEnabled, bool compatibility) =>
        vpnEnabled && compatibility ? "REJECT" : "MAIN-VPN";

    public const int DefaultProbePort = 17891;
    public const int DefaultProbeSlotCount = 4;
    public const string ProbeSelectGroupName = "PROBE-SELECT";
    public const string ProbeListenerName = "carbonvpn-probe-http";
    public const string SmartGoogleAiGroupName = "SMART_GOOGLE_AI";
    public const string FaceitServiceProcessName = "faceitservice.exe";
    public const string FaceitDomain = "faceit.com";
    public const string FaceitFarUdpGroupName = "FACEIT-FAR-UDP";
    public const string FaceitMoscowGroupName = "FACEIT-MOSCOW";
    public const string FaceitDirectTarget = "DIRECT";

    private static readonly HashSet<string> NativeUdpProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "hysteria2",
        "hy2",
        "tuic"
    };

    private static readonly HashSet<string> FaceitFarUdpPrimaryCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "AU", "NZ", "AR", "CL", "BR", "PE"
    };

    private static readonly HashSet<string> FaceitFarUdpFallbackCountries = new(StringComparer.OrdinalIgnoreCase)
    {
        "US", "CA", "SG", "JP"
    };

    public static readonly string[] FaceitMoscowWhitelistResetDomains =
    [
        "ping.faceit.com",
        "visp.gg"
    ];

    internal static bool IsFaceitDomain(string domain) =>
        domain.Equals(FaceitDomain, StringComparison.OrdinalIgnoreCase) ||
        domain.EndsWith("." + FaceitDomain, StringComparison.OrdinalIgnoreCase);

    public static string? NormalizeFaceitMoscowServer(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        return string.Equals(trimmed, FaceitDirectTarget, StringComparison.OrdinalIgnoreCase)
            ? FaceitDirectTarget
            : trimmed;
    }

    public static string? NormalizeFaceitFarServer(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return raw.Trim();
    }

    public static List<string> SelectFaceitFarUdpNodeNames(IEnumerable<ServerNode> nodes)
    {
        List<ServerNode> udpNodes =
        [
            .. nodes.Where(n =>
                !string.IsNullOrWhiteSpace(n.Name) &&
                NativeUdpProtocols.Contains(n.Protocol))
        ];

        List<string> primary =
        [
            .. udpNodes
                .Where(n => FaceitFarUdpPrimaryCountries.Contains(n.CountryCode))
                .Select(n => n.Name)
                .Distinct(StringComparer.Ordinal)
        ];
        if (primary.Count > 0)
        {
            return primary;
        }

        return
        [
            .. udpNodes
                .Where(n => FaceitFarUdpFallbackCountries.Contains(n.CountryCode))
                .Select(n => n.Name)
                .Distinct(StringComparer.Ordinal)
        ];
    }

    public static string[] BuildFaceitMoscowWhitelistRules(string moscowTarget, string farTarget) =>
    [
        "AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015),(IP-CIDR,92.38.138.0/24,no-resolve)),DIRECT",
        "AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015),(IP-CIDR,170.168.20.0/24,no-resolve)),DIRECT",
        "AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015),(IP-CIDR,140.174.177.0/24,no-resolve)),DIRECT",
        $"AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015)),{farTarget}",
        $"DOMAIN-SUFFIX,moscow.eu.ping.faceit.com,{moscowTarget}",
        $"DOMAIN-SUFFIX,ping.faceit.com,{farTarget}",
        // Keep the site and API below the more specific regional probe rules.
        $"DOMAIN-SUFFIX,{FaceitDomain},{moscowTarget}",
        "DOMAIN-SUFFIX,visp.gg,DIRECT"
    ];

    public static string GetProbeSelectGroupName(int slotIndex) =>
        slotIndex <= 0 ? ProbeSelectGroupName : $"{ProbeSelectGroupName}-{slotIndex}";

    public static string GetProbeListenerName(int slotIndex) =>
        slotIndex <= 0 ? ProbeListenerName : $"{ProbeListenerName}-{slotIndex}";

    public static bool IsProbeSelectGroup(string? groupName) =>
        !string.IsNullOrWhiteSpace(groupName) &&
        (string.Equals(groupName, ProbeSelectGroupName, StringComparison.Ordinal) ||
         groupName.StartsWith(ProbeSelectGroupName + "-", StringComparison.Ordinal));

    public static readonly string[] SmartGoogleAiProcesses =
    [
        "Antigravity.exe",
        "language_server.exe",
        "language_server_windows_x64.exe",
        "Gemini.exe",
        "GeminiAppLauncher.exe",
        "GeminiConnector.exe"
    ];

    public static readonly string[] SmartGoogleAiDomains =
    [
        "gemini.google.com",
        "aistudio.google.com",
        "notebooklm.google.com",
        "labs.google",
        "google.com",
        "google.ru",
        "ogs.google.com",
        "accounts.google.com",
        "generativelanguage.googleapis.com",
        "proactivebackend-pa.googleapis.com",
        "alkalimining-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "gemini.gstatic.com",
        "antigravity.google",
        "antigravity-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "autopush-cloudcode-pa.googleapis.com",
        "oauth2.googleapis.com",
        "gstatic.com",
        "googleapis.com"
    ];

    private static readonly ISerializer YamlSerializer = new SerializerBuilder()
        .ConfigureDefaultValuesHandling(DefaultValuesHandling.Preserve)
        .Build();

    public static GeneratedMihomoConfig Generate(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        bool enableTun = true,
        int? overrideMixedPort = null,
        int? overrideApiPort = null,
        string? overrideInterfaceName = null,
        bool preferredInterfaceIsUp = true,
        int? overrideProbePort = null,
        IReadOnlyList<int>? overrideProbePorts = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(nodes);

        int effectiveMixedPort = overrideMixedPort ?? config.MixedPort;
        int effectiveApiPort = overrideApiPort ?? config.ApiPort;
        List<int> effectiveProbePorts = ResolveEffectiveProbePorts(
            config.ProbePort,
            overrideProbePort,
            overrideProbePorts,
            effectiveMixedPort,
            effectiveApiPort);
        int effectiveProbePort = effectiveProbePorts.Count > 0 ? effectiveProbePorts[0] : 0;

        List<string> warnings = [];
        Dictionary<string, TunnelRuntimeStatus> tunnelStatuses = new(StringComparer.Ordinal);
        Dictionary<string, ServerNode> nodesByName = nodes.ToDictionary(n => n.Name, StringComparer.Ordinal);

        // 1. Country proxy groups
        List<Dictionary<string, object?>> proxyGroups = [];
        HashSet<string> countryGroupNames = new(StringComparer.Ordinal);
        HashSet<string> countryLteGroupNames = new(StringComparer.Ordinal);

        List<CountrySummary> countries = NodeCatalog.BuildCountries(nodes);
        foreach (CountrySummary country in countries)
        {
            string cc = country.CountryCode.ToUpperInvariant();
            List<ServerNode> countryNodes = [.. nodes.Where(n => string.Equals(n.CountryCode, cc, StringComparison.OrdinalIgnoreCase))];
            List<string> nonLteNames = [.. countryNodes.Where(n => !n.IsLte).Select(n => n.Name)];
            List<string> lteNames = [.. countryNodes.Where(n => n.IsLte).Select(n => n.Name)];

            List<string> primaryNames = nonLteNames.Count > 0 ? nonLteNames : lteNames;
            if (primaryNames.Count > 0)
            {
                string groupName = $"COUNTRY_{cc}";
                countryGroupNames.Add(groupName);
                proxyGroups.Add(BuildUrlTestGroup(groupName, primaryNames));
            }

            if (lteNames.Count > 0)
            {
                string lteGroupName = $"COUNTRY_LTE_{cc}";
                countryLteGroupNames.Add(lteGroupName);
                proxyGroups.Add(BuildUrlTestGroup(lteGroupName, lteNames));
            }
        }

        // 2. Moscow Auto group
        List<ServerNode> cleanMoscowNodes = NodeCatalog.GetCleanMoscowNodes(nodes, config.HotspotLteMode);
        List<string> cleanMoscowNames = [.. cleanMoscowNodes.Select(n => n.Name)];
        if (cleanMoscowNames.Count > 0)
        {
            proxyGroups.Add(BuildUrlTestGroup("MOSCOW-AUTO", cleanMoscowNames));
        }
        else
        {
            proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = "MOSCOW-AUTO",
                ["type"] = "select",
                ["proxies"] = new List<string> { "REJECT" }
            });
        }

        // 2b. Service FACEIT groups (only emitted while FACEIT routing is enabled)
        static string MissingLabel(string id) =>
            id.StartsWith("cvpn-", StringComparison.Ordinal) ? "" : $" «{id}»";
        string faceitMoscowTarget = FaceitDirectTarget;
        string faceitFarTarget = "REJECT";
        if (config.FaceitMoscowWhitelistEnabled)
        {
            string? configuredMoscow = NormalizeFaceitMoscowServer(config.FaceitMoscowServer);
            if (string.Equals(configuredMoscow, FaceitDirectTarget, StringComparison.Ordinal))
            {
                faceitMoscowTarget = FaceitDirectTarget;
            }
            else if (!string.IsNullOrWhiteSpace(configuredMoscow) &&
                     nodesByName.TryGetValue(configuredMoscow, out ServerNode? pinnedMoscowNode))
            {
                proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = FaceitMoscowGroupName,
                    ["type"] = "select",
                    ["proxies"] = new List<string> { pinnedMoscowNode.Name }
                });
                faceitMoscowTarget = FaceitMoscowGroupName;
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(configuredMoscow))
                {
                    warnings.Add($"FACEIT · выбранный сервер для Москвы{MissingLabel(configuredMoscow)} недоступен. Включён автовыбор.");
                }

                faceitMoscowTarget = cleanMoscowNames.Count > 0 ? "MOSCOW-AUTO" : "REJECT";
            }

            string? configuredFar = NormalizeFaceitFarServer(config.FaceitFarServer);
            if (!string.IsNullOrWhiteSpace(configuredFar) &&
                nodesByName.TryGetValue(configuredFar, out ServerNode? pinnedFarNode))
            {
                proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = FaceitFarUdpGroupName,
                    ["type"] = "select",
                    ["proxies"] = new List<string> { pinnedFarNode.Name }
                });
                faceitFarTarget = FaceitFarUdpGroupName;
            }
            else
            {
                if (!string.IsNullOrWhiteSpace(configuredFar))
                {
                    warnings.Add($"FACEIT · выбранный дальний сервер{MissingLabel(configuredFar)} недоступен. Включён автовыбор.");
                }

                List<string> farUdpNames = SelectFaceitFarUdpNodeNames(nodes);
                if (farUdpNames.Count > 0)
                {
                    proxyGroups.Add(BuildUrlTestGroup(FaceitFarUdpGroupName, farUdpNames));
                    faceitFarTarget = FaceitFarUdpGroupName;
                }
                else
                {
                    faceitFarTarget = "REJECT";
                }
            }
        }

        // 3. MAIN-VPN selector
        string mainCc = string.IsNullOrWhiteSpace(config.MainCountryCode)
            ? "DE"
            : config.MainCountryCode.Trim().ToUpperInvariant();
        string mainNormalGroup = $"COUNTRY_{mainCc}";
        string mainLteGroup = $"COUNTRY_LTE_{mainCc}";

        static bool GamingProtocolChanged(ServerNode node) => node.IsGaming &&
            node.DisplayName.TrimEnd().EndsWith("Hysteria2", StringComparison.OrdinalIgnoreCase) &&
            node.Protocol is not ("hy2" or "hysteria2");
        string activeMainTarget;
        if (!config.MainVpnEnabled)
        {
            activeMainTarget = "DIRECT";
        }
        else if (string.Equals(config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase) &&
                 !string.IsNullOrWhiteSpace(config.MainPinnedServer))
        {
            if (nodesByName.TryGetValue(config.MainPinnedServer, out ServerNode? pinnedNode))
            {
                if (GamingProtocolChanged(pinnedNode))
                {
                    activeMainTarget = "REJECT";
                    warnings.Add("Протокол игрового сервера изменился. Выберите другой сервер.");
                }
                else if (config.HotspotLteMode && !pinnedNode.IsLte && countryLteGroupNames.Contains(mainLteGroup))
                {
                    activeMainTarget = mainLteGroup;
                    warnings.Add($"Режим LTE активен: выбранный узел '{pinnedNode.DisplayName}' не LTE, временно используется {mainLteGroup}.");
                }
                else
                {
                    activeMainTarget = pinnedNode.Name;
                }
            }
            else if (config.MainPinnedServer.StartsWith("cvpn-", StringComparison.Ordinal))
            {
                activeMainTarget = "REJECT";
                warnings.Add("Закреплённый сервер недоступен. Подключите его подписку или выберите другой сервер.");
            }
            else
            {
                warnings.Add($"Выбранный основной сервер отсутствует в подписке, переключено на авто-выбор {mainCc}.");
                activeMainTarget = ResolveCountryGroupOrReject(config.HotspotLteMode, mainLteGroup, mainNormalGroup, countryLteGroupNames, countryGroupNames);
            }
        }
        else
        {
            activeMainTarget = ResolveCountryGroupOrReject(config.HotspotLteMode, mainLteGroup, mainNormalGroup, countryLteGroupNames, countryGroupNames);
        }
        if (activeMainTarget == "REJECT" && !countryGroupNames.Contains(mainNormalGroup) && !countryLteGroupNames.Contains(mainLteGroup))
        {
            warnings.Add($"Для страны {mainCc} нет серверов в подписке. Основной трафик заблокирован.");
        }

        List<string> mainOptions = [];
        HashSet<string> mainSeen = new(StringComparer.Ordinal);
        void AddMainOption(string item)
        {
            if (!string.IsNullOrWhiteSpace(item) && mainSeen.Add(item))
            {
                mainOptions.Add(item);
            }
        }

        AddMainOption(activeMainTarget);
        AddMainOption("DIRECT");
        foreach (string g in countryGroupNames)
        {
            AddMainOption(g);
        }

        foreach (string g in countryLteGroupNames)
        {
            AddMainOption(g);
        }

        foreach (ServerNode n in nodes)
        {
            AddMainOption(n.Name);
        }

        proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["name"] = "MAIN-VPN",
            ["type"] = "select",
            ["proxies"] = mainOptions
        });

        // 3b. Hidden PROBE-SELECT* selectors for isolated parallel node probing (never affects MAIN-VPN or active tunnels)
        List<string> probeOptions =
        [
            .. nodes
                .Select(n => n.Name)
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Distinct(StringComparer.Ordinal)
        ];
        if (probeOptions.Count == 0)
        {
            probeOptions.Add("DIRECT");
        }

        int probeGroupCount = Math.Max(1, effectiveProbePorts.Count);
        for (int slot = 0; slot < probeGroupCount; slot++)
        {
            proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = GetProbeSelectGroupName(slot),
                ["type"] = "select",
                ["hidden"] = true,
                ["proxies"] = new List<string>(probeOptions)
            });
        }

        // 3c. Built-in standalone SMART_GOOGLE_AI select group (only emitted while Smart Calibration is enabled)
        string? activeSmartGoogleAiNode = null;
        bool smartGoogleAiHasValidNode = false;
        if (config.GeminiCalibrationEnabled)
        {
            List<string> smartProxies = [];
            if (!string.IsNullOrWhiteSpace(config.GeminiCalibrationActiveNode) &&
                nodesByName.TryGetValue(config.GeminiCalibrationActiveNode, out ServerNode? smartNode))
            {
                smartProxies.Add(smartNode.Name);
                activeSmartGoogleAiNode = smartNode.Name;
                smartGoogleAiHasValidNode = true;
            }
            else
            {
                // Keep traffic protected by Kill-Switch until calibration picks a clean node.
                smartProxies.Add("REJECT");
                activeSmartGoogleAiNode = "REJECT";
            }

            foreach (ServerNode n in nodes)
            {
                if (!string.IsNullOrWhiteSpace(n.Name))
                {
                    smartProxies.Add(n.Name);
                }
            }

            smartProxies = [.. smartProxies.Distinct(StringComparer.Ordinal)];
            proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = SmartGoogleAiGroupName,
                ["type"] = "select",
                ["proxies"] = smartProxies
            });
        }

        // 4. Active tunnels, rules, and DNS nameserver-policy
        List<TunnelRule> activeTunnels =
        [
            .. config.Tunnels.Where(t => t.Enabled)
        ];

        List<string> rules =
        [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
            "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve"
        ];
        if (config.FaceitMoscowWhitelistEnabled)
        {
            // Placed immediately after loopback/link-local rules and strictly above all user tunnels
            // (including PROCESS-NAME,faceitservice.exe and DOMAIN-SUFFIX,faceit.com).
            rules.AddRange(BuildFaceitMoscowWhitelistRules(faceitMoscowTarget, faceitFarTarget));
        }
        Dictionary<string, object?> nameserverPolicy = new(StringComparer.Ordinal)
        {
            ["+.ru"] = new List<string> { "system", "77.88.8.8" },
            ["+.xn--p1ai"] = new List<string> { "system", "77.88.8.8" },
            ["+.su"] = new List<string> { "system", "77.88.8.8" }
        };
        var hosts = new HashSet<string>(config.SubscriptionHosts, StringComparer.OrdinalIgnoreCase);
        if (Uri.TryCreate(config.SubscriptionUrl, UriKind.Absolute, out var subUri) && !string.IsNullOrWhiteSpace(subUri.Host))
            hosts.Add(subUri.IdnHost);
        foreach (var host in hosts)
        {
            rules.Add($"DOMAIN,{host},DIRECT");
            nameserverPolicy[host] = new List<string> { "system", "77.88.8.8" };
        }

        // Built-in SMART_GOOGLE_AI rules are placed ABOVE user tunnels so Google AI routing
        // works reliably without sync issues or manual tunnel configuration.
        if (config.GeminiCalibrationEnabled)
        {
            foreach (string proc in SmartGoogleAiProcesses)
            {
                rules.Add($"PROCESS-NAME,{proc},{SmartGoogleAiGroupName}");
            }

            foreach (string domain in SmartGoogleAiDomains)
            {
                rules.Add($"DOMAIN-SUFFIX,{domain},{SmartGoogleAiGroupName}");
            }

            // Kill-Switch REJECT fallbacks immediately after SMART_GOOGLE_AI rules.
            foreach (string proc in SmartGoogleAiProcesses)
            {
                rules.Add($"PROCESS-NAME,{proc},REJECT");
            }

            foreach (string domain in SmartGoogleAiDomains)
            {
                rules.Add($"DOMAIN-SUFFIX,{domain},REJECT");
            }
        }

        foreach (TunnelRule tunnel in activeTunnels)
        {
            string groupName = $"TUNNEL_{tunnel.Id}";
            List<string> tunnelProxies = [];
            bool isBlockedKillSwitch = false;
            string? tunnelWarning = null;
            bool routesThroughRussianTunnel = false;
            bool isVpnMode = tunnel.RouteMode is TunnelRouteMode.PinnedServer or TunnelRouteMode.CountryAuto or TunnelRouteMode.MoscowAuto or TunnelRouteMode.MainVpn;

            switch (tunnel.RouteMode)
            {
                case TunnelRouteMode.Direct:
                    tunnelProxies.Add("DIRECT");
                    break;

                case TunnelRouteMode.Block:
                    tunnelProxies.Add("REJECT");
                    isBlockedKillSwitch = true;
                    break;

                case TunnelRouteMode.MainVpn:
                    tunnelProxies.Add("MAIN-VPN");
                    break;

                case TunnelRouteMode.MoscowAuto:
                    routesThroughRussianTunnel = true;
                    if (cleanMoscowNames.Count > 0)
                    {
                        tunnelProxies.Add("MOSCOW-AUTO");
                        foreach (string mName in cleanMoscowNames)
                        {
                            tunnelProxies.Add(mName);
                        }
                    }
                    else
                    {
                        tunnelProxies.Add("REJECT");
                        isBlockedKillSwitch = true;
                        // This condition has a dedicated per-rule status, including when the core is off.
                        tunnelWarning = "В подписке нет серверов Москвы. Выберите другой маршрут.";
                    }
                    break;

                case TunnelRouteMode.PinnedServer:
                    if (!string.IsNullOrWhiteSpace(tunnel.TargetKey) &&
                        nodesByName.TryGetValue(tunnel.TargetKey, out ServerNode? pinnedNode))
                    {
                        if (GamingProtocolChanged(pinnedNode))
                        {
                            tunnelProxies.Add("REJECT");
                            isBlockedKillSwitch = true;
                            tunnelWarning = $"В туннеле «{tunnel.Name}» изменился протокол игрового сервера. Трафик заблокирован.";
                            warnings.Add(tunnelWarning);
                            break;
                        }
                        tunnelProxies.Add(pinnedNode.Name);
                        routesThroughRussianTunnel = string.Equals(pinnedNode.CountryCode, "RU", StringComparison.OrdinalIgnoreCase);
                    }
                    else if (tunnel.KillSwitch)
                    {
                        tunnelProxies.Add("REJECT");
                        isBlockedKillSwitch = true;
                        tunnelWarning = $"Туннель '{tunnel.Name}': закреплённый сервер отсутствует в подписке. Kill-Switch заблокировал трафик (REJECT).";
                        warnings.Add(tunnelWarning);
                    }
                    else
                    {
                        string fallback = ResolveCountryGroupOrReject(config.HotspotLteMode, mainLteGroup, mainNormalGroup, countryLteGroupNames, countryGroupNames);
                        tunnelProxies.Add(fallback);
                        isBlockedKillSwitch = fallback == "REJECT";
                        tunnelWarning = $"Туннель '{tunnel.Name}': закреплённый сервер не найден в подписке, переключено на {fallback}.";
                        warnings.Add(tunnelWarning);
                    }
                    break;

                case TunnelRouteMode.CountryAuto:
                    string cc = string.IsNullOrWhiteSpace(tunnel.TargetKey)
                        ? mainCc
                        : tunnel.TargetKey.Trim().ToUpperInvariant();
                    routesThroughRussianTunnel = string.Equals(cc, "RU", StringComparison.OrdinalIgnoreCase);
                    string targetGroup = ResolveCountryGroupOrReject(
                        config.HotspotLteMode,
                        $"COUNTRY_LTE_{cc}",
                        $"COUNTRY_{cc}",
                        countryLteGroupNames,
                        countryGroupNames);
                    tunnelProxies.Add(targetGroup);
                    if (targetGroup == "REJECT")
                    {
                        isBlockedKillSwitch = true;
                        tunnelWarning = $"Туннель '{tunnel.Name}': для страны {cc} нет серверов. Трафик заблокирован.";
                        warnings.Add(tunnelWarning);
                    }
                    break;
            }

            if (!tunnel.AlwaysOn)
            {
                if (!config.MainVpnEnabled)
                {
                    tunnelProxies = ["DIRECT", .. tunnelProxies];
                    isBlockedKillSwitch = false;
                }
                else if (!tunnelProxies.Contains("DIRECT", StringComparer.Ordinal))
                {
                    tunnelProxies.Add("DIRECT");
                }
            }

            tunnelProxies = [.. tunnelProxies.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.Ordinal)];

            proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = groupName,
                ["type"] = "select",
                ["proxies"] = tunnelProxies
            });

            string effectiveTarget = tunnelProxies.FirstOrDefault() ?? "DIRECT";
            tunnelStatuses[tunnel.Id] = new TunnelRuntimeStatus
            {
                TunnelId = tunnel.Id,
                EffectiveTarget = effectiveTarget,
                IsBlockedKillSwitch = isBlockedKillSwitch,
                Warning = tunnelWarning
            };

            List<string> normalizedProcs = NormalizeDistinct(tunnel.Processes, NormalizeProcessName);
            List<string> normalizedDomains = NormalizeDistinct(tunnel.Domains, NormalizeDomain);
            List<string> normalizedCidrs = NormalizeDistinct(tunnel.IpCidrs, NormalizeIpCidr);

            foreach (string proc in normalizedProcs)
            {
                rules.Add($"PROCESS-NAME,{proc},{groupName}");
            }

            foreach (string domain in normalizedDomains)
            {
                rules.Add($"DOMAIN-SUFFIX,{domain},{groupName}");
            }

            foreach (string cidr in normalizedCidrs)
            {
                rules.Add($"IP-CIDR,{cidr},{groupName},no-resolve");
            }

            // Safety Kill-Switch fallback rules immediately after tunnel rules
            if (tunnel.KillSwitch &&
                (tunnel.AlwaysOn || config.MainVpnEnabled) &&
                tunnel.RouteMode is TunnelRouteMode.PinnedServer or TunnelRouteMode.CountryAuto or TunnelRouteMode.MoscowAuto)
            {
                foreach (string proc in normalizedProcs)
                {
                    rules.Add($"PROCESS-NAME,{proc},REJECT");
                }

                foreach (string domain in normalizedDomains)
                {
                    rules.Add($"DOMAIN-SUFFIX,{domain},REJECT");
                }

                foreach (string cidr in normalizedCidrs)
                {
                    rules.Add($"IP-CIDR,{cidr},REJECT,no-resolve");
                }
            }

            // DNS policy for tunnel domains
            if (normalizedDomains.Count > 0)
            {
                List<string>? dnsServers = null;
                if (tunnel.RouteMode == TunnelRouteMode.Direct ||
                    (tunnel.RouteMode == TunnelRouteMode.MainVpn && !config.MainVpnEnabled) ||
                    (!tunnel.AlwaysOn && !config.MainVpnEnabled))
                {
                    dnsServers = ["system", "77.88.8.8"];
                }
                else if (isVpnMode && !isBlockedKillSwitch && effectiveTarget is not "DIRECT" and not "REJECT")
                {
                    string policyGroup = tunnel.RouteMode == TunnelRouteMode.MainVpn ? "MAIN-VPN" : groupName;
                    dnsServers = routesThroughRussianTunnel
                        ? [$"https://1.1.1.1/dns-query#{policyGroup}", $"77.88.8.8#{policyGroup}"]
                        : [$"https://1.1.1.1/dns-query#{policyGroup}"];
                }

                if (dnsServers is not null)
                {
                    foreach (string domain in normalizedDomains)
                    {
                        // A more specific user DNS suffix would override the built-in site policy.
                        if (config.FaceitMoscowWhitelistEnabled && IsFaceitDomain(domain))
                        {
                            continue;
                        }
                        nameserverPolicy[$"+.{domain}"] = dnsServers;
                    }
                }
            }
        }

        // Enforce SMART_GOOGLE_AI DNS policy last so it always wins over overlapping user tunnels.
        if (config.GeminiCalibrationEnabled && smartGoogleAiHasValidNode)
        {
            List<string> smartDns = [$"https://1.1.1.1/dns-query#{SmartGoogleAiGroupName}"];
            foreach (string domain in SmartGoogleAiDomains)
            {
                nameserverPolicy[$"+.{domain}"] = smartDns;
            }
        }

        // Enforce FACEIT DNS policy at the very end so it always wins over user tunnels.
        if (config.FaceitMoscowWhitelistEnabled)
        {
            nameserverPolicy["+.visp.gg"] = new List<string> { "system", "77.88.8.8" };
            if (faceitMoscowTarget != "REJECT")
            {
                List<string> moscowDns = string.Equals(faceitMoscowTarget, FaceitDirectTarget, StringComparison.Ordinal)
                    ? new List<string> { "system", "77.88.8.8" }
                    : new List<string>
                    {
                        $"https://1.1.1.1/dns-query#{faceitMoscowTarget}",
                        $"77.88.8.8#{faceitMoscowTarget}"
                    };
                nameserverPolicy[$"+.{FaceitDomain}"] = moscowDns;
                nameserverPolicy["+.moscow.eu.ping.faceit.com"] = moscowDns;
            }
            if (!string.Equals(faceitFarTarget, "REJECT", StringComparison.Ordinal))
            {
                nameserverPolicy["+.ping.faceit.com"] = new List<string>
                {
                    $"https://1.1.1.1/dns-query#{faceitFarTarget}"
                };
            }
        }

        // Private LAN bypass + final fallback
        rules.Add("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve");
        rules.Add("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve");
        rules.Add("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve");
        // Chrome may fail with ERR_QUIC_PROTOCOL_ERROR when the exit cannot carry QUIC.
        // Leave explicit rules and LAN alone. HTTPS over TCP still follows the normal route.
        string chromeTarget = ChromeTarget(config.MainVpnEnabled, config.ChromeCompatibilityEnabled);
        proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["name"] = ChromeUdpGroup,
            ["type"] = "select",
            ["hidden"] = true,
            ["proxies"] = chromeTarget == "REJECT"
                ? new List<string> { "REJECT", "MAIN-VPN" }
                : new List<string> { "MAIN-VPN", "REJECT" }
        });
        rules.Add($"AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chrome.exe)),{ChromeUdpGroup}");
        rules.Add("MATCH,MAIN-VPN");

        string? effectiveInterfaceName = null;
        if (!string.IsNullOrWhiteSpace(overrideInterfaceName))
        {
            effectiveInterfaceName = overrideInterfaceName.Trim();
        }
        else if (config.HotspotLteMode && !string.IsNullOrWhiteSpace(config.PreferredHotspotInterface))
        {
            if (preferredInterfaceIsUp)
            {
                effectiveInterfaceName = config.PreferredHotspotInterface.Trim();
            }
            else
            {
                warnings.Add($"Выбранный адаптер '{config.PreferredHotspotInterface}' отключён — используется автоопределение интерфейса.");
            }
        }
        bool bindCustomInterface = !string.IsNullOrWhiteSpace(effectiveInterfaceName);

        Dictionary<string, object?> dnsConfig = new(StringComparer.Ordinal)
        {
            ["enable"] = true,
            ["ipv6"] = false,
            ["enhanced-mode"] = "redir-host",
            ["respect-rules"] = true,
            ["default-nameserver"] = new List<string> { "77.88.8.8", "1.1.1.1" },
            ["proxy-server-nameserver"] = config.GuardEnabled
                ? CarbonVPN.Protection.GuardProtocol.Resolvers.Select(ip => $"https://{ip}/dns-query#DIRECT").ToList()
                : new List<string> { "system", "77.88.8.8" },
            ["direct-nameserver"] = new List<string> { "system", "77.88.8.8" },
            ["direct-nameserver-follow-policy"] = true,
            ["nameserver"] = config.MainVpnEnabled
                ? new List<string> { "https://1.1.1.1/dns-query#MAIN-VPN", "https://8.8.8.8/dns-query#MAIN-VPN" }
                : new List<string> { "system", "77.88.8.8" }
        };

        if (nameserverPolicy.Count > 0)
        {
            dnsConfig["nameserver-policy"] = nameserverPolicy;
        }

        Dictionary<string, object?> tunConfig = new(StringComparer.Ordinal)
        {
            ["enable"] = enableTun,
            ["stack"] = "mixed",
            ["device"] = "CarbonVPN-TUN",
            ["mtu"] = 1400,
            ["auto-route"] = enableTun,
            ["strict-route"] = enableTun,
            ["auto-detect-interface"] = !bindCustomInterface,
            ["dns-hijack"] = new List<string> { "any:53", "tcp://any:53" }
        };

        Dictionary<string, object?> snifferConfig = new(StringComparer.Ordinal)
        {
            ["enable"] = true,
            ["force-dns-mapping"] = true,
            ["parse-pure-ip"] = true,
            ["override-destination"] = false,
            ["sniff"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["HTTP"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["ports"] = new List<object> { 80, "8080-8880" },
                    ["override-destination"] = true
                },
                ["TLS"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["ports"] = new List<object> { 443, 8443 }
                },
                ["QUIC"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["ports"] = new List<object> { 443, 8443 }
                }
            },
            ["skip-domain"] = new List<string> { "Mijia Cloud", "+.push.apple.com" }
        };

        Dictionary<string, object?> root = new(StringComparer.Ordinal)
        {
            ["mixed-port"] = effectiveMixedPort,
            ["allow-lan"] = false,
            ["bind-address"] = "127.0.0.1",
            ["mode"] = "rule",
            ["log-level"] = "info",
            ["ipv6"] = false,
            ["find-process-mode"] = "always",
            ["external-controller"] = $"127.0.0.1:{effectiveApiPort}",
            ["secret"] = config.ApiSecret,
            ["unified-delay"] = true,
            ["tcp-concurrent"] = true,
            ["keep-alive-interval"] = 30,
            ["geo-auto-update"] = false,
            ["profile"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["store-selected"] = false
            }
        };

        if (effectiveProbePorts.Count > 0)
        {
            List<Dictionary<string, object?>> listeners = new(effectiveProbePorts.Count);
            for (int slot = 0; slot < effectiveProbePorts.Count; slot++)
            {
                listeners.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = GetProbeListenerName(slot),
                    ["type"] = "http",
                    ["port"] = effectiveProbePorts[slot],
                    ["listen"] = "127.0.0.1",
                    ["proxy"] = GetProbeSelectGroupName(slot)
                });
            }

            root["listeners"] = listeners;
        }

        if (bindCustomInterface)
        {
            root["interface-name"] = effectiveInterfaceName!;
        }

        root["sniffer"] = snifferConfig;
        root["tun"] = tunConfig;
        root["dns"] = dnsConfig;
        root["proxies"] = nodes.Select(n => n.RawProxy).ToList();
        root["proxy-groups"] = proxyGroups;
        root["rules"] = rules;

        string yaml = YamlSerializer.Serialize(root);
        Dictionary<string, string> rawTunnelTargets = tunnelStatuses.ToDictionary(
            kvp => kvp.Key,
            kvp => kvp.Value.EffectiveTarget,
            StringComparer.Ordinal);
        return new GeneratedMihomoConfig(
            yaml,
            warnings,
            activeMainTarget,
            tunnelStatuses,
            effectiveProbePort,
            activeSmartGoogleAiNode,
            effectiveProbePorts,
            rawTunnelTargets,
            config.FaceitMoscowWhitelistEnabled ? faceitMoscowTarget : null,
            config.FaceitMoscowWhitelistEnabled ? faceitFarTarget : null,
            cleanMoscowNames.Count > 0, chromeTarget);
    }

    public static async Task ValidateWithMihomoAsync(
        string mihomoExePath,
        string yaml,
        string workDir,
        CancellationToken ct = default)
    {
        if (!File.Exists(mihomoExePath))
        {
            throw new FileNotFoundException($"Mihomo executable not found at '{mihomoExePath}'.", mihomoExePath);
        }

        Directory.CreateDirectory(workDir);

        ProcessStartInfo psi = new()
        {
            FileName = mihomoExePath,
            Arguments = $"-d \"{workDir}\" -f - -t",
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        using Process proc = new() { StartInfo = psi };
        proc.Start();

        await proc.StandardInput.WriteAsync(yaml.AsMemory(), ct).ConfigureAwait(false);
        await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
        proc.StandardInput.Close();

        Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        Task<string> stderrTask = proc.StandardError.ReadToEndAsync(ct);

        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        string stdout = await stdoutTask.ConfigureAwait(false);
        string stderr = await stderrTask.ConfigureAwait(false);

        if (proc.ExitCode != 0)
        {
            string combined = string.Join(Environment.NewLine,
                new[] { stderr.Trim(), stdout.Trim() }.Where(s => !string.IsNullOrWhiteSpace(s)));
            throw new InvalidOperationException(
                $"Mihomo config validation failed (exit code {proc.ExitCode}): {combined}");
        }
    }

    public static string NormalizeProcessName(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string normalized = raw.Trim().Replace('/', '\\');
        return Path.GetFileName(normalized);
    }

    public static string NormalizeDomain(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string s = raw.Trim();
        if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            s = s["http://".Length..];
        }
        else if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            s = s["https://".Length..];
        }

        int cut = s.IndexOfAny(['/', '?', '#']);
        if (cut >= 0)
        {
            s = s[..cut];
        }

        int at = s.LastIndexOf('@');
        if (at >= 0)
        {
            s = s[(at + 1)..];
        }

        int colon = s.LastIndexOf(':');
        if (colon > 0 && int.TryParse(s[(colon + 1)..], out _))
        {
            s = s[..colon];
        }

        while (s.StartsWith("*.", StringComparison.Ordinal))
        {
            s = s[2..];
        }

        s = s.Trim('.');
        return s.ToLowerInvariant();
    }

    public static string NormalizeIpCidr(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string s = raw.Trim();
        if (IPAddress.TryParse(s, out IPAddress? ip))
        {
            return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"{ip}/128"
                : $"{ip}/32";
        }

        return s;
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

    private static Dictionary<string, object?> BuildUrlTestGroup(string name, List<string> proxies) =>
        new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "url-test",
            ["url"] = "https://www.gstatic.com/generate_204",
            ["interval"] = 120,
            ["tolerance"] = 40,
            ["timeout"] = 3000,
            ["lazy"] = true,
            ["proxies"] = proxies
        };

    private static List<int> ResolveEffectiveProbePorts(
        int configuredProbePort,
        int? overrideProbePort,
        IReadOnlyList<int>? overrideProbePorts,
        int mixedPort,
        int apiPort)
    {
        if (overrideProbePorts is not null)
        {
            List<int> explicitPorts = [];
            HashSet<int> seen = [];
            foreach (int p in overrideProbePorts)
            {
                if (p is > 0 and <= 65535 && p != mixedPort && p != apiPort && seen.Add(p))
                {
                    explicitPorts.Add(p);
                }
            }

            return explicitPorts;
        }

        if (overrideProbePort.HasValue)
        {
            int p = overrideProbePort.Value;
            return p is > 0 and <= 65535 && p != mixedPort && p != apiPort
                ? [p]
                : [];
        }

        int basePort = configuredProbePort is > 0 and <= 65535
            ? configuredProbePort
            : DefaultProbePort;

        List<int> ports = new(DefaultProbeSlotCount);
        HashSet<int> used = [mixedPort, apiPort];
        int candidate = basePort;
        while (ports.Count < DefaultProbeSlotCount && candidate <= 65535)
        {
            if (used.Add(candidate))
            {
                ports.Add(candidate);
            }

            candidate++;
        }

        return ports;
    }

    private static string ResolveCountryGroupOrReject(
        bool hotspotLteMode,
        string lteGroupName,
        string normalGroupName,
        HashSet<string> lteGroups,
        HashSet<string> normalGroups)
    {
        if (hotspotLteMode && lteGroups.Contains(lteGroupName))
        {
            return lteGroupName;
        }

        if (normalGroups.Contains(normalGroupName))
        {
            return normalGroupName;
        }

        if (lteGroups.Contains(lteGroupName))
        {
            return lteGroupName;
        }

        return "REJECT";
    }
}
