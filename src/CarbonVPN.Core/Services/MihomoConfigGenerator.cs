using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;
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
    string ChromeUdpTarget = "MAIN-VPN",
    bool AdBlockApplied = false,
    bool RuDirectApplied = false)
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
    public static string FaceitServiceProcessName => PresetCatalog.Faceit.ServiceProcessName;
    public static string FaceitDomain => PresetCatalog.Faceit.SiteDomain;
    public const string FaceitFarUdpGroupName = "FACEIT-FAR-UDP";
    public const string FaceitMoscowGroupName = "FACEIT-MOSCOW";
    public const string FaceitDirectTarget = "DIRECT";

    public static IReadOnlyList<string> FaceitMoscowWhitelistResetDomains => PresetCatalog.Faceit.ResetDomains;

    internal static bool IsFaceitDomain(string domain, FaceitPreset? preset = null)
    {
        string siteDomain = (preset ?? PresetCatalog.Faceit).SiteDomain;
        return domain.Equals(siteDomain, StringComparison.OrdinalIgnoreCase) ||
               domain.EndsWith("." + siteDomain, StringComparison.OrdinalIgnoreCase);
    }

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

    public static List<string> SelectFaceitFarUdpNodeNames(IEnumerable<ServerNode> nodes, FaceitPreset? preset = null)
    {
        FaceitPreset faceit = preset ?? PresetCatalog.Faceit;
        List<ServerNode> udpNodes =
        [
            .. nodes.Where(n =>
                !string.IsNullOrWhiteSpace(n.Name) &&
                faceit.FarUdpProtocolSet.Contains(n.Protocol))
        ];

        List<string> primary =
        [
            .. udpNodes
                .Where(n => faceit.FarPrimaryCountrySet.Contains(n.CountryCode))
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
                .Where(n => faceit.FarFallbackCountrySet.Contains(n.CountryCode))
                .Select(n => n.Name)
                .Distinct(StringComparer.Ordinal)
        ];
    }

    public static string[] BuildFaceitMoscowWhitelistRules(string moscowTarget, string farTarget, FaceitPreset? preset = null)
    {
        FaceitPreset faceit = preset ?? PresetCatalog.Faceit;
        List<string> list = new(faceit.MoscowDirectCidrs.Count + faceit.DirectDomains.Count + 4);
        foreach (string cidr in faceit.MoscowDirectCidrs)
        {
            list.Add($"AND,((PROCESS-NAME,{faceit.ServiceProcessName}),(NETWORK,UDP),(DST-PORT,{faceit.UdpProbePort}),(IP-CIDR,{cidr},no-resolve)),DIRECT");
        }

        list.Add($"AND,((PROCESS-NAME,{faceit.ServiceProcessName}),(NETWORK,UDP),(DST-PORT,{faceit.UdpProbePort})),{farTarget}");
        list.Add($"DOMAIN-SUFFIX,{faceit.MoscowPingDomain},{moscowTarget}");
        list.Add($"DOMAIN-SUFFIX,{faceit.GlobalPingDomain},{farTarget}");
        // Keep the site and API below the more specific regional probe rules.
        list.Add($"DOMAIN-SUFFIX,{faceit.SiteDomain},{moscowTarget}");
        foreach (string directDomain in faceit.DirectDomains)
        {
            list.Add($"DOMAIN-SUFFIX,{directDomain},DIRECT");
        }

        return [.. list];
    }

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
        .DisableAliases()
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
        IReadOnlyList<int>? overrideProbePorts = null,
        string? overrideApiSecret = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(nodes);

        using IDisposable? langScope = AppLanguages.IsSupported(config.Language)
            ? AppLocalization.PushScope(config.Language)
            : null;

        int effectiveMixedPort = overrideMixedPort ?? config.MixedPort;
        int effectiveApiPort = overrideApiPort ?? config.ApiPort;
        string effectiveApiSecret = string.IsNullOrWhiteSpace(overrideApiSecret) ? config.ApiSecret : overrideApiSecret;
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
        static string MissingLabel(string id) => id.StartsWith("cvpn-", StringComparison.Ordinal)
            ? ""
            : AppLocalization.CurrentLanguage switch
            {
                AppLanguages.En => $" \"{id}\"",
                AppLanguages.ZhCn => $"“{id}”",
                _ => $" «{id}»"
            };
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
                    warnings.Add(AppLocalization.F("mihomo.warn.faceitMoscowMissing", MissingLabel(configuredMoscow)));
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
                    warnings.Add(AppLocalization.F("mihomo.warn.faceitFarMissing", MissingLabel(configuredFar)));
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

        static bool GamingProtocolChanged(ServerNode node) =>
            PresetCatalog.ProviderHeuristics.EffectiveDefault.MatchesGamingProtocolViolation(node);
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
                    warnings.Add(AppLocalization.T("mihomo.warn.gamingProtocolChanged"));
                }
                else if (config.HotspotLteMode && !pinnedNode.IsLte && countryLteGroupNames.Contains(mainLteGroup))
                {
                    activeMainTarget = mainLteGroup;
                    warnings.Add(AppLocalization.F("mihomo.warn.ltePinnedNotLte", pinnedNode.DisplayName, mainLteGroup));
                }
                else
                {
                    activeMainTarget = pinnedNode.Name;
                }
            }
            else if (config.MainPinnedServer.StartsWith("cvpn-", StringComparison.Ordinal))
            {
                activeMainTarget = "REJECT";
                warnings.Add(AppLocalization.T("mihomo.warn.pinnedUnavailable"));
            }
            else
            {
                warnings.Add(AppLocalization.F("mihomo.warn.pinnedFallbackCountry", mainCc));
                activeMainTarget = ResolveCountryGroupOrReject(config.HotspotLteMode, mainLteGroup, mainNormalGroup, countryLteGroupNames, countryGroupNames);
            }
        }
        else
        {
            activeMainTarget = ResolveCountryGroupOrReject(config.HotspotLteMode, mainLteGroup, mainNormalGroup, countryLteGroupNames, countryGroupNames);
        }
        if (activeMainTarget == "REJECT" && !countryGroupNames.Contains(mainNormalGroup) && !countryLteGroupNames.Contains(mainLteGroup))
        {
            warnings.Add(AppLocalization.F("mihomo.warn.countryNoServers", mainCc));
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
        if (config.Ipv6Enabled)
        {
            rules.Add("IP-CIDR6,::1/128,DIRECT,no-resolve");
            rules.Add("IP-CIDR6,fe80::/10,DIRECT,no-resolve");
            rules.Add("IP-CIDR6,ff00::/8,DIRECT,no-resolve");
        }
        DnsPresetsCatalog dnsCatalog = PresetCatalog.Dns;
        FaceitPreset faceitPreset = PresetCatalog.Faceit;
        RegionalDnsPreset regionalDns = dnsCatalog.GetRegionalPreset(config.RegionalDnsPreset);
        bool wfpGuardActive = config.GuardEnabled && !ConnectionModes.IsSystemProxy(config.ConnectionMode);
        DnsSettings.ResolveEffectiveVpnDns(config, out List<string> vpnDnsBase, out List<string> profileBootstrap);
        List<string> directDns = wfpGuardActive
            ? GuardProtocol.Resolvers.Select(ip => $"https://{ip}/dns-query#DIRECT").ToList()
            : regionalDns.DirectServers.Count > 0
                ? [.. regionalDns.DirectServers]
                : [.. dnsCatalog.DefaultDirect];
        List<string> bootstrapDns = [];
        HashSet<string> bootstrapSeen = new(StringComparer.OrdinalIgnoreCase);
        IEnumerable<string> bootstrapCandidates = wfpGuardActive
            ? profileBootstrap.Concat(dnsCatalog.DefaultBootstrap)
            : regionalDns.BootstrapServers.Concat(profileBootstrap).Concat(dnsCatalog.DefaultBootstrap);
        foreach (string ip in bootstrapCandidates)
        {
            if (!string.IsNullOrWhiteSpace(ip) && bootstrapSeen.Add(ip.Trim()))
            {
                bootstrapDns.Add(ip.Trim());
            }
        }
        string primaryVpnDns = vpnDnsBase.FirstOrDefault() ?? "https://1.1.1.1/dns-query";
        List<string> directTunnelDomainsForFakeIp = [];

        if (config.FaceitMoscowWhitelistEnabled)
        {
            // Placed immediately after loopback/link-local rules and strictly above all user tunnels
            // (including FACEIT service process and site domain).
            rules.AddRange(BuildFaceitMoscowWhitelistRules(faceitMoscowTarget, faceitFarTarget, faceitPreset));
        }

        Dictionary<string, object?> nameserverPolicy = new(StringComparer.Ordinal);
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!wfpGuardActive)
        {
            foreach (string regionalDomain in regionalDns.Domains)
            {
                if (!string.IsNullOrWhiteSpace(regionalDomain))
                {
                    nameserverPolicy[regionalDomain] = new List<string>(directDns);
                }
            }

            foreach (string h in config.SubscriptionHosts)
            {
                if (!string.IsNullOrWhiteSpace(h))
                {
                    hosts.Add(h.Trim());
                }
            }
            if (Uri.TryCreate(config.SubscriptionUrl, UriKind.Absolute, out var subUri) && !string.IsNullOrWhiteSpace(subUri.Host))
                hosts.Add(subUri.IdnHost);
            foreach (var host in hosts)
            {
                rules.Add($"DOMAIN,{host},DIRECT");
                nameserverPolicy[host] = new List<string>(directDns);
            }
        }

        // Built-in SMART_GOOGLE_AI rules are placed ABOVE user tunnels so Google Gemini routing
        // works reliably without sync issues or manual tunnel configuration.
        // Kill-Switch protection is enforced by the SMART_GOOGLE_AI select group targeting REJECT when uncalibrated.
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
        }

        List<string> claimedTunnelDomains = [];

        foreach (TunnelRule tunnel in activeTunnels)
        {
            string groupName = $"TUNNEL_{tunnel.Id}";
            List<string> tunnelProxies = [];
            bool isBlockedKillSwitch = false;
            string? tunnelWarning = null;
            string? tunnelCountryCode = null;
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
                    tunnelCountryCode = "RU";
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
                        tunnelWarning = AppLocalization.T("mihomo.warn.tunnelNoMoscow");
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
                            tunnelWarning = AppLocalization.F("mihomo.warn.tunnelGamingProtocolChanged", tunnel.Name);
                            warnings.Add(tunnelWarning);
                            break;
                        }
                        tunnelProxies.Add(pinnedNode.Name);
                        tunnelCountryCode = pinnedNode.CountryCode;
                    }
                    else if (tunnel.KillSwitch)
                    {
                        tunnelProxies.Add("REJECT");
                        isBlockedKillSwitch = true;
                        tunnelWarning = AppLocalization.F("mihomo.warn.tunnelPinnedKillSwitch", tunnel.Name);
                        warnings.Add(tunnelWarning);
                    }
                    else
                    {
                        string fallback = ResolveCountryGroupOrReject(config.HotspotLteMode, mainLteGroup, mainNormalGroup, countryLteGroupNames, countryGroupNames);
                        tunnelProxies.Add(fallback);
                        isBlockedKillSwitch = fallback == "REJECT";
                        tunnelWarning = AppLocalization.F("mihomo.warn.tunnelPinnedFallback", tunnel.Name, fallback);
                        warnings.Add(tunnelWarning);
                    }
                    break;

                case TunnelRouteMode.CountryAuto:
                    string cc = string.IsNullOrWhiteSpace(tunnel.TargetKey)
                        ? mainCc
                        : tunnel.TargetKey.Trim().ToUpperInvariant();
                    tunnelCountryCode = cc;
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
                        tunnelWarning = AppLocalization.F("mihomo.warn.tunnelCountryNoServers", tunnel.Name, cc);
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
                string cidrRuleType = cidr.Contains(':', StringComparison.Ordinal) ? "IP-CIDR6" : "IP-CIDR";
                rules.Add($"{cidrRuleType},{cidr},{groupName},no-resolve");
            }

            // DNS policy for tunnel domains (first matching tunnel wins, matching `rules:` priority).
            if (normalizedDomains.Count > 0)
            {
                List<string>? dnsServers = null;
                if (tunnel.RouteMode == TunnelRouteMode.Direct ||
                    (tunnel.RouteMode == TunnelRouteMode.MainVpn && !config.MainVpnEnabled) ||
                    (!tunnel.AlwaysOn && !config.MainVpnEnabled))
                {
                    dnsServers = [.. directDns];
                }
                else if (isVpnMode && !isBlockedKillSwitch && effectiveTarget is not "DIRECT" and not "REJECT")
                {
                    string policyGroup = tunnel.RouteMode == TunnelRouteMode.MainVpn ? "MAIN-VPN" : groupName;
                    bool useRegionalTunnelFallback =
                        !string.IsNullOrWhiteSpace(regionalDns.TunnelCountryCode) &&
                        !string.IsNullOrWhiteSpace(regionalDns.TunnelFallbackResolver) &&
                        string.Equals(tunnelCountryCode, regionalDns.TunnelCountryCode, StringComparison.OrdinalIgnoreCase);
                    dnsServers = [.. vpnDnsBase.Select(s => $"{s}#{policyGroup}")];
                    if (useRegionalTunnelFallback)
                    {
                        dnsServers.Add($"{regionalDns.TunnelFallbackResolver}#{policyGroup}");
                    }
                }

                foreach (string domain in normalizedDomains)
                {
                    // A more specific user DNS suffix would override higher-priority policies.
                    if (config.FaceitMoscowWhitelistEnabled && IsFaceitDomain(domain, faceitPreset))
                    {
                        continue;
                    }
                    if (config.GeminiCalibrationEnabled && smartGoogleAiHasValidNode &&
                        IsDomainCoveredByAny(domain, SmartGoogleAiDomains))
                    {
                        continue;
                    }
                    if (IsDomainCoveredByAny(domain, claimedTunnelDomains))
                    {
                        continue;
                    }

                    claimedTunnelDomains.Add(domain);
                    if (dnsServers is not null)
                    {
                        nameserverPolicy[$"+.{domain}"] = dnsServers;
                        if (tunnel.RouteMode == TunnelRouteMode.Direct)
                        {
                            directTunnelDomainsForFakeIp.Add(domain);
                        }
                    }
                }
            }
        }

        // Enforce SMART_GOOGLE_AI DNS policy last so it always wins over overlapping user tunnels.
        if (config.GeminiCalibrationEnabled && smartGoogleAiHasValidNode)
        {
            List<string> smartDns = [$"{primaryVpnDns}#{SmartGoogleAiGroupName}"];
            foreach (string domain in SmartGoogleAiDomains)
            {
                nameserverPolicy[$"+.{domain}"] = smartDns;
            }
        }

        // Enforce FACEIT DNS policy at the very end so it always wins over user tunnels.
        if (config.FaceitMoscowWhitelistEnabled)
        {
            foreach (string directDomain in faceitPreset.DirectDomains)
            {
                nameserverPolicy[$"+.{directDomain}"] = new List<string>(directDns);
            }

            if (faceitMoscowTarget != "REJECT")
            {
                List<string> moscowDns;
                if (string.Equals(faceitMoscowTarget, FaceitDirectTarget, StringComparison.Ordinal))
                {
                    moscowDns = new List<string>(directDns);
                }
                else
                {
                    moscowDns = [$"{primaryVpnDns}#{faceitMoscowTarget}"];
                    if (!string.IsNullOrWhiteSpace(faceitPreset.MoscowDnsFallbackResolver))
                    {
                        moscowDns.Add($"{faceitPreset.MoscowDnsFallbackResolver}#{faceitMoscowTarget}");
                    }
                }

                nameserverPolicy[$"+.{faceitPreset.SiteDomain}"] = moscowDns;
                nameserverPolicy[$"+.{faceitPreset.MoscowPingDomain}"] = moscowDns;
            }
            if (!string.Equals(faceitFarTarget, "REJECT", StringComparison.Ordinal))
            {
                nameserverPolicy[$"+.{faceitPreset.GlobalPingDomain}"] = new List<string>
                {
                    $"{primaryVpnDns}#{faceitFarTarget}"
                };
            }
        }

        // Private LAN bypass + final fallback
        rules.Add("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve");
        rules.Add("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve");
        rules.Add("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve");
        if (config.Ipv6Enabled)
        {
            rules.Add("IP-CIDR6,fc00::/7,DIRECT,no-resolve");
        }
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
                warnings.Add(AppLocalization.F("mihomo.warn.adapterDisconnected", config.PreferredHotspotInterface));
            }
        }
        bool bindCustomInterface = !string.IsNullOrWhiteSpace(effectiveInterfaceName);

        Dictionary<string, object?> dnsConfig = new(StringComparer.Ordinal)
        {
            ["enable"] = true,
            ["ipv6"] = config.Ipv6Enabled,
            ["enhanced-mode"] = config.DnsFakeIpEnabled ? "fake-ip" : "redir-host",
            ["respect-rules"] = true,
            ["default-nameserver"] = bootstrapDns,
            ["proxy-server-nameserver"] = wfpGuardActive
                ? GuardProtocol.Resolvers.Select(ip => $"https://{ip}/dns-query#DIRECT").ToList()
                : new List<string>(directDns),
            ["direct-nameserver"] = new List<string>(directDns),
            ["direct-nameserver-follow-policy"] = true,
            ["nameserver"] = config.MainVpnEnabled
                ? vpnDnsBase.Select(s => $"{s}#MAIN-VPN").ToList()
                : new List<string>(directDns)
        };

        if (config.DnsFakeIpEnabled)
        {
            dnsConfig["fake-ip-range"] = dnsCatalog.FakeIpRange;
            if (config.Ipv6Enabled && !string.IsNullOrWhiteSpace(dnsCatalog.FakeIpRange6))
            {
                dnsConfig["fake-ip-range6"] = dnsCatalog.FakeIpRange6;
            }

            List<string> fakeIpFilter = [];
            HashSet<string> fakeFilterSeen = new(StringComparer.OrdinalIgnoreCase);
            void AddFakeIpFilter(string pattern)
            {
                if (!string.IsNullOrWhiteSpace(pattern) && fakeFilterSeen.Add(pattern.Trim()))
                {
                    fakeIpFilter.Add(pattern.Trim());
                }
            }

            foreach (string pattern in dnsCatalog.FakeIpFilter)
            {
                AddFakeIpFilter(pattern);
            }

            foreach (string host in hosts)
            {
                AddFakeIpFilter(host);
            }

            if (config.FaceitMoscowWhitelistEnabled)
            {
                AddFakeIpFilter($"+.{faceitPreset.MoscowPingDomain}");
                AddFakeIpFilter($"+.{faceitPreset.GlobalPingDomain}");
                foreach (string directDomain in faceitPreset.DirectDomains)
                {
                    AddFakeIpFilter($"+.{directDomain}");
                }
            }

            foreach (string directDomain in directTunnelDomainsForFakeIp)
            {
                AddFakeIpFilter($"+.{directDomain}");
            }

            if (fakeIpFilter.Count > 0)
            {
                dnsConfig["fake-ip-filter"] = fakeIpFilter;
            }
        }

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

        Dictionary<string, object?> profileConfig = new(StringComparer.Ordinal)
        {
            ["store-selected"] = false
        };
        if (config.DnsFakeIpEnabled)
        {
            profileConfig["store-fake-ip"] = false;
        }

        Dictionary<string, object?> root = new(StringComparer.Ordinal)
        {
            ["mixed-port"] = effectiveMixedPort,
            ["allow-lan"] = config.AllowLanEnabled,
            ["bind-address"] = config.AllowLanEnabled ? "*" : "127.0.0.1",
            ["mode"] = "rule",
            ["log-level"] = "info",
            ["ipv6"] = config.Ipv6Enabled,
            ["find-process-mode"] = "always",
            ["external-controller"] = $"127.0.0.1:{effectiveApiPort}",
            ["external-controller-cors"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["allow-origins"] = new List<string>(),
                ["allow-private-network"] = false
            },
            ["secret"] = effectiveApiSecret,
            ["unified-delay"] = true,
            ["tcp-concurrent"] = true,
            ["keep-alive-interval"] = 30,
            ["geo-auto-update"] = false,
            ["profile"] = profileConfig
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
        root["proxies"] = AntiDpiSettings.BuildProxiesForMihomo(config, nodes);
        root["proxy-groups"] = proxyGroups;
        // Inline data works in both the user and LocalSystem work directories.
        // Match only after explicit policies, including every tunnel's Kill-Switch selector.
        bool usableMain = activeMainTarget is not ("DIRECT" or "REJECT");
        Dictionary<string, object> providers = new();
        int beforeSmart = rules.Count;
        void AddList(string name, SmartList? list, string target)
        {
            if (list is null) return;
            providers[name] = new Dictionary<string, object>
            {
                ["type"] = "inline", ["behavior"] = "domain", ["payload"] = list.Domains
            };
            rules.Add($"RULE-SET,{name},{target}");
        }
        if (usableMain && config.AdBlockEnabled)
            AddList("carbon-ads", config.SmartLists.AdBlock, "REJECT");
        if (usableMain && config.RuDirectEnabled && !config.GuardEnabled)
            AddList("carbon-ru", config.SmartLists.RuDirect, "DIRECT");
        if (providers.Count != 0) root["rule-providers"] = providers;
        root["rules"] = rules;

        // Only traffic left over after CarbonVPN's policies can reach subscription rules.
        var plans = nodes.Select(n => n.Routing).OfType<ClashRouting>().Distinct().ToArray();
        int baseGroups = proxyGroups.Count, baseRules = rules.Count, baseWarnings = warnings.Count;
        string Serialize(bool applyRules)
        {
            foreach (var plan in plans)
                plan.Append(applyRules, config.GuardEnabled, proxyGroups, rules, warnings);
            rules.Add("MATCH,MAIN-VPN");
            return YamlSerializer.Serialize(root);
        }

        bool applyRules = config.ProviderRulesEnabled && usableMain;
        string yaml = Serialize(applyRules);
        // Respect the escaped JSON pipe budget. Never sacrifice explicit policies.
        bool TooLarge() => yaml.Length > CoreProtocol.MaxRequestBytes / 6 &&
            JsonEncodedText.Encode(yaml).EncodedUtf8Bytes.Length > CoreProtocol.MaxRequestBytes - 4096;
        void ResetPlans(int keepRules)
        {
            proxyGroups.RemoveRange(baseGroups, proxyGroups.Count - baseGroups);
            rules.RemoveRange(keepRules, rules.Count - keepRules);
            warnings.RemoveRange(baseWarnings, warnings.Count - baseWarnings);
        }
        if (applyRules && TooLarge())
        {
            ResetPlans(baseRules);
            warnings.Add(AppLocalization.T("mihomo.warn.providerRulesSizeLimit"));
            baseWarnings = warnings.Count;
            yaml = Serialize(false);
        }
        if (providers.Count != 0 && TooLarge())
        {
            ResetPlans(beforeSmart);
            root.Remove("rule-providers");
            providers.Clear();
            warnings.Add(AppLocalization.T("mihomo.warn.smartRulesSizeLimit"));
            yaml = Serialize(false);
        }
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
            cleanMoscowNames.Count > 0, chromeTarget,
            providers.ContainsKey("carbon-ads"), providers.ContainsKey("carbon-ru"));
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

        using CancellationTokenRegistration cancelKill = ct.Register(static state =>
        {
            Process p = (Process)state!;
            try
            {
                if (!p.HasExited)
                {
                    p.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore race with process exit.
            }
        }, proc);

        try
        {
            // Drain stdout and stderr concurrently before writing stdin to prevent
            // OS pipe buffer deadlocks on large configs or verbose validation errors.
            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync(ct);

            try
            {
                await proc.StandardInput.WriteAsync(yaml.AsMemory(), ct).ConfigureAwait(false);
                await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
            }
            catch (IOException) when (!ct.IsCancellationRequested)
            {
                // Child may exit early on syntax error before consuming all of stdin;
                // fall through to read exit code and diagnostics.
            }
            finally
            {
                try { proc.StandardInput.Close(); } catch { }
            }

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
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore race with process exit.
            }

            throw;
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

    private static bool IsDomainCoveredByAny(string domain, IReadOnlyList<string> higherPriorityDomains)
    {
        foreach (string existing in higherPriorityDomains)
        {
            if (string.Equals(domain, existing, StringComparison.OrdinalIgnoreCase) ||
                domain.EndsWith("." + existing, StringComparison.OrdinalIgnoreCase))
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
