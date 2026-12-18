using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public static partial class MihomoConfigGenerator
{
    private sealed class ConfigBuilder(AppConfig config, IReadOnlyList<ServerNode> nodes)
    {
        private readonly List<string> _warnings = [];
        private readonly Dictionary<string, TunnelRuntimeStatus> _tunnelStatuses = new(StringComparer.Ordinal);
        private readonly Dictionary<string, ServerNode> _nodesByName = nodes.ToDictionary(n => n.Name, StringComparer.Ordinal);
        private readonly List<Dictionary<string, object?>> _proxyGroups = [];
        private readonly HashSet<string> _countryGroupNames = new(StringComparer.Ordinal);
        private readonly HashSet<string> _countryLteGroupNames = new(StringComparer.Ordinal);
        private readonly RoutePlan _rules = new();
        private readonly List<RecoveryRoute> _recoveryRoutes = [];
        private readonly List<string> _cleanMoscowNames =
            [.. NodeCatalog.GetCleanMoscowNodes(nodes, config.HotspotLteMode).Select(n => n.Name)];
        private readonly string _mainCc = string.IsNullOrWhiteSpace(config.MainCountryCode)
            ? "DE"
            : config.MainCountryCode.Trim().ToUpperInvariant();
        private string MainNormalGroup => $"COUNTRY_{_mainCc}";
        private string MainLteGroup => $"COUNTRY_LTE_{_mainCc}";

        public GeneratedMihomoConfig Build(
            bool enableTun, int effectiveMixedPort, int effectiveApiPort, string effectiveApiSecret,
            List<int> effectiveProbePorts, string? overrideInterfaceName, bool preferredInterfaceIsUp)
        {
            AddCountryGroups();
            AddMoscowGroup();
            var (faceitMoscowTarget, faceitFarTarget) = AddFaceitGroups();
            string activeMainTarget = AddMainGroup();
            AddProbeGroups(effectiveProbePorts.Count);
            var (activeSmartGoogleAiNode, smartGoogleAiHasValidNode) = AddGeminiGroup();

            var dns = ResolveDns(config);
            AddSystemRoutes(activeMainTarget, activeSmartGoogleAiNode);
            var hosts = AddServiceRoutes(faceitMoscowTarget, faceitFarTarget, dns.GuardActive);
            _rules.Source = RouteSource.Tunnel;
            foreach (var tunnel in config.Tunnels.Where(t => t.Enabled))
            {
                AddTunnel(tunnel, dns);
            }
            var defaultResolvers = CompileDns(dns, smartGoogleAiHasValidNode, faceitMoscowTarget, faceitFarTarget);
            string chromeTarget = AddLocalRoutes();

            string? networkInterface = ResolveInterface(overrideInterfaceName, preferredInterfaceIsUp);
            var dnsConfig = BuildDnsConfig(dns, hosts, defaultResolvers);
            var root = BuildRoot(config, enableTun, effectiveMixedPort, effectiveApiPort,
                effectiveApiSecret, effectiveProbePorts, networkInterface, dnsConfig);
            List<Dictionary<string, object?>> serializedProxies = AntiDpiSettings.BuildProxiesForMihomo(config, nodes);
            var definedProxyNames = ValidateProxies(serializedProxies);
            root["proxies"] = serializedProxies;
            root["proxy-groups"] = _proxyGroups;

            bool usableMain = activeMainTarget is not ("DIRECT" or "REJECT");
            int beforeSmart = _rules.Count;
            var providers = AddSmartRules(usableMain);
            if (providers.Count != 0) root["rule-providers"] = providers;
            string yaml = SerializeWithFallback(root, definedProxyNames, providers, usableMain, beforeSmart);

            Dictionary<string, string> rawTunnelTargets = _tunnelStatuses.ToDictionary(
                kvp => kvp.Key,
                kvp => kvp.Value.EffectiveTarget,
                StringComparer.Ordinal);
            return new GeneratedMihomoConfig(
                yaml,
                _warnings,
                activeMainTarget,
                _tunnelStatuses,
                effectiveProbePorts.FirstOrDefault(),
                activeSmartGoogleAiNode,
                effectiveProbePorts,
                rawTunnelTargets,
                config.FaceitMoscowWhitelistEnabled ? faceitMoscowTarget : null,
                config.FaceitMoscowWhitelistEnabled ? faceitFarTarget : null,
                _cleanMoscowNames.Count > 0, chromeTarget,
                providers.ContainsKey("carbon-ads"), providers.ContainsKey("carbon-ru"))
                { Plan = _rules, RecoveryRoutes = [.. _recoveryRoutes] };
        }

        private void AddCountryGroups()
        {
            List<CountrySummary> countries = NodeCatalog.BuildCountries(nodes);
            foreach (CountrySummary country in countries)
            {
                string cc = country.CountryCode.ToUpperInvariant();
                List<ServerNode> countryNodes = [.. nodes.Where(n => n.Chain == null && string.Equals(n.CountryCode, cc, StringComparison.OrdinalIgnoreCase))];
                List<string> nonLteNames = [.. countryNodes.Where(n => !n.IsLte).Select(n => n.Name)];
                List<string> lteNames = [.. countryNodes.Where(n => n.IsLte).Select(n => n.Name)];

                List<string> primaryNames = nonLteNames.Count > 0 ? nonLteNames : lteNames;
                if (primaryNames.Count > 0)
                {
                    string groupName = $"COUNTRY_{cc}";
                    _countryGroupNames.Add(groupName);
                    _proxyGroups.Add(BuildUrlTestGroup(groupName, primaryNames));
                }

                if (lteNames.Count > 0)
                {
                    string lteGroupName = $"COUNTRY_LTE_{cc}";
                    _countryLteGroupNames.Add(lteGroupName);
                    _proxyGroups.Add(BuildUrlTestGroup(lteGroupName, lteNames));
                }
            }
        }

        private void AddMoscowGroup()
        {
            if (_cleanMoscowNames.Count > 0)
            {
                _proxyGroups.Add(BuildUrlTestGroup("MOSCOW-AUTO", _cleanMoscowNames));
            }
            else
            {
                _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = "MOSCOW-AUTO",
                    ["type"] = "select",
                    ["proxies"] = new List<string> { "REJECT" }
                });
            }
        }

        private (string Moscow, string Far) AddFaceitGroups()
        {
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
                         _nodesByName.TryGetValue(configuredMoscow, out ServerNode? pinnedMoscowNode))
                {
                    _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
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
                        _warnings.Add(AppLocalization.F("mihomo.warn.faceitMoscowMissing", MissingLabel(configuredMoscow)));
                    }

                    faceitMoscowTarget = _cleanMoscowNames.Count > 0 ? "MOSCOW-AUTO" : "REJECT";
                }

                string? configuredFar = NormalizeFaceitFarServer(config.FaceitFarServer);
                if (!string.IsNullOrWhiteSpace(configuredFar) &&
                    _nodesByName.TryGetValue(configuredFar, out ServerNode? pinnedFarNode))
                {
                    _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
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
                        _warnings.Add(AppLocalization.F("mihomo.warn.faceitFarMissing", MissingLabel(configuredFar)));
                    }

                    List<string> farUdpNames = SelectFaceitFarUdpNodeNames(nodes);
                    if (farUdpNames.Count > 0)
                    {
                        _proxyGroups.Add(BuildUrlTestGroup(FaceitFarUdpGroupName, farUdpNames));
                        faceitFarTarget = FaceitFarUdpGroupName;
                    }
                    else
                    {
                        faceitFarTarget = "REJECT";
                    }
                }
            }
            return (faceitMoscowTarget, faceitFarTarget);
        }

        private static bool GamingProtocolChanged(ServerNode node) =>
            PresetCatalog.ProviderHeuristics.EffectiveDefault.MatchesGamingProtocolViolation(node);

        private string AddMainGroup()
        {
            if (RecoveryRoute.Create(config, nodes) is { } route)
            {
                _recoveryRoutes.Add(route);
                var options = route.Options();
                if (options[0] == "REJECT")
                    _warnings.Add(AppLocalization.T(route.Policy.Restricted ? "recovery.none" : "recovery.unavailable"));
                _proxyGroups.Add(new(StringComparer.Ordinal)
                {
                    ["name"] = route.Group, ["type"] = "select", ["proxies"] = options
                });
                return options[0];
            }
            string activeMainTarget;
            if (!config.MainVpnEnabled)
            {
                activeMainTarget = "DIRECT";
            }
            else if (string.Equals(config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase) &&
                     !string.IsNullOrWhiteSpace(config.MainPinnedServer))
            {
                if (_nodesByName.TryGetValue(config.MainPinnedServer, out ServerNode? pinnedNode))
                {
                    if (GamingProtocolChanged(pinnedNode))
                    {
                        activeMainTarget = "REJECT";
                        _warnings.Add(AppLocalization.T("mihomo.warn.gamingProtocolChanged"));
                    }
                    else if (!UserChains.RequiresHop(pinnedNode) && config.HotspotLteMode && !pinnedNode.IsLte && _countryLteGroupNames.Contains(MainLteGroup))
                    {
                        activeMainTarget = MainLteGroup;
                        _warnings.Add(AppLocalization.F("mihomo.warn.ltePinnedNotLte", pinnedNode.DisplayName, MainLteGroup));
                    }
                    else
                    {
                        activeMainTarget = pinnedNode.Name;
                    }
                }
                else if (config.MainPinnedServer.StartsWith("cvpn-", StringComparison.Ordinal))
                {
                    activeMainTarget = "REJECT";
                    _warnings.Add(AppLocalization.T("mihomo.warn.pinnedUnavailable"));
                }
                else
                {
                    _warnings.Add(AppLocalization.F("mihomo.warn.pinnedFallbackCountry", _mainCc));
                    activeMainTarget = ResolveCountryGroupOrReject(config.HotspotLteMode, MainLteGroup, MainNormalGroup, _countryLteGroupNames, _countryGroupNames);
                }
            }
            else
            {
                activeMainTarget = ResolveCountryGroupOrReject(config.HotspotLteMode, MainLteGroup, MainNormalGroup, _countryLteGroupNames, _countryGroupNames);
            }
            if (activeMainTarget == "REJECT" && !_countryGroupNames.Contains(MainNormalGroup) && !_countryLteGroupNames.Contains(MainLteGroup))
            {
                _warnings.Add(AppLocalization.F("mihomo.warn.countryNoServers", _mainCc));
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
            foreach (string g in _countryGroupNames)
            {
                AddMainOption(g);
            }

            foreach (string g in _countryLteGroupNames)
            {
                AddMainOption(g);
            }

            foreach (ServerNode n in nodes)
            {
                AddMainOption(n.Name);
            }

            _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = "MAIN-VPN",
                ["type"] = "select",
                ["proxies"] = mainOptions
            });
            return activeMainTarget;
        }

        private void AddProbeGroups(int portCount)
        {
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

            int probeGroupCount = Math.Max(1, portCount);
            for (int slot = 0; slot < probeGroupCount; slot++)
            {
                _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = GetProbeSelectGroupName(slot),
                    ["type"] = "select",
                    ["hidden"] = true,
                    ["proxies"] = new List<string>(probeOptions)
                });
            }
        }

        private (string? ActiveNode, bool HasValidNode) AddGeminiGroup()
        {
            string? activeSmartGoogleAiNode = null;
            bool smartGoogleAiHasValidNode = false;
            if (config.GeminiCalibrationEnabled)
            {
                List<string> smartProxies = [];
                if (!string.IsNullOrWhiteSpace(config.GeminiCalibrationActiveNode) &&
                    _nodesByName.TryGetValue(config.GeminiCalibrationActiveNode, out ServerNode? smartNode) && smartNode.Chain == null)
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
                    if (n.Chain == null && !string.IsNullOrWhiteSpace(n.Name))
                    {
                        smartProxies.Add(n.Name);
                    }
                }

                smartProxies = [.. smartProxies.Distinct(StringComparer.Ordinal)];
                _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = SmartGoogleAiGroupName,
                    ["type"] = "select",
                    ["proxies"] = smartProxies
                });
            }
            return (activeSmartGoogleAiNode, smartGoogleAiHasValidNode);
        }

        private void AddSystemRoutes(string activeMainTarget, string? activeSmartGoogleAiNode)
        {
            _rules.Select("MAIN-VPN", activeMainTarget, activeMainTarget == "DIRECT" ? "none" : "REJECT",
                activeMainTarget switch { "DIRECT" => "mainOff", "REJECT" => "reasonUnavailable", _ => null });
            foreach (var selector in _proxyGroups.Where(g => g["name"] is FaceitMoscowGroupName or FaceitFarUdpGroupName))
            {
                string group = (string)selector["name"]!;
                _rules.Select(group, selector["type"] is "select" ? ((List<string>)selector["proxies"]!)[0] : group, "REJECT");
            }
            _rules.Select(SmartGoogleAiGroupName, activeSmartGoogleAiNode ?? "REJECT", "REJECT");
            _rules.Add("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve");
            _rules.Add("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve");
            _rules.Add("IP-CIDR,224.0.0.0/4,DIRECT,no-resolve");
            _rules.Add("IP-CIDR,255.255.255.255/32,DIRECT,no-resolve");
            if (config.Ipv6Enabled)
            {
                _rules.Add("IP-CIDR6,::1/128,DIRECT,no-resolve");
                _rules.Add("IP-CIDR6,fe80::/10,DIRECT,no-resolve");
                _rules.Add("IP-CIDR6,ff00::/8,DIRECT,no-resolve");
            }
        }

        private HashSet<string> AddServiceRoutes(string faceitMoscowTarget, string faceitFarTarget, bool wfpGuardActive)
        {
            FaceitPreset faceitPreset = PresetCatalog.Faceit;
            if (config.FaceitMoscowWhitelistEnabled)
            {
                // Placed immediately after loopback/link-local rules and strictly above all user tunnels
                // (including FACEIT service process and site domain).
                _rules.Source = RouteSource.Faceit;
                foreach (var expression in BuildFaceitMoscowWhitelistRules(faceitMoscowTarget, faceitFarTarget, faceitPreset))
                    _rules.Add(expression);
            }

            _rules.Source = RouteSource.System;
            var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!wfpGuardActive)
            {
                foreach (string h in config.SubscriptionHosts)
                {
                    string normHost = NormalizeDomain(h);
                    if (!string.IsNullOrWhiteSpace(normHost))
                    {
                        hosts.Add(normHost);
                    }
                }
                if (Uri.TryCreate(config.SubscriptionUrl, UriKind.Absolute, out var subUri) && !string.IsNullOrWhiteSpace(subUri.Host))
                {
                    string normSubHost = NormalizeDomain(subUri.IdnHost);
                    if (!string.IsNullOrWhiteSpace(normSubHost))
                    {
                        hosts.Add(normSubHost);
                    }
                }
                foreach (var host in hosts)
                {
                    _rules.Add($"DOMAIN,{host},DIRECT");
                }
            }

            _rules.Source = RouteSource.Gemini;
            if (config.GeminiCalibrationEnabled)
            {
                foreach (string proc in SmartGoogleAiProcesses)
                {
                    _rules.Add($"PROCESS-NAME,{proc},{SmartGoogleAiGroupName}");
                }

                foreach (string domain in SmartGoogleAiDomains)
                {
                    _rules.Add($"DOMAIN-SUFFIX,{domain},{SmartGoogleAiGroupName}");
                }
            }
            return hosts;
        }

        private string AddLocalRoutes()
        {
            _rules.Source = RouteSource.Local;
            // Private LAN bypass + final fallback
            _rules.Add("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve");
            _rules.Add("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve");
            _rules.Add("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve");
            if (config.Ipv6Enabled)
            {
                _rules.Add("IP-CIDR6,fc00::/7,DIRECT,no-resolve");
            }
            // Chrome may fail with ERR_QUIC_PROTOCOL_ERROR when the exit cannot carry QUIC.
            // Leave explicit rules and LAN alone. HTTPS over TCP still follows the normal route.
            string chromeTarget = ChromeTarget(config.MainVpnEnabled, config.ChromeCompatibilityEnabled);
            _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = ChromeUdpGroup,
                ["type"] = "select",
                ["hidden"] = true,
                ["proxies"] = chromeTarget == "REJECT"
                    ? new List<string> { "REJECT", "MAIN-VPN" }
                    : new List<string> { "MAIN-VPN", "REJECT" }
            });
            _rules.Select(ChromeUdpGroup, chromeTarget, "none");
            _rules.Add($"AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chrome.exe)),{ChromeUdpGroup}");
            return chromeTarget;
        }

        private void AddTunnel(TunnelRule tunnel, Resolvers dns)
        {
            if (!CoreConfigSchema.IsValidTunnelId(tunnel.Id))
            {
                throw new InvalidOperationException(AppLocalization.T("routing.invalidTunnelId"));
            }

            string groupName = $"TUNNEL_{tunnel.Id}";
            bool mandatoryChain = tunnel.RouteMode == TunnelRouteMode.PinnedServer && !string.IsNullOrEmpty(tunnel.TargetKey) &&
                (UserChains.IsChain(tunnel.TargetKey) || _nodesByName.TryGetValue(tunnel.TargetKey, out var pinned) &&
                    UserChains.RequiresHop(pinned));
            var (tunnelProxies, tunnelCountryCode, isBlockedKillSwitch, tunnelWarning) =
                ResolveTunnelTargets(tunnel, mandatoryChain);
            if (!mandatoryChain && !tunnel.AlwaysOn)
            {
                if (!config.MainVpnEnabled)
                {
                    tunnelProxies = ["DIRECT", .. tunnelProxies];
                    isBlockedKillSwitch = false;
                }
                else if (!tunnel.Recovery.Enabled && !tunnelProxies.Contains("DIRECT", StringComparer.Ordinal))
                {
                    tunnelProxies.Add("DIRECT");
                }
            }

            tunnelProxies = [.. tunnelProxies.Where(p => !string.IsNullOrWhiteSpace(p)).Distinct(StringComparer.Ordinal)];

            _proxyGroups.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["name"] = groupName,
                ["type"] = "select",
                ["proxies"] = tunnelProxies
            });

            string effectiveTarget = tunnelProxies.FirstOrDefault() ?? "DIRECT";
            _tunnelStatuses[tunnel.Id] = new TunnelRuntimeStatus
            {
                TunnelId = tunnel.Id,
                EffectiveTarget = effectiveTarget,
                IsBlockedKillSwitch = isBlockedKillSwitch,
                Warning = tunnelWarning
            };

            string fallbackTarget = tunnel.RouteMode switch
            {
                TunnelRouteMode.Direct => "none",
                TunnelRouteMode.PinnedServer when !mandatoryChain && !tunnel.KillSwitch && !tunnel.Recovery.Enabled =>
                    ResolveCountryGroupOrReject(config.HotspotLteMode, MainLteGroup, MainNormalGroup, _countryLteGroupNames, _countryGroupNames),
                _ => "REJECT"
            };
            _rules.Select(groupName, effectiveTarget, effectiveTarget == "DIRECT" ? "none" : fallbackTarget,
                effectiveTarget == "DIRECT" && tunnel.RouteMode != TunnelRouteMode.Direct ? "mainOff" :
                effectiveTarget == "REJECT" && tunnel.RouteMode != TunnelRouteMode.Block ? "reasonUnavailable" : null);

            var normalizedDomains = AddTunnelRules(tunnel, groupName);
            if (normalizedDomains.Count == 0) return;
            bool isVpnMode = tunnel.RouteMode is TunnelRouteMode.PinnedServer or TunnelRouteMode.CountryAuto or TunnelRouteMode.MoscowAuto or TunnelRouteMode.MainVpn;
            List<string>? dnsServers = null;
            if (tunnel.RouteMode == TunnelRouteMode.Direct ||
                (tunnel.RouteMode == TunnelRouteMode.MainVpn && !config.MainVpnEnabled) ||
                (!mandatoryChain && !tunnel.AlwaysOn && !config.MainVpnEnabled))
            {
                dnsServers = [.. dns.Direct];
            }
            else if (mandatoryChain || isVpnMode && !isBlockedKillSwitch && effectiveTarget is not "DIRECT" and not "REJECT")
            {
                string policyGroup = tunnel.RouteMode == TunnelRouteMode.MainVpn ? "MAIN-VPN" : groupName;
                bool useRegionalTunnelFallback =
                    !string.IsNullOrWhiteSpace(dns.Regional.TunnelCountryCode) &&
                    !string.IsNullOrWhiteSpace(dns.Regional.TunnelFallbackResolver) &&
                    string.Equals(tunnelCountryCode, dns.Regional.TunnelCountryCode, StringComparison.OrdinalIgnoreCase);
                dnsServers = [.. dns.Vpn.Select(s => $"{s}#{policyGroup}")];
                if (useRegionalTunnelFallback)
                {
                    dnsServers.Add($"{dns.Regional.TunnelFallbackResolver}#{policyGroup}");
                }
            }

            if (dnsServers is not null) _rules.TunnelDns(groupName, dnsServers);
        }

        private (List<string> Proxies, string? CountryCode, bool Blocked, string? Warning)
            ResolveTunnelTargets(TunnelRule tunnel, bool mandatoryChain)
        {
            if (RecoveryRoute.Create(config, nodes, tunnel) is { } route)
            {
                if (config.MainVpnEnabled || tunnel.AlwaysOn) _recoveryRoutes.Add(route);
                var options = route.Options();
                bool blocked = options[0] == "REJECT";
                return (options, route.Eligible.FirstOrDefault(n => n.Name == options[0])?.CountryCode,
                    blocked, blocked ? AppLocalization.T(route.Policy.Restricted ? "recovery.none" : "recovery.unavailable") : null);
            }
            List<string> tunnelProxies = [];
            bool isBlockedKillSwitch = false;
            string? tunnelWarning = null;
            string? tunnelCountryCode = null;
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
                    if (_cleanMoscowNames.Count > 0)
                    {
                        tunnelProxies.Add("MOSCOW-AUTO");
                        foreach (string mName in _cleanMoscowNames)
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
                        _nodesByName.TryGetValue(tunnel.TargetKey, out ServerNode? pinnedNode))
                    {
                        if (GamingProtocolChanged(pinnedNode))
                        {
                            tunnelProxies.Add("REJECT");
                            isBlockedKillSwitch = true;
                            tunnelWarning = AppLocalization.F("mihomo.warn.tunnelGamingProtocolChanged", tunnel.Name);
                            _warnings.Add(tunnelWarning);
                            break;
                        }
                        tunnelProxies.Add(pinnedNode.Name);
                        tunnelCountryCode = pinnedNode.CountryCode;
                    }
                    else if (mandatoryChain || tunnel.KillSwitch)
                    {
                        tunnelProxies.Add("REJECT");
                        isBlockedKillSwitch = true;
                        tunnelWarning = AppLocalization.F("mihomo.warn.tunnelPinnedKillSwitch", tunnel.Name);
                        _warnings.Add(tunnelWarning);
                    }
                    else
                    {
                        string fallback = ResolveCountryGroupOrReject(config.HotspotLteMode, MainLteGroup, MainNormalGroup, _countryLteGroupNames, _countryGroupNames);
                        tunnelProxies.Add(fallback);
                        isBlockedKillSwitch = fallback == "REJECT";
                        tunnelWarning = AppLocalization.F("mihomo.warn.tunnelPinnedFallback", tunnel.Name, fallback);
                        _warnings.Add(tunnelWarning);
                    }
                    break;

                case TunnelRouteMode.CountryAuto:
                    string cc = string.IsNullOrWhiteSpace(tunnel.TargetKey)
                        ? _mainCc
                        : tunnel.TargetKey.Trim().ToUpperInvariant();
                    tunnelCountryCode = cc;
                    string targetGroup = ResolveCountryGroupOrReject(
                        config.HotspotLteMode,
                        $"COUNTRY_LTE_{cc}",
                        $"COUNTRY_{cc}",
                        _countryLteGroupNames,
                        _countryGroupNames);
                    tunnelProxies.Add(targetGroup);
                    if (targetGroup == "REJECT")
                    {
                        isBlockedKillSwitch = true;
                        tunnelWarning = AppLocalization.F("mihomo.warn.tunnelCountryNoServers", tunnel.Name, cc);
                        _warnings.Add(tunnelWarning);
                    }
                    break;
            }

            return (tunnelProxies, tunnelCountryCode, isBlockedKillSwitch, tunnelWarning);
        }

        private List<string> AddTunnelRules(TunnelRule tunnel, string groupName)
        {
            List<string> normalizedProcs = NormalizeDistinct(tunnel.Processes, NormalizeProcessName);
            List<string> normalizedDomains = NormalizeDistinct(tunnel.Domains, NormalizeDomain);
            List<string> normalizedCidrs = NormalizeDistinct(tunnel.IpCidrs, NormalizeIpCidr);

            foreach (string path in tunnel.ProcessPaths.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                string normalized = CoreConfigSchema.NormalizeProcessPath(path);
                if (normalized.Length == 0) throw new ArgumentException(AppLocalization.T("routing.invalidProcessEntry"));
                _rules.Add($"PROCESS-PATH,{normalized},{groupName}");
            }

            foreach (string proc in normalizedProcs)
            {
                _rules.Add($"PROCESS-NAME,{proc},{groupName}");
            }

            foreach (string domain in normalizedDomains)
            {
                _rules.Add($"DOMAIN-SUFFIX,{domain},{groupName}");
            }

            foreach (string cidr in normalizedCidrs)
            {
                string cidrRuleType = cidr.Contains(':', StringComparison.Ordinal) ? "IP-CIDR6" : "IP-CIDR";
                _rules.Add($"{cidrRuleType},{cidr},{groupName},no-resolve");
            }
            return normalizedDomains;
        }

        private List<string> CompileDns(
            Resolvers dns, bool smartGoogleAiHasValidNode, string faceitMoscowTarget, string faceitFarTarget)
        {
            FaceitPreset faceitPreset = PresetCatalog.Faceit;
            string primaryVpnDns = dns.Vpn.FirstOrDefault() ?? "https://1.1.1.1/dns-query";
            // Attach resolver candidates. RoutePlan resolves overlaps in actual match order.
            if (config.GeminiCalibrationEnabled && smartGoogleAiHasValidNode)
            {
                List<string> smartDns = [$"{primaryVpnDns}#{SmartGoogleAiGroupName}"];
                foreach (string domain in SmartGoogleAiDomains)
                {
                    _rules.PresetDns(RouteSource.Gemini, domain, smartDns);
                }
            }

            if (config.FaceitMoscowWhitelistEnabled)
            {
                foreach (string directDomain in faceitPreset.DirectDomains)
                {
                    _rules.PresetDns(RouteSource.Faceit, directDomain, new List<string>(dns.Direct));
                }

                if (faceitMoscowTarget != "REJECT")
                {
                    List<string> moscowDns;
                    if (string.Equals(faceitMoscowTarget, FaceitDirectTarget, StringComparison.Ordinal))
                    {
                        moscowDns = new List<string>(dns.Direct);
                    }
                    else
                    {
                        moscowDns = [$"{primaryVpnDns}#{faceitMoscowTarget}"];
                        if (!string.IsNullOrWhiteSpace(faceitPreset.MoscowDnsFallbackResolver))
                        {
                            moscowDns.Add($"{faceitPreset.MoscowDnsFallbackResolver}#{faceitMoscowTarget}");
                        }
                    }

                    _rules.PresetDns(RouteSource.Faceit, faceitPreset.SiteDomain, moscowDns);
                    _rules.PresetDns(RouteSource.Faceit, faceitPreset.MoscowPingDomain, moscowDns);
                }
                if (!string.Equals(faceitFarTarget, "REJECT", StringComparison.Ordinal))
                {
                    _rules.PresetDns(RouteSource.Faceit, faceitPreset.GlobalPingDomain, [$"{primaryVpnDns}#{faceitFarTarget}"]);
                }
            }
            List<string> defaultResolvers = config.MainVpnEnabled
                ? dns.Vpn.Select(s => $"{s}#MAIN-VPN").ToList()
                : new List<string>(dns.Direct);
            _rules.CompileDns(dns.GuardActive ? [] : dns.Regional.Domains, dns.Direct, defaultResolvers);
            return defaultResolvers;
        }

        private Dictionary<string, object?> BuildDnsConfig(
            Resolvers dns, HashSet<string> hosts, List<string> defaultResolvers)
        {
            DnsPresetsCatalog dnsCatalog = PresetCatalog.Dns;
            FaceitPreset faceitPreset = PresetCatalog.Faceit;
            Dictionary<string, object?> dnsConfig = new(StringComparer.Ordinal)
            {
                ["enable"] = true,
                ["ipv6"] = config.Ipv6Enabled,
                ["enhanced-mode"] = config.DnsFakeIpEnabled ? "fake-ip" : "redir-host",
                ["respect-rules"] = true,
                ["default-nameserver"] = dns.Bootstrap,
                ["proxy-server-nameserver"] = dns.GuardActive
                    ? GuardProtocol.Resolvers.Select(ip => $"https://{ip}/dns-query#DIRECT").ToList()
                    : new List<string>(dns.Direct),
                ["direct-nameserver"] = new List<string>(dns.Direct),
                ["direct-nameserver-follow-policy"] = true,
                ["nameserver"] = defaultResolvers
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

                foreach (string directDomain in _rules.DirectDomains)
                {
                    AddFakeIpFilter($"+.{directDomain}");
                }

                if (fakeIpFilter.Count > 0)
                {
                    dnsConfig["fake-ip-filter"] = fakeIpFilter;
                }
            }

            if (_rules.DnsPolicy.Count > 0)
            {
                dnsConfig["nameserver-policy"] = _rules.DnsPolicy;
            }
            return dnsConfig;
        }

        private string? ResolveInterface(string? overrideInterfaceName, bool preferredInterfaceIsUp)
        {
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
                    _warnings.Add(AppLocalization.F("mihomo.warn.adapterDisconnected", config.PreferredHotspotInterface));
                }
            }
            return effectiveInterfaceName;
        }

        private Dictionary<string, object> AddSmartRules(bool usableMain)
        {
            // Inline data works in both the user and LocalSystem work directories.
            // Match only after explicit policies, including every tunnel's Kill-Switch selector.
            Dictionary<string, object> providers = new();
            _rules.Source = RouteSource.Smart;
            void AddList(string name, SmartList? list, string target)
            {
                if (list is null) return;
                providers[name] = new Dictionary<string, object>
                {
                    ["type"] = "inline", ["behavior"] = "domain", ["payload"] = list.Domains
                };
                _rules.SmartDomains[name] = list.Domains;
                _rules.Add($"RULE-SET,{name},{target}");
            }
            if (usableMain && config.AdBlockEnabled)
                AddList("carbon-ads", config.SmartLists.AdBlock, "REJECT");
            if (usableMain && config.RuDirectEnabled && !config.GuardEnabled)
                AddList("carbon-ru", config.SmartLists.RuDirect, "DIRECT");
            return providers;
        }

        private string SerializeWithFallback(
            Dictionary<string, object?> root, HashSet<string> definedProxyNames,
            Dictionary<string, object> providers, bool usableMain, int beforeSmart)
        {
            // Only traffic left over after CarbonVPN's policies can reach subscription rules.
            var plans = nodes.Select(n => n.Routing).OfType<ClashRouting>().Distinct().ToArray();
            int baseGroups = _proxyGroups.Count, baseRules = _rules.Count, baseWarnings = _warnings.Count;
            string Serialize(bool applyClashRules, bool applyApprovedHeaderRules)
            {
                List<string> imported = [];
                foreach (var plan in plans)
                    plan.Append(applyClashRules, applyApprovedHeaderRules, config.GuardEnabled, _proxyGroups, imported, _warnings);
                _rules.Source = RouteSource.Subscription;
                foreach (var expression in imported) _rules.Add(expression);
                _rules.Source = RouteSource.Default;
                // A fixed CS2 exit is deliberately below every explicit route.
                // Keep it off dynamic groups for the entire match. Missing
                // credentials, lost UDP support or a stricter policy fail closed.
                if (config.GameServer != null)
                {
                    _rules.Add($"PROCESS-NAME,cs2.exe,{GameRoutes.Target(config, nodes)}", RouteChange.Game);
                }
                // This opt-in exception is less specific than all prior policies,
                // including user tunnels, blocked sites and provider rules.
                int zapret = ZapretAccess.EffectiveMode(config, config.RunningZapret);
                if (zapret != 0)
                {
                    foreach (var domain in ZapretBundle.Hosts(zapret))
                        _rules.Add($"DOMAIN-SUFFIX,{domain},DIRECT", RouteChange.Zapret);
                    if ((zapret & ZapretBundle.Voice) != 0)
                        foreach (var process in ZapretBundle.VoiceApps) _rules.Add($"PROCESS-NAME,{process},DIRECT", RouteChange.Zapret);
                }
                _rules.Add("MATCH,MAIN-VPN");

                var expressions = _rules.Rules.Select(r => r.Expression).ToList();
                root["rules"] = expressions;
                ValidateRoutes(definedProxyNames, _proxyGroups, providers, expressions);
                return YamlSerializer.Serialize(root);
            }

            bool applyClashRules = config.ProviderRulesEnabled && usableMain;
            bool applyApprovedHeaderRules = usableMain;
            string yaml = Serialize(applyClashRules, applyApprovedHeaderRules);
            // Respect the escaped JSON pipe budget. Never sacrifice explicit policies.
            bool TooLarge() => yaml.Length > CoreProtocol.MaxRequestBytes / 6 &&
                JsonEncodedText.Encode(yaml).EncodedUtf8Bytes.Length > CoreProtocol.MaxRequestBytes - 4096;
            void ResetPlans(int keepRules)
            {
                _proxyGroups.RemoveRange(baseGroups, _proxyGroups.Count - baseGroups);
                _rules.Truncate(keepRules);
                _warnings.RemoveRange(baseWarnings, _warnings.Count - baseWarnings);
            }
            if ((applyClashRules || applyApprovedHeaderRules) && TooLarge())
            {
                ResetPlans(baseRules);
                _warnings.Add(AppLocalization.T("mihomo.warn.providerRulesSizeLimit"));
                baseWarnings = _warnings.Count;
                yaml = Serialize(false, false);
            }
            if (providers.Count != 0 && TooLarge())
            {
                ResetPlans(beforeSmart);
                root.Remove("rule-providers");
                providers.Clear();
                _rules.SmartDomains.Clear();
                _warnings.Add(AppLocalization.T("mihomo.warn.smartRulesSizeLimit"));
                yaml = Serialize(false, false);
            }
            return yaml;
        }
    }
}
