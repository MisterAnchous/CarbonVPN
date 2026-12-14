using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Parses Mihomo YAML proxy entries into structured <see cref="ServerNode"/> objects,
/// detects countries/badges, builds country summaries, and selects clean Moscow nodes.
/// </summary>
public static partial class NodeCatalog
{
    private static readonly HashSet<string> SupportedProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "vless",
        "hysteria2",
        "hy2",
        "hysteria",
        "trojan",
        "vmess",
        "shadowsocks",
        "ss",
        "ssr",
        "tuic",
        "wireguard",
        "socks5",
        "http",
        "anytls",
        "mieru",
        "masque",
        "ssh",
        "snell",
        "shadowquic",
        "sudoku",
        "trusttunnel",
        "gost-relay",
        "openvpn"
    };

    private static readonly HashSet<string> NonRoutableHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "localhost"
    };

    public static List<ServerNode> ParseNodes(
        IEnumerable<Dictionary<string, object?>> rawProxies,
        string? sourceFormat = null,
        ProviderHeuristicsProfile? heuristics = null) =>
        ParseNodes(rawProxies, sourceFormat, heuristics, report: null, maxNodes: SubscriptionImportLimits.Default.MaxNodeCount);

    internal static List<ServerNode> ParseNodes(
        IEnumerable<Dictionary<string, object?>> rawProxies,
        string? sourceFormat,
        ProviderHeuristicsProfile? heuristics,
        SubscriptionValidationReport? report,
        int maxNodes = 2_000)
    {
        ProviderHeuristicsCatalog catalog = PresetCatalog.ProviderHeuristics;
        ProviderHeuristicsProfile profile = heuristics ?? catalog.EffectiveDefault;
        Regex? lteMultRegex = profile.CompiledLteMultiplierRegex;

        List<ServerNode> result = [];
        HashSet<string> seenNames = new(StringComparer.Ordinal);
        string currentSection = catalog.DefaultSectionTitle;
        int subIndex = 0;

        foreach (Dictionary<string, object?> source in rawProxies)
        {
            if (source is null)
            {
                report?.RecordInvalidNode();
                continue;
            }

            string name = GetString(source, "name").Trim();
            string rawProtocol = GetString(source, "type").Trim().ToLowerInvariant();
            string protocol = CanonicalizeProtocol(rawProtocol);

            if (profile.TryDetectSectionDivider(name, out string? nextSection))
            {
                if (!string.IsNullOrWhiteSpace(nextSection))
                {
                    currentSection = nextSection;
                }
                continue;
            }

            (string server, int port, bool hasTopLevelServer) = ExtractEndpoint(source, protocol);

            if (IsPlaceholderOrInvalid(name, protocol, server, port, profile))
            {
                if (report is not null && !profile.IsDividerOrPlaceholderName(name))
                {
                    if (!string.IsNullOrWhiteSpace(protocol) && !SupportedProtocols.Contains(protocol))
                    {
                        report.RecordUnsupportedProtocol(rawProtocol);
                    }
                    else
                    {
                        report.RecordInvalidNode();
                    }
                }
                continue;
            }

            Dictionary<string, object?> rawCopy = new(source, StringComparer.Ordinal)
            {
                ["name"] = name,
                ["type"] = protocol
            };
            if (hasTopLevelServer)
            {
                rawCopy["server"] = server;
            }

            NormalizeProtocolFields(protocol, rawCopy);

            if ((!rawCopy.ContainsKey("udp") || rawCopy["udp"] is null) && ShouldDefaultUdp(protocol, rawCopy))
            {
                rawCopy["udp"] = true;
            }

            if (protocol is "wireguard" or "masque" && !TunnelProfileValidation.ValidTransport(protocol, rawCopy) ||
                !CoreConfigSchema.TrySanitizeProxyObject(protocol, rawCopy, out Dictionary<string, object?> sanitizedProxy, out int droppedParams) ||
                !TunnelProfileValidation.ValidateAndNormalize(protocol, sanitizedProxy))
            {
                report?.RecordSchemaRejected();
                continue;
            }

            if (!seenNames.Add(name))
            {
                report?.RecordDuplicateNode();
                continue;
            }

            if (result.Count >= maxNodes)
            {
                report?.RecordTruncatedNode();
                continue;
            }

            if (droppedParams > 0)
            {
                report?.RecordSkippedParameters(droppedParams);
            }

            (string countryCode, string countryNameRu) = DetectCountry(name, profile);
            Match? multMatch = lteMultRegex?.Match(name);
            string? lteMult = multMatch is { Success: true }
                ? multMatch.Groups[1].Value.ToUpperInvariant()
                : null;

            result.Add(new ServerNode
            {
                Name = name,
                CountryCode = countryCode,
                CountryNameRu = countryNameRu,
                Protocol = protocol,
                SourceFormat = sourceFormat,
                Server = server,
                Port = port,
                IsGaming = ProviderHeuristicsProfile.ContainsToken(name, profile.GamingTokens, ordinalCaseSensitive: true),
                IsAiReady = ProviderHeuristicsProfile.ContainsToken(name, profile.AiReadyTokens, ordinalCaseSensitive: true),
                IsAdFreeYt = ProviderHeuristicsProfile.ContainsToken(name, profile.AdFreeYtTokens, ordinalCaseSensitive: true),
                IsLte = ProviderHeuristicsProfile.ContainsToken(name, profile.LteTokens),
                LteMultiplier = lteMult,
                IsAuto = ProviderHeuristicsProfile.ContainsToken(name, profile.AutoTokens),
                IsBridge = ProviderHeuristicsProfile.ContainsToken(name, profile.BridgeTokens),
                IsTorrentFriendly = ProviderHeuristicsProfile.ContainsToken(name, profile.TorrentTokens),
                SubscriptionIndex = subIndex++,
                Section = currentSection,
                RawProxy = sanitizedProxy
            });
        }

        return result;
    }

    public static bool IsPlaceholderOrInvalid(
        string name,
        string protocol,
        string server,
        int port,
        ProviderHeuristicsProfile? heuristics = null)
    {
        if (string.IsNullOrWhiteSpace(name) ||
            string.IsNullOrWhiteSpace(protocol) ||
            string.IsNullOrWhiteSpace(server) ||
            port is <= 0 or > 65535)
        {
            return true;
        }

        if (!SupportedProtocols.Contains(protocol))
        {
            return true;
        }

        if (NonRoutableHosts.Contains(server))
        {
            return true;
        }

        ProviderHeuristicsProfile profile = heuristics ?? PresetCatalog.ProviderHeuristics.EffectiveDefault;
        return profile.IsDividerOrPlaceholderName(name);
    }

    public static (string Code, string NameRu) DetectCountry(string name, ProviderHeuristicsProfile? heuristics = null)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return ("OTHER", "Другие");
        }

        ProviderHeuristicsCatalog catalog = PresetCatalog.ProviderHeuristics;
        ProviderHeuristicsProfile profile = heuristics ?? catalog.EffectiveDefault;

        string? flagIso = TryExtractRegionalFlagIso(name);
        if (!string.IsNullOrEmpty(flagIso))
        {
            CountryRulePreset? matchedRule = catalog.CountryRules.FirstOrDefault(r =>
                string.Equals(r.Code, flagIso, StringComparison.OrdinalIgnoreCase));
            if (matchedRule is not null)
            {
                return (matchedRule.Code, matchedRule.NameRu);
            }

            string cleanRu = ExtractCleanCountryTitle(name, flagIso);
            return (flagIso, cleanRu);
        }

        foreach (CountryRulePreset rule in catalog.CountryRules)
        {
            foreach (string flag in rule.Flags)
            {
                if (name.Contains(flag, StringComparison.Ordinal))
                {
                    return (rule.Code, rule.NameRu);
                }
            }
        }

        foreach (CountryRulePreset rule in catalog.CountryRules)
        {
            foreach (string keyword in rule.Keywords)
            {
                if (name.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                {
                    return (rule.Code, rule.NameRu);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(profile.AutoFallbackCountryCode) &&
            ProviderHeuristicsProfile.ContainsToken(name, profile.AutoTokens))
        {
            return (profile.AutoFallbackCountryCode, profile.AutoFallbackCountryNameRu ?? profile.AutoFallbackCountryCode);
        }

        return ("OTHER", "Другие");
    }

    private static string? TryExtractRegionalFlagIso(string text)
    {
        int first = -1;
        foreach (System.Text.Rune rune in text.EnumerateRunes())
        {
            if (rune.Value is >= 0x1F1E6 and <= 0x1F1FF)
            {
                if (first < 0)
                {
                    first = rune.Value - 0x1F1E6;
                }
                else
                {
                    int second = rune.Value - 0x1F1E6;
                    return string.Create(2, (first, second), static (span, state) =>
                    {
                        span[0] = (char)('A' + state.first);
                        span[1] = (char)('A' + state.second);
                    });
                }
            }
            else
            {
                first = -1;
            }
        }

        return null;
    }

    private static string ExtractCleanCountryTitle(string rawName, string fallbackIso)
    {
        StringBuilder sb = new(rawName.Length);
        foreach (System.Text.Rune rune in rawName.EnumerateRunes())
        {
            if (rune.Value is (>= 0x1F1E6 and <= 0x1F1FF) or 0xFE0E or 0xFE0F or 0x200D ||
                rune.Value is 0x1F3AE or 0x2B50 or 0x26A1 or 0x1F48E or 0x2705)
            {
                continue;
            }
            sb.Append(rune.ToString());
        }

        string s = sb.ToString();
        int pipe = s.IndexOf('|');
        if (pipe >= 0) s = s[..pipe];
        int hash = s.IndexOf('#');
        if (hash >= 0) s = s[..hash];
        int bracket = s.IndexOf('[');
        if (bracket >= 0) s = s[..bracket];
        int paren = s.IndexOf('(');
        if (paren >= 0) s = s[..paren];

        s = Regex.Replace(s, @"(?i)\b(?:0\.1X|0\.5X|1X|LTE|Авто)\b", " ");
        s = s.Replace(" - ", " ").Trim(' ', '-', '—', '№');
        s = Regex.Replace(s, @"\s+\d+$", string.Empty);
        s = Regex.Replace(s, @"\s{2,}", " ").Trim();

        return string.IsNullOrWhiteSpace(s) ? fallbackIso : s;
    }

    public static List<CountrySummary> BuildCountries(IEnumerable<ServerNode> nodes)
    {
        IReadOnlyList<string> preferredOrder = PresetCatalog.ProviderHeuristics.PreferredCountryOrder;
        Dictionary<string, int> orderIndex = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < preferredOrder.Count; i++)
        {
            orderIndex[preferredOrder[i]] = i;
        }

        List<CountrySummary> summaries = [];
        foreach (IGrouping<string, ServerNode> group in nodes.Where(n => n.Chain == null).GroupBy(n => n.CountryCode, StringComparer.OrdinalIgnoreCase))
        {
            List<ServerNode> list = [.. group];
            if (list.Count == 0)
            {
                continue;
            }

            List<ServerNode> nonLte = [.. list.Where(n => !n.IsLte)];
            List<ServerNode> lte = [.. list.Where(n => n.IsLte)];

            ServerNode? recommended = PickBestNode(nonLte) ?? PickBestNode(list);
            ServerNode? recommendedLte = PickBestNode(lte);

            int? bestPing = list
                .Where(n => n.PingMs is > 0)
                .Select(n => n.PingMs)
                .Min();

            summaries.Add(new CountrySummary
            {
                CountryCode = group.Key,
                CountryNameRu = list[0].CountryNameRu,
                NodeCount = list.Count,
                LteNodeCount = lte.Count,
                BestPingMs = bestPing,
                HasAiReady = list.Any(n => n.IsAiReady),
                HasGaming = list.Any(n => n.IsGaming),
                HasAdFreeYt = list.Any(n => n.IsAdFreeYt),
                RecommendedServer = recommended?.Name ?? string.Empty,
                RecommendedLteServer = recommendedLte?.Name
            });
        }

        summaries.Sort((a, b) =>
        {
            int idxA = orderIndex.TryGetValue(a.CountryCode, out int oa) ? oa : int.MaxValue;
            int idxB = orderIndex.TryGetValue(b.CountryCode, out int ob) ? ob : int.MaxValue;
            int cmp = idxA.CompareTo(idxB);
            if (cmp != 0)
            {
                return cmp;
            }

            if (a.CountryCode == "OTHER" && b.CountryCode != "OTHER")
            {
                return 1;
            }

            if (b.CountryCode == "OTHER" && a.CountryCode != "OTHER")
            {
                return -1;
            }

            return string.Compare(a.CountryCode, b.CountryCode, StringComparison.OrdinalIgnoreCase);
        });

        return summaries;
    }

    public static List<ServerNode> GetCleanMoscowNodes(
        IEnumerable<ServerNode> nodes,
        bool lteMode,
        ProviderHeuristicsProfile? heuristics = null)
    {
        ProviderHeuristicsProfile profile = heuristics ?? PresetCatalog.ProviderHeuristics.EffectiveDefault;
        IReadOnlyList<string> matchKeywords = profile.MoscowMatchKeywords;
        IReadOnlyList<string> excludedCities = profile.MoscowExcludedCities;

        List<ServerNode> moscowAll =
        [
            .. nodes.Where(n =>
            {
                if (n.Chain != null) return false;
                bool hasMoscow = matchKeywords.Any(k => n.DisplayName.Contains(k, StringComparison.OrdinalIgnoreCase));
                if (!hasMoscow)
                {
                    return false;
                }

                if (n.CountryCode != "RU" &&
                    !matchKeywords.Any(k => k.Length >= 4 && n.DisplayName.Contains(k, StringComparison.OrdinalIgnoreCase)))
                {
                    return false;
                }

                foreach (string excluded in excludedCities)
                {
                    if (n.DisplayName.Contains(excluded, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                }

                return true;
            })
        ];

        List<ServerNode> filtered = lteMode
            ? [.. moscowAll.Where(n => n.IsLte)]
            : [.. moscowAll.Where(n => !n.IsLte)];

        if (filtered.Count == 0 && lteMode)
        {
            filtered = [.. moscowAll.Where(n => !n.IsLte)];
        }

        return [.. filtered.OrderByDescending(ScoreNode)];
    }

    private static ServerNode? PickBestNode(List<ServerNode> candidates)
    {
        if (candidates.Count == 0)
        {
            return null;
        }

        return candidates
            .OrderByDescending(ScoreNode)
            .ThenBy(n => n.PingMs ?? int.MaxValue)
            .FirstOrDefault();
    }

    private static int ScoreNode(ServerNode node)
    {
        int score = 0;
        if (!node.IsAuto)
        {
            score += 100;
        }

        if (!node.IsBridge)
        {
            score += 50;
        }

        if (node.Protocol is "hysteria2" or "hy2")
        {
            score += 30;
        }
        else if (node.Protocol == "vless")
        {
            if (node.RawProxy.ContainsKey("reality-opts") ||
                string.Equals(GetString(node.RawProxy, "flow"), "xtls-rprx-vision", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(GetString(node.RawProxy, "network"), "xhttp", StringComparison.OrdinalIgnoreCase))
            {
                score += 25;
            }
            else
            {
                score += 15;
            }
        }
        else if (node.Protocol is "anytls" or "tuic" or "shadowquic" or "masque")
        {
            score += 20;
        }
        else if (node.Protocol is "wireguard" or "mieru" or "trusttunnel" or "sudoku")
        {
            score += 15;
        }
        else if (node.Protocol == "trojan")
        {
            score += 10;
        }

        if (node.IsGaming)
        {
            score += 5;
        }

        return score;
    }

    private static string CanonicalizeProtocol(string rawProtocol) => rawProtocol switch
    {
        "hy2" => "hysteria2",
        "shadowsocks" => "ss",
        _ => rawProtocol
    };

    private static void NormalizeProtocolFields(string protocol, Dictionary<string, object?> rawCopy)
    {
        if (protocol == "vless" &&
            string.Equals(GetString(rawCopy, "network"), "splithttp", StringComparison.OrdinalIgnoreCase))
        {
            rawCopy["network"] = "xhttp";
            if (!rawCopy.ContainsKey("xhttp-opts") &&
                rawCopy.TryGetValue("splithttp-opts", out object? splitOpts) &&
                splitOpts is not null)
            {
                rawCopy["xhttp-opts"] = splitOpts;
                rawCopy.Remove("splithttp-opts");
            }
        }
    }

    private static bool ShouldDefaultUdp(string protocol, Dictionary<string, object?> rawCopy) => protocol switch
    {
        "ssh" => false,
        "snell" => GetInt(rawCopy, "version") >= 3,
        "masque" => !string.Equals(GetString(rawCopy, "network"), "h3-l4proxy", StringComparison.OrdinalIgnoreCase),
        _ => true
    };

    private static (string Server, int Port, bool HasTopLevelServer) ExtractEndpoint(
        Dictionary<string, object?> source,
        string protocol)
    {
        string server = GetString(source, "server").Trim();
        int port = GetInt(source, "port");
        bool hasTopLevelServer = !string.IsNullOrWhiteSpace(server);

        if (protocol == "wireguard" && (string.IsNullOrWhiteSpace(server) || port <= 0) &&
            source.TryGetValue("peers", out object? peersObj) &&
            peersObj is List<object?> peersList)
        {
            foreach (object? item in peersList)
            {
                if (item is not Dictionary<string, object?> peer)
                {
                    continue;
                }

                string peerServer = GetString(peer, "server").Trim();
                int peerPort = GetInt(peer, "port");
                if (!string.IsNullOrWhiteSpace(peerServer) && peerPort is > 0 and <= 65535)
                {
                    if (string.IsNullOrWhiteSpace(server))
                    {
                        server = peerServer;
                    }

                    if (port <= 0)
                    {
                        port = peerPort;
                    }

                    break;
                }
            }
        }

        if (protocol == "mieru" && port <= 0)
        {
            if (TryParsePortRangeFirstPort(GetString(source, "port-range"), out int rangeStart))
            {
                port = rangeStart;
            }
        }
        else if (protocol is "hysteria" or "hysteria2" && port <= 0)
        {
            if (TryParseFirstPortFromPortList(GetString(source, "ports"), out int firstPort))
            {
                port = firstPort;
            }
        }

        return (server, port, hasTopLevelServer);
    }

    private static bool TryParsePortRangeFirstPort(string rawRange, out int firstPort)
    {
        firstPort = 0;
        if (string.IsNullOrWhiteSpace(rawRange))
        {
            return false;
        }

        string[] parts = rawRange.Trim().Split('-');
        if (parts.Length != 2)
        {
            return false;
        }

        if (!int.TryParse(parts[0].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int begin) ||
            !int.TryParse(parts[1].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int end))
        {
            return false;
        }

        if (begin is < 1 or > 65535 || end is < 1 or > 65535 || begin > end)
        {
            return false;
        }

        firstPort = begin;
        return true;
    }

    private static bool TryParseFirstPortFromPortList(string rawPorts, out int firstPort)
    {
        firstPort = 0;
        if (string.IsNullOrWhiteSpace(rawPorts))
        {
            return false;
        }

        foreach (string segment in rawPorts.Split([',', '/'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (segment.Contains('-', StringComparison.Ordinal))
            {
                if (TryParsePortRangeFirstPort(segment, out int rangeStart))
                {
                    firstPort = rangeStart;
                    return true;
                }
            }
            else if (int.TryParse(segment, NumberStyles.Integer, CultureInfo.InvariantCulture, out int singlePort) &&
                     singlePort is >= 1 and <= 65535)
            {
                firstPort = singlePort;
                return true;
            }
        }

        return false;
    }

    private static string GetString(Dictionary<string, object?> dict, string key)
    {
        return dict.TryGetValue(key, out object? val) && val is not null
            ? Convert.ToString(val, CultureInfo.InvariantCulture) ?? string.Empty
            : string.Empty;
    }

    private static int GetInt(Dictionary<string, object?> dict, string key)
    {
        if (!dict.TryGetValue(key, out object? val) || val is null)
        {
            return 0;
        }

        return val switch
        {
            int i => i,
            long l when l is >= int.MinValue and <= int.MaxValue => (int)l,
            string s when int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed) => parsed,
            _ => 0
        };
    }
}
