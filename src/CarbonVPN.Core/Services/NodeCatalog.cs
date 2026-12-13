using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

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
        "trojan",
        "vmess",
        "shadowsocks",
        "ss",
        "tuic",
        "wireguard",
        "socks5",
        "http"
    };

    private static readonly HashSet<string> NonRoutableHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "127.0.0.1",
        "0.0.0.0",
        "::1",
        "localhost"
    };

    private static readonly string[] PreferredCountryOrder =
    [
        "DE", "NL", "FI", "SE", "PL", "GB", "US", "RU",
        "FR", "IT", "CH", "NO", "LV", "EE", "TR", "KZ"
    ];

    private sealed record CountryRule(string Code, string NameRu, string[] Flags, string[] Keywords);

    // Flags are matched first across all countries so e.g. "🇯🇵 Хабаровск - Япония" resolves to JP, not RU.
    // Non-RU country keywords are checked before RU city keywords for the same reason.
    private static readonly CountryRule[] CountryRules =
    [
        new("DE", "Германия", ["🇩🇪"], ["герман", "germany", "frankfurt", "berlin", "munich", "dusseldorf"]),
        new("NL", "Нидерланды", ["🇳🇱"], ["нидерланд", "голланди", "netherlands", "amsterdam"]),
        new("FI", "Финляндия", ["🇫🇮"], ["финлянд", "finland", "helsinki"]),
        new("SE", "Швеция", ["🇸🇪"], ["швеци", "sweden", "stockholm"]),
        new("PL", "Польша", ["🇵🇱"], ["польш", "poland", "warsaw"]),
        new("GB", "Великобритания", ["🇬🇧"], ["великобрит", "англия", "london", "united kingdom", "britain", "uk "]),
        new("FR", "Франция", ["🇫🇷"], ["франц", "france", "paris"]),
        new("IT", "Италия", ["🇮🇹"], ["итали", "italy", "milan", "rome"]),
        new("CH", "Швейцария", ["🇨🇭"], ["швейцар", "switzerland", "zurich"]),
        new("NO", "Норвегия", ["🇳🇴"], ["норвег", "norway", "oslo"]),
        new("LV", "Латвия", ["🇱🇻"], ["латви", "latvia", "riga"]),
        new("EE", "Эстония", ["🇪🇪"], ["эстони", "estonia", "tallinn"]),
        new("AT", "Австрия", ["🇦🇹"], ["австри", "austria", "vienna"]),
        new("ES", "Испания", ["🇪🇸"], ["испан", "spain", "madrid", "barcelona"]),
        new("US", "США", ["🇺🇸"], ["сша", "united states", "usa", "new york", "los angeles", "miami", "dallas", "chicago"]),
        new("CA", "Канада", ["🇨🇦"], ["канад", "canada", "toronto", "montreal"]),
        new("TR", "Турция", ["🇹🇷"], ["турц", "turkey", "istanbul"]),
        new("KZ", "Казахстан", ["🇰🇿"], ["казахст", "kazakhstan", "almaty", "astana"]),
        new("JP", "Япония", ["🇯🇵"], ["япон", "japan", "tokyo", "osaka"]),
        new("KR", "Южная Корея", ["🇰🇷"], ["корея", "korea", "seoul"]),
        new("RU", "Россия", ["🇷🇺"], ["росси", "russia", "москв", "moscow", "мск", "спб", "петербург", "екб", "екатеринбург", "новосиб", "хабаровск", "владивосток"]),
        new("EU", "Евросоюз", ["🇪🇺"], ["евросоюз", "europe"])
    ];

    private static readonly string[] ExcludedMoscowCities =
    [
        "екатеринбург",
        "петербург",
        "новосибирск",
        "владивосток",
        "хабаровск"
    ];

    [GeneratedRegex(@"(?:^|[\s\-|])(0\.1X|0\.5X|1X)(?:$|[\s\-|])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex LteMultiplierRegex();

    public static List<ServerNode> ParseNodes(IEnumerable<Dictionary<string, object?>> rawProxies, string? sourceFormat = null)
    {
        List<ServerNode> result = [];
        HashSet<string> seenNames = new(StringComparer.Ordinal);
        string currentSection = "Автовыбор";
        int subIndex = 0;

        foreach (Dictionary<string, object?> source in rawProxies)
        {
            if (source is null)
            {
                continue;
            }

            string name = GetString(source, "name").Trim();
            string protocol = GetString(source, "type").Trim().ToLowerInvariant();
            string server = GetString(source, "server").Trim();
            int port = GetInt(source, "port");

            if (TryDetectSectionDivider(name, out string? nextSection))
            {
                if (!string.IsNullOrWhiteSpace(nextSection))
                {
                    currentSection = nextSection;
                }
                continue;
            }

            if (IsPlaceholderOrInvalid(name, protocol, server, port))
            {
                continue;
            }

            if (!seenNames.Add(name))
            {
                continue;
            }

            Dictionary<string, object?> rawCopy = new(source, StringComparer.Ordinal)
            {
                ["name"] = name,
                ["server"] = server
            };
            if (!rawCopy.ContainsKey("udp") || rawCopy["udp"] is null)
            {
                rawCopy["udp"] = true;
            }

            (string countryCode, string countryNameRu) = DetectCountry(name);
            Match multMatch = LteMultiplierRegex().Match(name);
            string? lteMult = multMatch.Success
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
                IsGaming = name.Contains("🎮", StringComparison.Ordinal),
                IsAiReady = name.Contains("⭐️", StringComparison.Ordinal) || name.Contains('⭐'),
                IsAdFreeYt = name.Contains("⚡️", StringComparison.Ordinal) || name.Contains('⚡'),
                IsLte = name.Contains("LTE", StringComparison.OrdinalIgnoreCase),
                LteMultiplier = lteMult,
                IsAuto = name.Contains("Авто", StringComparison.OrdinalIgnoreCase),
                IsBridge = name.Contains("Мост", StringComparison.OrdinalIgnoreCase),
                IsTorrentFriendly = name.Contains("Torrent", StringComparison.OrdinalIgnoreCase),
                SubscriptionIndex = subIndex++,
                Section = currentSection,
                RawProxy = rawCopy
            });
        }

        return result;
    }

    private static bool TryDetectSectionDivider(string name, out string? sectionTitle)
    {
        if (name.Contains("до 10 Гбит", StringComparison.OrdinalIgnoreCase))
        {
            sectionTitle = "Быстрые · до 10 Гбит/с";
            return true;
        }

        if (name.Contains("Для моб. операторов", StringComparison.OrdinalIgnoreCase))
        {
            sectionTitle = "Для мобильных операторов (LTE)";
            return true;
        }

        if (name.Contains("Если другие не работают", StringComparison.OrdinalIgnoreCase))
        {
            sectionTitle = null;
            return true;
        }

        if (name.Contains("Остальные по алфавиту", StringComparison.OrdinalIgnoreCase))
        {
            sectionTitle = "Остальные по алфавиту";
            return true;
        }

        if (name.StartsWith("💎", StringComparison.Ordinal) ||
            name.EndsWith("💎", StringComparison.Ordinal) ||
            name.StartsWith("⬇️", StringComparison.Ordinal) ||
            name.EndsWith("⬇️", StringComparison.Ordinal) ||
            name.StartsWith("⚠️", StringComparison.Ordinal) ||
            name.StartsWith("⚠", StringComparison.Ordinal))
        {
            string cleaned = name.Replace("⬇️", string.Empty)
                .Replace("💎", string.Empty)
                .Replace("⚠️", string.Empty)
                .Replace("⚠", string.Empty)
                .Trim();
            sectionTitle = string.IsNullOrWhiteSpace(cleaned) ? null : cleaned;
            return true;
        }

        sectionTitle = null;
        return false;
    }

    public static bool IsPlaceholderOrInvalid(string name, string protocol, string server, int port)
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

        if (name.StartsWith("⬇️", StringComparison.Ordinal) ||
            name.EndsWith("⬇️", StringComparison.Ordinal) ||
            name.StartsWith("💎", StringComparison.Ordinal) ||
            name.EndsWith("💎", StringComparison.Ordinal) ||
            name.StartsWith("⚠️", StringComparison.Ordinal) ||
            name.StartsWith("⚠", StringComparison.Ordinal) ||
            name.Contains("до 10 Гбит", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("Для моб. операторов", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("Остальные по алфавиту", StringComparison.OrdinalIgnoreCase) ||
            name.Contains("Если другие не работают", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    public static (string Code, string NameRu) DetectCountry(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return ("OTHER", "Другие");
        }

        string? flagIso = TryExtractRegionalFlagIso(name);
        if (!string.IsNullOrEmpty(flagIso))
        {
            CountryRule? matchedRule = CountryRules.FirstOrDefault(r => string.Equals(r.Code, flagIso, StringComparison.OrdinalIgnoreCase));
            if (matchedRule is not null)
            {
                return (matchedRule.Code, matchedRule.NameRu);
            }

            string cleanRu = ExtractCleanCountryTitle(name, flagIso);
            return (flagIso, cleanRu);
        }

        foreach (CountryRule rule in CountryRules)
        {
            foreach (string flag in rule.Flags)
            {
                if (name.Contains(flag, StringComparison.Ordinal))
                {
                    return (rule.Code, rule.NameRu);
                }
            }
        }

        foreach (CountryRule rule in CountryRules)
        {
            foreach (string keyword in rule.Keywords)
            {
                if (name.Contains(keyword, StringComparison.OrdinalIgnoreCase))
                {
                    return (rule.Code, rule.NameRu);
                }
            }
        }

        if (name.Contains("Авто", StringComparison.OrdinalIgnoreCase))
        {
            return ("EU", "Евросоюз");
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
        Dictionary<string, int> orderIndex = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < PreferredCountryOrder.Length; i++)
        {
            orderIndex[PreferredCountryOrder[i]] = i;
        }

        List<CountrySummary> summaries = [];
        foreach (IGrouping<string, ServerNode> group in nodes.GroupBy(n => n.CountryCode, StringComparer.OrdinalIgnoreCase))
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

    public static List<ServerNode> GetCleanMoscowNodes(IEnumerable<ServerNode> nodes, bool lteMode)
    {
        List<ServerNode> moscowAll =
        [
            .. nodes.Where(n =>
            {
                if (n.CountryCode != "RU" && !n.DisplayName.Contains("москва", StringComparison.OrdinalIgnoreCase) && !n.DisplayName.Contains("moscow", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                bool hasMoscow = n.DisplayName.Contains("москва", StringComparison.OrdinalIgnoreCase)
                              || n.DisplayName.Contains("moscow", StringComparison.OrdinalIgnoreCase)
                              || n.DisplayName.Contains("мск", StringComparison.OrdinalIgnoreCase);
                if (!hasMoscow)
                {
                    return false;
                }

                foreach (string excluded in ExcludedMoscowCities)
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
                string.Equals(GetString(node.RawProxy, "flow"), "xtls-rprx-vision", StringComparison.OrdinalIgnoreCase))
            {
                score += 25;
            }
            else
            {
                score += 15;
            }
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
