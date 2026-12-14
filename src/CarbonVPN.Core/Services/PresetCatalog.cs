using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed class DnsProfilePreset
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> Servers { get; init; } = [];
    public IReadOnlyList<string> Bootstrap { get; init; } = [];
}

public sealed class RegionalDnsPreset
{
    public string Id { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> Domains { get; init; } = [];
    public IReadOnlyList<string> DirectServers { get; init; } = [];
    public IReadOnlyList<string> BootstrapServers { get; init; } = [];
    public string? TunnelCountryCode { get; init; }
    public string? TunnelFallbackResolver { get; init; }
    public IReadOnlyList<string> WanProbeFallbackIps { get; init; } = [];
}

public sealed class DnsPresetsCatalog
{
    public const string AutoProfileId = "auto";
    public const string CustomProfileId = "custom";
    public const string UniversalRegionalId = "none";
    public const string RussiaRegionalId = "ru";

    public int Version { get; init; } = 1;
    public IReadOnlyList<string> DefaultBootstrap { get; init; } = ["1.1.1.1", "8.8.8.8"];
    public IReadOnlyList<string> DefaultDirect { get; init; } = ["system", "1.1.1.1"];
    public IReadOnlyList<string> WanProbeIps { get; init; } = ["1.1.1.1", "8.8.8.8"];
    public string FakeIpRange { get; init; } = "198.18.0.1/16";
    public string FakeIpRange6 { get; init; } = "fc00::/18";
    public IReadOnlyList<string> FakeIpFilter { get; init; } = [];
    public IReadOnlyList<DnsProfilePreset> DnsProfiles { get; init; } = [];
    public IReadOnlyList<RegionalDnsPreset> RegionalPresets { get; init; } = [];

    public DnsProfilePreset GetDnsProfile(string? id)
    {
        if (!string.IsNullOrWhiteSpace(id))
        {
            DnsProfilePreset? match = DnsProfiles.FirstOrDefault(p =>
                string.Equals(p.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                return match;
            }
        }

        return DnsProfiles.FirstOrDefault(p =>
                   string.Equals(p.Id, AutoProfileId, StringComparison.OrdinalIgnoreCase))
               ?? DnsProfiles.FirstOrDefault()
               ?? new DnsProfilePreset
               {
                   Id = AutoProfileId,
                   Title = "Авто",
                   Servers = ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
                   Bootstrap = ["1.1.1.1", "8.8.8.8"]
               };
    }

    public bool TryGetDnsProfile(string? id, out DnsProfilePreset profile)
    {
        if (!string.IsNullOrWhiteSpace(id))
        {
            DnsProfilePreset? match = DnsProfiles.FirstOrDefault(p =>
                string.Equals(p.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                profile = match;
                return true;
            }
        }

        profile = null!;
        return false;
    }

    public bool TryGetRegionalPreset(string? id, out RegionalDnsPreset preset)
    {
        if (!string.IsNullOrWhiteSpace(id))
        {
            RegionalDnsPreset? match = RegionalPresets.FirstOrDefault(p =>
                string.Equals(p.Id, id.Trim(), StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                preset = match;
                return true;
            }
        }

        preset = null!;
        return false;
    }

    public RegionalDnsPreset GetRegionalPreset(string? id)
    {
        if (TryGetRegionalPreset(id, out RegionalDnsPreset match))
        {
            return match;
        }

        return RegionalPresets.FirstOrDefault(p =>
                   string.Equals(p.Id, UniversalRegionalId, StringComparison.OrdinalIgnoreCase))
               ?? new RegionalDnsPreset
               {
                   Id = UniversalRegionalId,
                   Title = "Универсальный",
                   DirectServers = DefaultDirect,
                   BootstrapServers = DefaultBootstrap
               };
    }

    public string NormalizeRegionalPresetId(string? id) =>
        TryGetRegionalPreset(id, out RegionalDnsPreset match) ? match.Id : UniversalRegionalId;

    public IReadOnlyList<string> GetWanProbeIps(string? regionalPresetId = null)
    {
        List<string> ips = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (string ip in WanProbeIps)
        {
            if (!string.IsNullOrWhiteSpace(ip) && seen.Add(ip.Trim()))
            {
                ips.Add(ip.Trim());
            }
        }

        if (!string.IsNullOrWhiteSpace(regionalPresetId) &&
            TryGetRegionalPreset(regionalPresetId, out RegionalDnsPreset regional))
        {
            foreach (string ip in regional.WanProbeFallbackIps)
            {
                if (!string.IsNullOrWhiteSpace(ip) && seen.Add(ip.Trim()))
                {
                    ips.Add(ip.Trim());
                }
            }
        }

        return ips;
    }
}

public sealed class FaceitPreset
{
    private HashSet<string>? _farUdpProtocols;
    private HashSet<string>? _farPrimaryCountries;
    private HashSet<string>? _farFallbackCountries;

    public int Version { get; init; } = 1;
    public string Id { get; init; } = "faceit-cs2-moscow";
    public string ServiceProcessName { get; init; } = "faceitservice.exe";
    public string GameProcessName { get; init; } = "cs2.exe";
    public string SiteDomain { get; init; } = "faceit.com";
    public string MoscowPingDomain { get; init; } = "moscow.eu.ping.faceit.com";
    public string GlobalPingDomain { get; init; } = "ping.faceit.com";
    public IReadOnlyList<string> DirectDomains { get; init; } = ["visp.gg"];
    public IReadOnlyList<string> ResetDomains { get; init; } = ["ping.faceit.com", "visp.gg"];
    public int UdpProbePort { get; init; } = 27015;
    public IReadOnlyList<string> MoscowDirectCidrs { get; init; } = [];
    public IReadOnlyList<string> FarUdpProtocols { get; init; } = [];
    public IReadOnlyList<string> FarPrimaryCountries { get; init; } = [];
    public IReadOnlyList<string> FarFallbackCountries { get; init; } = [];
    public string? MoscowDnsFallbackResolver { get; init; }

    public IReadOnlySet<string> FarUdpProtocolSet =>
        _farUdpProtocols ??= new HashSet<string>(FarUdpProtocols, StringComparer.OrdinalIgnoreCase);

    public IReadOnlySet<string> FarPrimaryCountrySet =>
        _farPrimaryCountries ??= new HashSet<string>(FarPrimaryCountries, StringComparer.OrdinalIgnoreCase);

    public IReadOnlySet<string> FarFallbackCountrySet =>
        _farFallbackCountries ??= new HashSet<string>(FarFallbackCountries, StringComparer.OrdinalIgnoreCase);
}

public sealed class CountryRulePreset
{
    public string Code { get; init; } = string.Empty;
    public string NameRu { get; init; } = string.Empty;
    public IReadOnlyList<string> Flags { get; init; } = [];
    public IReadOnlyList<string> Keywords { get; init; } = [];
}

public sealed class SectionDividerRulePreset
{
    public string Contains { get; init; } = string.Empty;
    public string? SectionTitle { get; init; }
}

public sealed class ProtocolIntegrityGuardPreset
{
    public bool RequireGamingBadge { get; init; }
    public string DisplayNameSuffix { get; init; } = string.Empty;
    public IReadOnlyList<string> AllowedProtocols { get; init; } = [];
}

public sealed class ProviderHeuristicsProfile
{
    private Regex? _compiledLteMultiplierRegex;

    public string Id { get; init; } = string.Empty;
    public IReadOnlyList<SectionDividerRulePreset> SectionDividers { get; init; } = [];
    public IReadOnlyList<string> DividerEdgeMarkers { get; init; } = [];
    public IReadOnlyList<string> DividerPrefixOnlyMarkers { get; init; } = [];
    public IReadOnlyList<string> GamingTokens { get; init; } = [];
    public IReadOnlyList<string> AiReadyTokens { get; init; } = [];
    public IReadOnlyList<string> AdFreeYtTokens { get; init; } = [];
    public IReadOnlyList<string> LteTokens { get; init; } = [];
    public IReadOnlyList<string> AutoTokens { get; init; } = [];
    public IReadOnlyList<string> BridgeTokens { get; init; } = [];
    public IReadOnlyList<string> TorrentTokens { get; init; } = [];
    public string? LteMultiplierPattern { get; init; }
    public string? AutoFallbackCountryCode { get; init; }
    public string? AutoFallbackCountryNameRu { get; init; }
    public IReadOnlyList<string> MoscowMatchKeywords { get; init; } = [];
    public IReadOnlyList<string> MoscowExcludedCities { get; init; } = [];
    public IReadOnlyList<ProtocolIntegrityGuardPreset> ProtocolIntegrityGuards { get; init; } = [];

    internal Regex? CompiledLteMultiplierRegex
    {
        get
        {
            if (_compiledLteMultiplierRegex is not null || string.IsNullOrWhiteSpace(LteMultiplierPattern))
            {
                return _compiledLteMultiplierRegex;
            }

            try
            {
                _compiledLteMultiplierRegex = new Regex(
                    LteMultiplierPattern,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled,
                    TimeSpan.FromMilliseconds(200));
            }
            catch
            {
                _compiledLteMultiplierRegex = null;
            }

            return _compiledLteMultiplierRegex;
        }
    }

    public bool TryDetectSectionDivider(string name, out string? sectionTitle)
    {
        foreach (SectionDividerRulePreset rule in SectionDividers)
        {
            if (!string.IsNullOrWhiteSpace(rule.Contains) &&
                name.Contains(rule.Contains, StringComparison.OrdinalIgnoreCase))
            {
                sectionTitle = rule.SectionTitle;
                return true;
            }
        }

        bool matchedMarker = false;
        foreach (string marker in DividerEdgeMarkers)
        {
            if (!string.IsNullOrEmpty(marker) &&
                (name.StartsWith(marker, StringComparison.Ordinal) ||
                 name.EndsWith(marker, StringComparison.Ordinal)))
            {
                matchedMarker = true;
                break;
            }
        }

        if (!matchedMarker)
        {
            foreach (string marker in DividerPrefixOnlyMarkers)
            {
                if (!string.IsNullOrEmpty(marker) &&
                    name.StartsWith(marker, StringComparison.Ordinal))
                {
                    matchedMarker = true;
                    break;
                }
            }
        }

        if (matchedMarker)
        {
            string cleaned = name;
            foreach (string marker in DividerEdgeMarkers.Concat(DividerPrefixOnlyMarkers))
            {
                if (!string.IsNullOrEmpty(marker))
                {
                    cleaned = cleaned.Replace(marker, string.Empty, StringComparison.Ordinal);
                }
            }

            cleaned = cleaned.Trim();
            sectionTitle = string.IsNullOrWhiteSpace(cleaned) ? null : cleaned;
            return true;
        }

        sectionTitle = null;
        return false;
    }

    public bool IsDividerOrPlaceholderName(string name) => TryDetectSectionDivider(name, out _);

    public bool MatchesGamingProtocolViolation(ServerNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        string displayName = node.DisplayName.TrimEnd();
        foreach (ProtocolIntegrityGuardPreset guard in ProtocolIntegrityGuards)
        {
            if (guard.RequireGamingBadge && !node.IsGaming)
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(guard.DisplayNameSuffix) ||
                !displayName.EndsWith(guard.DisplayNameSuffix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!guard.AllowedProtocols.Any(p => string.Equals(p, node.Protocol, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool ContainsToken(string text, IReadOnlyList<string> tokens, bool ordinalCaseSensitive = false)
    {
        if (string.IsNullOrEmpty(text) || tokens.Count == 0)
        {
            return false;
        }

        foreach (string token in tokens)
        {
            if (string.IsNullOrEmpty(token))
            {
                continue;
            }

            if (ordinalCaseSensitive)
            {
                if (text.Contains(token, StringComparison.Ordinal))
                {
                    return true;
                }

                continue;
            }

            if (IsAsciiWord(token) && token.Length <= 6 && !string.Equals(token, "LTE", StringComparison.OrdinalIgnoreCase))
            {
                if (ContainsAsciiWordBoundary(text, token))
                {
                    return true;
                }
            }
            else if (text.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsAsciiWord(string s)
    {
        foreach (char c in s)
        {
            if (c is not ((>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9')))
            {
                return false;
            }
        }

        return s.Length > 0;
    }

    private static bool ContainsAsciiWordBoundary(string text, string word)
    {
        int start = 0;
        while (start <= text.Length - word.Length)
        {
            int idx = text.IndexOf(word, start, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            bool leftBoundary = idx == 0 || !char.IsLetterOrDigit(text[idx - 1]);
            int endIdx = idx + word.Length;
            bool rightBoundary = endIdx >= text.Length || !char.IsLetterOrDigit(text[endIdx]);
            if (leftBoundary && rightBoundary)
            {
                return true;
            }

            start = idx + 1;
        }

        return false;
    }
}

public sealed class ProviderHeuristicsCatalog
{
    private ProviderHeuristicsProfile? _mergedDefault;

    public int Version { get; init; } = 1;
    public string DefaultSectionTitle { get; init; } = "Автовыбор";
    public IReadOnlyList<string> PreferredCountryOrder { get; init; } = [];
    public IReadOnlyList<CountryRulePreset> CountryRules { get; init; } = [];
    public ProviderHeuristicsProfile Universal { get; init; } = new();
    public IReadOnlyList<ProviderHeuristicsProfile> ProviderPresets { get; init; } = [];

    public ProviderHeuristicsProfile EffectiveDefault =>
        _mergedDefault ??= MergeProfiles(Universal, ProviderPresets);

    public ProviderHeuristicsProfile GetMergedProfile(IEnumerable<string>? presetIds)
    {
        if (presetIds is null)
        {
            return Universal;
        }

        HashSet<string> requested = new(presetIds.Where(s => !string.IsNullOrWhiteSpace(s)), StringComparer.OrdinalIgnoreCase);
        if (requested.Count == 0)
        {
            return Universal;
        }

        List<ProviderHeuristicsProfile> selected =
        [
            .. ProviderPresets.Where(p => requested.Contains(p.Id))
        ];
        return selected.Count == 0 ? Universal : MergeProfiles(Universal, selected);
    }

    private static ProviderHeuristicsProfile MergeProfiles(
        ProviderHeuristicsProfile baseProfile,
        IEnumerable<ProviderHeuristicsProfile> extensions)
    {
        List<SectionDividerRulePreset> dividers = [.. baseProfile.SectionDividers];
        List<string> edgeMarkers = [.. baseProfile.DividerEdgeMarkers];
        List<string> prefixMarkers = [.. baseProfile.DividerPrefixOnlyMarkers];
        List<string> gaming = [.. baseProfile.GamingTokens];
        List<string> ai = [.. baseProfile.AiReadyTokens];
        List<string> adFree = [.. baseProfile.AdFreeYtTokens];
        List<string> lte = [.. baseProfile.LteTokens];
        List<string> auto = [.. baseProfile.AutoTokens];
        List<string> bridge = [.. baseProfile.BridgeTokens];
        List<string> torrent = [.. baseProfile.TorrentTokens];
        List<string> moscowMatch = [.. baseProfile.MoscowMatchKeywords];
        List<string> moscowExclude = [.. baseProfile.MoscowExcludedCities];
        List<ProtocolIntegrityGuardPreset> guards = [.. baseProfile.ProtocolIntegrityGuards];
        string? ltePattern = baseProfile.LteMultiplierPattern;
        string? autoFallbackCode = baseProfile.AutoFallbackCountryCode;
        string? autoFallbackName = baseProfile.AutoFallbackCountryNameRu;

        foreach (ProviderHeuristicsProfile ext in extensions)
        {
            dividers.AddRange(ext.SectionDividers);
            edgeMarkers.AddRange(ext.DividerEdgeMarkers);
            prefixMarkers.AddRange(ext.DividerPrefixOnlyMarkers);
            gaming.AddRange(ext.GamingTokens);
            ai.AddRange(ext.AiReadyTokens);
            adFree.AddRange(ext.AdFreeYtTokens);
            lte.AddRange(ext.LteTokens);
            auto.AddRange(ext.AutoTokens);
            bridge.AddRange(ext.BridgeTokens);
            torrent.AddRange(ext.TorrentTokens);
            moscowMatch.AddRange(ext.MoscowMatchKeywords);
            moscowExclude.AddRange(ext.MoscowExcludedCities);
            guards.AddRange(ext.ProtocolIntegrityGuards);

            if (!string.IsNullOrWhiteSpace(ext.LteMultiplierPattern))
            {
                ltePattern = ext.LteMultiplierPattern;
            }

            if (!string.IsNullOrWhiteSpace(ext.AutoFallbackCountryCode))
            {
                autoFallbackCode = ext.AutoFallbackCountryCode;
                autoFallbackName = ext.AutoFallbackCountryNameRu;
            }
        }

        static List<string> DistinctStrings(List<string> items, StringComparer comparer) =>
            [.. items.Where(s => !string.IsNullOrEmpty(s)).Distinct(comparer)];

        return new ProviderHeuristicsProfile
        {
            Id = "effective",
            SectionDividers = dividers,
            DividerEdgeMarkers = DistinctStrings(edgeMarkers, StringComparer.Ordinal),
            DividerPrefixOnlyMarkers = DistinctStrings(prefixMarkers, StringComparer.Ordinal),
            GamingTokens = DistinctStrings(gaming, StringComparer.Ordinal),
            AiReadyTokens = DistinctStrings(ai, StringComparer.Ordinal),
            AdFreeYtTokens = DistinctStrings(adFree, StringComparer.Ordinal),
            LteTokens = DistinctStrings(lte, StringComparer.OrdinalIgnoreCase),
            AutoTokens = DistinctStrings(auto, StringComparer.OrdinalIgnoreCase),
            BridgeTokens = DistinctStrings(bridge, StringComparer.OrdinalIgnoreCase),
            TorrentTokens = DistinctStrings(torrent, StringComparer.OrdinalIgnoreCase),
            LteMultiplierPattern = ltePattern,
            AutoFallbackCountryCode = autoFallbackCode,
            AutoFallbackCountryNameRu = autoFallbackName,
            MoscowMatchKeywords = DistinctStrings(moscowMatch, StringComparer.OrdinalIgnoreCase),
            MoscowExcludedCities = DistinctStrings(moscowExclude, StringComparer.OrdinalIgnoreCase),
            ProtocolIntegrityGuards = guards
        };
    }
}

/// <summary>
/// Loads embedded JSON presets (DNS profiles, regional DNS presets, FACEIT CS2 rules,
/// and provider server-naming heuristics) so core routing and parsing stay universal
/// and free of provider- or region-specific hardcodes.
/// </summary>
public static class PresetCatalog
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private static readonly Lazy<DnsPresetsCatalog> DnsLazy = new(() =>
        LoadDnsPresets(ReadEmbeddedResource("dns-presets.json")));

    private static readonly Lazy<FaceitPreset> FaceitLazy = new(() =>
        LoadFaceitPreset(ReadEmbeddedResource("faceit-presets.json")));

    private static readonly Lazy<ProviderHeuristicsCatalog> ProviderHeuristicsLazy = new(() =>
        LoadProviderHeuristicsCatalog(ReadEmbeddedResource("provider-heuristics.json")));

    public static DnsPresetsCatalog Dns => DnsLazy.Value;
    public static FaceitPreset Faceit => FaceitLazy.Value;
    public static ProviderHeuristicsCatalog ProviderHeuristics => ProviderHeuristicsLazy.Value;

    public static DnsPresetsCatalog LoadDnsPresets(string json) =>
        JsonSerializer.Deserialize<DnsPresetsCatalog>(json, JsonOptions)
        ?? throw new InvalidDataException("Invalid dns-presets.json payload.");

    public static FaceitPreset LoadFaceitPreset(string json) =>
        JsonSerializer.Deserialize<FaceitPreset>(json, JsonOptions)
        ?? throw new InvalidDataException("Invalid faceit-presets.json payload.");

    public static ProviderHeuristicsCatalog LoadProviderHeuristicsCatalog(string json) =>
        JsonSerializer.Deserialize<ProviderHeuristicsCatalog>(json, JsonOptions)
        ?? throw new InvalidDataException("Invalid provider-heuristics.json payload.");

    private static string ReadEmbeddedResource(string fileName)
    {
        Assembly asm = typeof(PresetCatalog).Assembly;
        string suffix = "." + fileName;
        string? resourceName = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase));
        if (resourceName is null)
        {
            throw new FileNotFoundException($"Embedded preset resource '{fileName}' was not found.");
        }

        using Stream stream = asm.GetManifestResourceStream(resourceName)
            ?? throw new FileNotFoundException($"Could not open embedded preset resource '{resourceName}'.");
        using StreamReader reader = new(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }
}
