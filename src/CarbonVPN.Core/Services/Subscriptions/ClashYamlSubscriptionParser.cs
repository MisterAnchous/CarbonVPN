using System.Globalization;
using CarbonVPN.Core.Models;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Single-pass Clash/Mihomo YAML parser. Enforces structural depth and node budgets,
/// extracts proxies, proxy-groups, rules, and all YAML profile metadata in one parse pass
/// (eliminating double YAML parsing and preserving metadata from Base64-YAML).
/// </summary>
internal sealed class ClashYamlSubscriptionParser : ISubscriptionFormatParser
{
    private static long _totalYamlParses;

    internal static long TotalYamlParses => Interlocked.Read(ref _totalYamlParses);

    private static readonly HashSet<string> ForceStringKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "name", "type", "server", "uuid", "password", "short-id", "public-key",
        "sni", "servername", "host", "path", "serviceName", "flow", "network",
        "cipher", "obfs", "obfs-password", "fingerprint", "client-fingerprint",
        "up", "down", "private-key", "peer-public-key", "pre-shared-key",
        "username", "token", "packet-encoding", "encryption", "mode", "id",
        "ports", "mport", "grpc-service-name",
        "psk", "key", "auth", "auth-str", "obfs-param", "protocol-param",
        "port-range", "traffic-pattern", "client-metadata", "private-key-passphrase",
        "version-hint", "restls-script", "name-cert-verify", "ca", "cert",
        "key-direction", "tls-auth", "tls-crypt", "tls-crypt-v2",
        "x-padding-bytes", "x-padding-key", "x-padding-header", "session-key",
        "session-table", "session-length", "seq-key", "uplink-data-key",
        "uplink-chunk-size", "sc-max-each-post-bytes", "sc-min-posts-interval-ms",
        "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
        "header-protection-key", "custom-table", "path-root", "http-mask-host",
        "aead-method", "dialer-proxy", "query-server-name"
    };

    public string FormatId => "clash-yaml";

    public bool CanParse(DetectedSubscriptionFormat detected) =>
        detected.Kind is SubscriptionFormatKind.ClashYaml or SubscriptionFormatKind.Base64ClashYaml;

    public NormalizedSubscription? Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits)
    {
        string yaml = detected.EffectiveText;
        if (string.IsNullOrWhiteSpace(yaml) || FormatDetector.LooksLikeHtml(yaml))
        {
            return null;
        }

        Interlocked.Increment(ref _totalYamlParses);

        SubscriptionValidationReport report = new() { Format = detected.FormatId };
        YamlStream stream = new();
        try
        {
            using StringReader reader = new(yaml);
            int maxEvents = Math.Max(limits.MaxYamlNodeBudget * 4, 2_000_000);
            IParser parser = new BoundedYamlParser(new Parser(reader), limits.MaxParserDepth, maxEvents);
            stream.Load(parser);
        }
        catch (Exception ex) when (ex is YamlException or InvalidDataException or ArgumentException)
        {
            // A duplicate key makes the entire mapping ambiguous. Do not publish a partial profile.
            report.RecordInvalidNode();
            return new NormalizedSubscription([], null, new(), detected, report);
        }

        if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode root)
        {
            return null;
        }

        // Do not recursively expand unrelated provider sections (including YAML aliases).
        YamlNode? Section(string name) => root.Children.FirstOrDefault(e =>
            e.Key is YamlScalarNode key && string.Equals(key.Value, name, StringComparison.OrdinalIgnoreCase)).Value;

        DocumentSubscriptionMeta docMeta = ExtractDocumentMetadata(root);

        YamlSequenceNode? rawList = (Section("proxies") ?? Section("proxy")) as YamlSequenceNode;
        if (rawList == null)
        {
            if (Section("type") is not YamlScalarNode { Value: "wireguard" or "masque" })
                return new NormalizedSubscription([], null, docMeta, detected, report);
            rawList = new YamlSequenceNode(root);
        }

        List<Dictionary<string, object?>> rawProxies = [];
        int budget = limits.MaxYamlNodeBudget;
        foreach (YamlNode child in rawList.Children)
        {
            if (child is not YamlMappingNode item)
            {
                report.RecordInvalidNode();
                continue;
            }

            try
            {
                if (ConvertNode(item, null, ref budget, limits.MaxStructureDepth) is Dictionary<string, object?> proxyDict)
                {
                    rawProxies.Add(proxyDict);
                }
                else
                {
                    report.RecordInvalidNode();
                }
            }
            catch (InvalidDataException)
            {
                if (budget <= 0)
                {
                    report.RecordInvalidNode();
                    return new NormalizedSubscription([], null, docMeta, detected, report);
                }

                // Single proxy exceeded structural depth or contained invalid syntax: skip only this node.
                report.RecordInvalidNode();
            }
        }

        List<ServerNode> nodes = NodeCatalog.ParseNodes(
            rawProxies,
            sourceFormat: "YAML",
            heuristics: null,
            report: report,
            maxNodes: limits.MaxNodeCount);

        ClashRouting? routing = ClashRouting.Parse(
            nodes,
            Section("proxy-groups") as YamlSequenceNode,
            Section("rules") as YamlSequenceNode,
            report);

        report.ImportedNodes = nodes.Count;
        return new NormalizedSubscription(nodes, routing, docMeta, detected, report);
    }

    private static DocumentSubscriptionMeta ExtractDocumentMetadata(YamlMappingNode root)
    {
        string? Scalar(params string[] keys)
        {
            foreach (string key in keys)
            {
                YamlNode? node = root.Children.FirstOrDefault(e =>
                    e.Key is YamlScalarNode ks && string.Equals(ks.Value, key, StringComparison.OrdinalIgnoreCase)).Value;
                if (node is YamlScalarNode { Value: string s } && !string.IsNullOrWhiteSpace(s))
                {
                    return s.Trim();
                }
            }

            return null;
        }

        DocumentSubscriptionMeta meta = new();

        if (Scalar("profile-title", "flclashx-servicename") is { } titleRaw)
        {
            string decoded = SubscriptionMetadataExtractor.DecodeProfileTitle(titleRaw);
            if (!string.IsNullOrWhiteSpace(decoded))
            {
                meta.Title = decoded;
            }
        }

        if (Scalar("announce", "flclashx-announce") is { } announceRaw)
        {
            string decoded = SubscriptionMetadataExtractor.DecodeProfileTitle(announceRaw);
            if (!string.IsNullOrWhiteSpace(decoded))
            {
                meta.AnnounceText = decoded;
            }
        }

        if (SubscriptionMetadataExtractor.SanitizeExternalUrl(
                Scalar("profile-web-page-url", "renew-url", "refill-url", "web-page-url"),
                allowTelegram: false) is { } webUrl)
        {
            meta.ProviderWebPageUrl = webUrl;
        }

        if (SubscriptionMetadataExtractor.SanitizeExternalUrl(
                Scalar("support-url", "flclashx-support-url"),
                allowTelegram: true) is { } supportUrl)
        {
            meta.SupportUrl = supportUrl;
        }

        if (Scalar("device-limit", "hwid-device-limit", "hwid-limit", "flclashx-device-limit") is { } limitRaw &&
            int.TryParse(limitRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int limitVal) &&
            limitVal is > 0 and <= 1000)
        {
            meta.DeviceLimit = limitVal;
        }

        if (Scalar("active-devices", "devices-used", "flclashx-devices-used") is { } activeRaw &&
            int.TryParse(activeRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int activeVal) &&
            activeVal is >= 0 and <= 1000)
        {
            meta.ActiveDevices = activeVal;
        }

        if (Scalar("profile-update-interval", "flclashx-update-interval") is { } intervalRaw &&
            int.TryParse(intervalRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intervalHours) &&
            intervalHours >= 1)
        {
            meta.SuggestedUpdateIntervalHours = SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(intervalHours);
        }

        return meta;
    }

    private static object? ConvertNode(YamlNode node, string? keyHint, ref int budget, int maxDepth, int depth = 0)
    {
        if (--budget < 0 || depth > maxDepth)
        {
            throw new InvalidDataException();
        }

        switch (node)
        {
            case YamlMappingNode mapping:
            {
                Dictionary<string, object?> dict = new(StringComparer.Ordinal);
                if (mapping.Children.TryGetValue("<<", out var merge))
                {
                    // Earlier aliases override later ones. Explicit keys always take precedence.
                    // Expand only this proxy's inputs and charge every visit to the same budget.
                    IEnumerable<YamlNode> sources = merge is YamlSequenceNode seq ? seq.Children : [merge];
                    foreach (var source in sources)
                    {
                        if (source is not YamlMappingNode ||
                            ConvertNode(source, null, ref budget, maxDepth, depth + 1) is not Dictionary<string, object?> inherited)
                            throw new InvalidDataException();
                        foreach (var pair in inherited) dict.TryAdd(pair.Key, pair.Value);
                    }
                }
                foreach (KeyValuePair<YamlNode, YamlNode> entry in mapping.Children)
                {
                    if (entry.Key is not YamlScalarNode keyScalar)
                    {
                        continue;
                    }

                    string key = keyScalar.Value ?? string.Empty;
                    if (key != "<<") dict[key] = ConvertNode(entry.Value, key, ref budget, maxDepth, depth + 1);
                }

                return dict;
            }
            case YamlSequenceNode sequence:
            {
                List<object?> list = [];
                foreach (YamlNode child in sequence.Children)
                {
                    list.Add(ConvertNode(child, keyHint, ref budget, maxDepth, depth + 1));
                }

                return list;
            }
            case YamlScalarNode scalar:
                return ConvertScalar(scalar, keyHint);
            default:
                return null;
        }
    }

    private static object? ConvertScalar(YamlScalarNode scalar, string? keyHint)
    {
        string? raw = scalar.Value;
        if (scalar.Style != ScalarStyle.Plain)
        {
            return raw ?? string.Empty;
        }

        if (raw is null || raw == "~" || raw.Equals("null", StringComparison.OrdinalIgnoreCase) || raw.Length == 0)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(keyHint) && ForceStringKeys.Contains(keyHint))
        {
            return raw;
        }

        if (raw.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (raw.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intVal))
        {
            return intVal;
        }

        if (long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long longVal))
        {
            return longVal;
        }

        if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double dblVal) &&
            !double.IsNaN(dblVal) &&
            !double.IsInfinity(dblVal))
        {
            return dblVal;
        }

        return raw;
    }

    /// <summary>
    /// Enforces a hard YAML nesting depth and event cap before YamlDotNet constructs a DOM tree,
    /// protecting against deeply nested YAML stack-overflow bombs.
    /// </summary>
    private sealed class BoundedYamlParser(IParser inner, int maxDepth, int maxEvents) : IParser
    {
        private int _depth;
        private int _events;

        public ParsingEvent? Current => inner.Current;

        public bool MoveNext()
        {
            if (!inner.MoveNext())
            {
                return false;
            }

            if (++_events > maxEvents)
            {
                throw new InvalidDataException("YAML document exceeded event budget.");
            }

            switch (inner.Current)
            {
                case MappingStart or SequenceStart:
                    if (++_depth > maxDepth)
                    {
                        throw new InvalidDataException("YAML document exceeded maximum nesting depth.");
                    }
                    break;
                case MappingEnd or SequenceEnd:
                    if (_depth > 0)
                    {
                        _depth--;
                    }
                    break;
            }

            return true;
        }
    }
}
