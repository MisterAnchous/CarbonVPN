using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

internal sealed class JsonProxyCandidate
{
    public required string Name { get; set; }
    public required string OriginalProtocol { get; init; }
    public required Dictionary<string, object?> RawProxy { get; init; }
    public NodeImportStatus Status { get; set; } = NodeImportStatus.Compatible;
    public List<string> Differences { get; } = [];
    public string? DialerProxyTarget { get; set; }

    public void AddPartialDifference(string code)
    {
        if (string.IsNullOrWhiteSpace(code)) return;
        if (!Differences.Contains(code, StringComparer.Ordinal))
        {
            Differences.Add(code);
        }
        if (Status == NodeImportStatus.Compatible)
        {
            Status = NodeImportStatus.PartiallyCompatible;
        }
    }
}

/// <summary>
/// Shared fail-closed validation, crypto/parameter normalization, and chain-aware finalization helpers
/// for Xray JSON and sing-box JSON converters.
/// </summary>
internal static partial class JsonSubscriptionHelpers
{
    internal static readonly HashSet<string> SupportedUtlsFingerprints = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"
    };

    internal static readonly HashSet<string> SupportedVmessCiphers = new(StringComparer.OrdinalIgnoreCase)
    {
        "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"
    };

    internal static readonly HashSet<string> SupportedShadowsocksCiphers = new(StringComparer.OrdinalIgnoreCase)
    {
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
        "aes-128-ccm", "aes-192-ccm", "aes-256-ccm",
        "aes-128-gcm-siv", "aes-256-gcm-siv",
        "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
        "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "chacha20-ietf", "chacha20", "rc4-md5", "none", "plain"
    };

    internal static readonly HashSet<string> SupportedXhttpModes = new(StringComparer.OrdinalIgnoreCase)
    {
        "auto", "packet-up", "stream-up", "stream-one"
    };

    [GeneratedRegex(@"^(?:(?<h>\d+)h)?(?:(?<m>\d+)m)?(?:(?<s>\d+)s)?(?:(?<ms>\d+)ms)?$", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex GoDurationRegex();

    internal static JsonDocument? OpenDocument(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits)
    {
        string text = detected.EffectiveText;
        if (string.IsNullOrWhiteSpace(text) || FormatDetector.LooksLikeHtml(text))
        {
            return null;
        }

        try
        {
            return JsonDocument.Parse(text, CreateBoundedJsonOptions(limits));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    internal static bool HasNonEmptyValue(JsonElement elem) => elem.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => false,
        JsonValueKind.Array => elem.GetArrayLength() > 0,
        JsonValueKind.Object => elem.EnumerateObject().Any(),
        JsonValueKind.String => !string.IsNullOrWhiteSpace(elem.GetString()),
        _ => true
    };

    internal static JsonDocumentOptions CreateBoundedJsonOptions(SubscriptionImportLimits limits) => new()
    {
        MaxDepth = Math.Clamp(limits.MaxStructureDepth, 8, 64),
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    internal static bool TryGetProp(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind == JsonValueKind.Object)
        {
            if (obj.TryGetProperty(name, out value))
            {
                return true;
            }

            foreach (JsonProperty prop in obj.EnumerateObject())
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
        }

        value = default;
        return false;
    }

    internal static string? GetString(JsonElement obj, params string[] names)
    {
        foreach (string name in names)
        {
            if (!TryGetProp(obj, name, out JsonElement elem)) continue;
            switch (elem.ValueKind)
            {
                case JsonValueKind.String:
                    return elem.GetString();
                case JsonValueKind.Number:
                    return elem.GetRawText();
                case JsonValueKind.True:
                    return "true";
                case JsonValueKind.False:
                    return "false";
            }
        }
        return null;
    }

    internal static bool? GetBool(JsonElement obj, params string[] names)
    {
        foreach (string name in names)
        {
            if (!TryGetProp(obj, name, out JsonElement elem)) continue;
            if (elem.ValueKind == JsonValueKind.True) return true;
            if (elem.ValueKind == JsonValueKind.False) return false;
            if (elem.ValueKind == JsonValueKind.String &&
                bool.TryParse(elem.GetString()?.Trim(), out bool parsed))
            {
                return parsed;
            }
        }
        return null;
    }

    internal static int? GetInt(JsonElement obj, params string[] names)
    {
        foreach (string name in names)
        {
            if (!TryGetProp(obj, name, out JsonElement elem)) continue;
            if (elem.ValueKind == JsonValueKind.Number && elem.TryGetInt32(out int num))
            {
                return num;
            }
            if (elem.ValueKind == JsonValueKind.String &&
                int.TryParse(elem.GetString()?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
            {
                return parsed;
            }
        }
        return null;
    }

    internal static List<string> GetStringList(JsonElement obj, params string[] names)
    {
        List<string> result = [];
        foreach (string name in names)
        {
            if (!TryGetProp(obj, name, out JsonElement elem)) continue;
            if (elem.ValueKind == JsonValueKind.String)
            {
                string? s = elem.GetString()?.Trim();
                if (!string.IsNullOrEmpty(s)) result.Add(s);
                return result;
            }
            if (elem.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in elem.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String)
                    {
                        string? s = item.GetString()?.Trim();
                        if (!string.IsNullOrEmpty(s)) result.Add(s);
                    }
                    else if (item.ValueKind == JsonValueKind.Number)
                    {
                        result.Add(item.GetRawText());
                    }
                }
                return result;
            }
        }
        return result;
    }

    internal static Dictionary<string, object?> GetStringMap(JsonElement obj, params string[] names)
    {
        Dictionary<string, object?> map = new(StringComparer.Ordinal);
        foreach (string name in names)
        {
            if (!TryGetProp(obj, name, out JsonElement elem) || elem.ValueKind != JsonValueKind.Object)
                continue;
            foreach (JsonProperty prop in elem.EnumerateObject())
            {
                if (string.IsNullOrWhiteSpace(prop.Name)) continue;
                if (prop.Value.ValueKind == JsonValueKind.String)
                {
                    string? v = prop.Value.GetString();
                    if (v is not null) map[prop.Name] = v;
                }
                else if (prop.Value.ValueKind == JsonValueKind.Array)
                {
                    List<string> vals = [];
                    foreach (JsonElement item in prop.Value.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                        {
                            vals.Add(s);
                        }
                    }
                    if (vals.Count > 0) map[prop.Name] = string.Join(", ", vals);
                }
                else if (prop.Value.ValueKind is JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
                {
                    map[prop.Name] = prop.Value.GetRawText();
                }
            }
            return map;
        }
        return map;
    }

    internal static bool HasNonEmptyProperty(JsonElement obj, params string[] names)
    {
        foreach (string name in names)
        {
            if (!TryGetProp(obj, name, out JsonElement elem)) continue;
            switch (elem.ValueKind)
            {
                case JsonValueKind.Null or JsonValueKind.Undefined:
                    continue;
                case JsonValueKind.String:
                    if (!string.IsNullOrWhiteSpace(elem.GetString())) return true;
                    break;
                case JsonValueKind.Array:
                    if (elem.GetArrayLength() > 0) return true;
                    break;
                case JsonValueKind.Object:
                    foreach (JsonProperty _ in elem.EnumerateObject())
                        return true;
                    break;
                case JsonValueKind.False:
                    continue;
                case JsonValueKind.Number:
                    if (elem.TryGetDouble(out double d) && d != 0) return true;
                    break;
                default:
                    return true;
            }
        }
        return false;
    }

    internal static bool IsValidRealityPublicKey(string? raw, out string normalizedRawUrlB64)
    {
        normalizedRawUrlB64 = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string trimmed = raw.Trim().TrimEnd('=');
        string urlSafe = trimmed.Replace('+', '-').Replace('/', '_');
        string std = urlSafe.Replace('-', '+').Replace('_', '/');
        int mod = std.Length % 4;
        if (mod == 1) return false;
        if (mod > 0) std += new string('=', 4 - mod);
        try
        {
            byte[] decoded = Convert.FromBase64String(std);
            if (decoded.Length != 32) return false;
            normalizedRawUrlB64 = urlSafe;
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static bool IsValidRealityShortId(string? raw, out string normalizedHex)
    {
        normalizedHex = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return true; // Optional in REALITY
        string trimmed = raw.Trim();
        if (trimmed.Length > 16 || trimmed.Length % 2 != 0) return false;
        foreach (char c in trimmed)
        {
            if (!Uri.IsHexDigit(c)) return false;
        }
        normalizedHex = trimmed.ToLowerInvariant();
        return true;
    }

    internal static bool IsValidWireGuardKey(string? raw, out string normalizedStdB64)
    {
        normalizedStdB64 = string.Empty;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string s = raw.Trim().Replace('-', '+').Replace('_', '/');
        int mod = s.Length % 4;
        if (mod == 1) return false;
        if (mod > 0) s += new string('=', 4 - mod);
        try
        {
            byte[] bytes = Convert.FromBase64String(s);
            if (bytes.Length != 32) return false;
            normalizedStdB64 = Convert.ToBase64String(bytes);
            return true;
        }
        catch
        {
            return false;
        }
    }

    internal static bool TryParseWireGuardReserved(JsonElement elem, out List<object?> reserved)
    {
        reserved = [];
        if (elem.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in elem.EnumerateArray())
            {
                if (!item.TryGetInt32(out int v) || v is < 0 or > 255) return false;
                reserved.Add(v);
            }
            return reserved.Count == 3;
        }

        if (elem.ValueKind == JsonValueKind.String)
        {
            string s = elem.GetString()?.Trim() ?? string.Empty;
            if (s.Length == 0) return false;
            try
            {
                string std = s.Replace('-', '+').Replace('_', '/');
                int mod = std.Length % 4;
                if (mod == 1) return false;
                if (mod > 0) std += new string('=', 4 - mod);
                byte[] bytes = Convert.FromBase64String(std);
                if (bytes.Length != 3) return false;
                reserved.Add((int)bytes[0]);
                reserved.Add((int)bytes[1]);
                reserved.Add((int)bytes[2]);
                return true;
            }
            catch
            {
                return false;
            }
        }

        return false;
    }

    internal static bool IsValidVlessEncryption(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return true;
        string trimmed = raw.Trim();
        if (trimmed.Equals("none", StringComparison.OrdinalIgnoreCase)) return true;

        string[] parts = trimmed.Split('.');
        if (parts.Length < 4 || !string.Equals(parts[0], "mlkem768x25519plus", StringComparison.Ordinal))
        {
            return false;
        }

        if (parts[1] is not ("native" or "xorpub" or "random"))
        {
            return false;
        }

        if (parts[2] is not ("1rtt" or "0rtt"))
        {
            return false;
        }

        int keyCount = 0;
        for (int i = 3; i < parts.Length; i++)
        {
            string segment = parts[i];
            if (segment.Length < 20) continue; // padding spec
            string std = segment.Replace('-', '+').Replace('_', '/');
            int mod = std.Length % 4;
            if (mod == 1) return false;
            if (mod > 0) std += new string('=', 4 - mod);
            try
            {
                byte[] decoded = Convert.FromBase64String(std);
                if (decoded.Length is not (32 or 1184)) return false;
                keyCount++;
            }
            catch
            {
                return false;
            }
        }

        return keyCount > 0;
    }

    internal static bool TryParseDurationSeconds(JsonElement elem, out int seconds)
    {
        seconds = 0;
        if (elem.ValueKind == JsonValueKind.Number && elem.TryGetInt32(out int num) && num >= 0)
        {
            seconds = num;
            return true;
        }
        if (elem.ValueKind == JsonValueKind.String)
        {
            return TryParseDurationString(elem.GetString(), out seconds, out _);
        }
        return false;
    }

    internal static bool TryParseDurationMilliseconds(JsonElement elem, out int ms)
    {
        ms = 0;
        if (elem.ValueKind == JsonValueKind.Number && elem.TryGetInt32(out int num) && num >= 0)
        {
            ms = num;
            return true;
        }
        if (elem.ValueKind == JsonValueKind.String)
        {
            return TryParseDurationString(elem.GetString(), out _, out ms);
        }
        return false;
    }

    private static bool TryParseDurationString(string? raw, out int seconds, out int milliseconds)
    {
        seconds = 0;
        milliseconds = 0;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string s = raw.Trim();
        if (int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int plain))
        {
            seconds = plain;
            milliseconds = plain * 1000;
            return true;
        }

        Match m = GoDurationRegex().Match(s);
        if (!m.Success) return false;
        long totalMs = 0;
        if (m.Groups["h"].Success) totalMs += long.Parse(m.Groups["h"].Value, CultureInfo.InvariantCulture) * 3_600_000L;
        if (m.Groups["m"].Success) totalMs += long.Parse(m.Groups["m"].Value, CultureInfo.InvariantCulture) * 60_000L;
        if (m.Groups["s"].Success) totalMs += long.Parse(m.Groups["s"].Value, CultureInfo.InvariantCulture) * 1_000L;
        if (m.Groups["ms"].Success) totalMs += long.Parse(m.Groups["ms"].Value, CultureInfo.InvariantCulture);
        if (totalMs is < 0 or > int.MaxValue) return false;
        milliseconds = (int)totalMs;
        seconds = (int)Math.Ceiling(totalMs / 1000.0);
        return true;
    }

    internal static bool TryExtractBareIp(string? raw, out string bareIp, out bool isIpv6)
    {
        bareIp = string.Empty;
        isIpv6 = false;
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string s = raw.Trim();
        int slash = s.IndexOf('/');
        if (slash > 0)
        {
            s = s[..slash];
        }
        if (!CoreConfigSchema.TryParseStrictIpAddress(s, out IPAddress? ip) || ip is null)
        {
            return false;
        }
        bareIp = ip.ToString();
        isIpv6 = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        return true;
    }

    internal static bool TryParseWsEarlyDataFromPath(ref string path, out int maxEarlyData)
    {
        maxEarlyData = 0;
        int qIdx = path.IndexOf('?');
        if (qIdx < 0) return false;
        string query = path[(qIdx + 1)..];
        string[] parts = query.Split('&', StringSplitOptions.RemoveEmptyEntries);
        List<string> remaining = [];
        bool found = false;
        foreach (string part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq > 0 && part[..eq].Equals("ed", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(part[(eq + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int ed) &&
                ed > 0)
            {
                maxEarlyData = ed;
                found = true;
                continue;
            }
            remaining.Add(part);
        }
        if (found)
        {
            path = remaining.Count > 0 ? path[..qIdx] + "?" + string.Join("&", remaining) : path[..qIdx];
        }
        return found;
    }

    internal static string MakeUniqueName(string? preferred, string fallback, HashSet<string> usedNames)
    {
        string baseName = string.IsNullOrWhiteSpace(preferred) ? fallback : preferred.Trim();
        if (baseName.Length > 200) baseName = baseName[..200].Trim();
        if (baseName.Length == 0 || baseName is "DIRECT" or "REJECT") baseName = fallback;
        // Replace control chars with space
        if (baseName.Any(char.IsControl))
        {
            baseName = new string(baseName.Select(c => char.IsControl(c) ? ' ' : c).ToArray()).Trim();
            if (baseName.Length == 0) baseName = fallback;
        }

        string candidate = baseName;
        int suffix = 2;
        while (!usedNames.Add(candidate))
        {
            candidate = $"{baseName} #{suffix++}";
        }
        return candidate;
    }

    /// <summary>
    /// Runs schema normalization (<see cref="NodeCatalog.ParseNodes"/>), topological chain/group validation
    /// (<see cref="ClashRouting.ParseStatic"/>), transitive partial-dependency propagation, and constructs
    /// the final <see cref="NormalizedSubscription"/> with honest Compatible / PartiallyCompatible / Incompatible counts.
    /// </summary>
    internal static NormalizedSubscription FinalizeCandidates(
        List<JsonProxyCandidate> candidates,
        List<StaticProxyGroupInput> staticGroups,
        string sourceFormat,
        DetectedSubscriptionFormat detected,
        DocumentSubscriptionMeta docMeta,
        SubscriptionValidationReport report,
        SubscriptionImportLimits limits,
        bool includePartial)
    {
        if (candidates.Count == 0)
        {
            report.ImportedNodes = 0;
            report.CompatibleNodes = 0;
            report.PartialNodes = 0;
            report.PartialNodesIncluded = false;
            return new NormalizedSubscription([], null, docMeta, detected, report, PartialCandidateNodes: []);
        }

        Dictionary<string, JsonProxyCandidate> candidateByName = new(StringComparer.Ordinal);
        List<Dictionary<string, object?>> rawProxies = new(candidates.Count);
        foreach (JsonProxyCandidate cand in candidates)
        {
            cand.RawProxy["name"] = cand.Name;
            if (!string.IsNullOrWhiteSpace(cand.DialerProxyTarget))
            {
                cand.RawProxy["dialer-proxy"] = cand.DialerProxyTarget;
            }
            candidateByName[cand.Name] = cand;
            rawProxies.Add(cand.RawProxy);
        }

        // Parse and sanitize every proxy through CoreConfigSchema (fail-closed).
        // Use a temporary counter tracker to distinguish schema failures per candidate.
        List<ServerNode> parsedNodes = NodeCatalog.ParseNodes(
            rawProxies,
            sourceFormat: sourceFormat,
            heuristics: null,
            report: report,
            maxNodes: limits.MaxNodeCount);

        HashSet<string> survivedNames = parsedNodes.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        foreach (JsonProxyCandidate cand in candidates)
        {
            if (!survivedNames.Contains(cand.Name))
            {
                report.IncompatibleNodes++;
                report.RecordNodeSummary(cand.Name, cand.OriginalProtocol, NodeImportStatus.Incompatible, ["schema_validation_failed"]);
            }
        }

        // Cross-check every parsed node against the unified ProtocolCapabilities matrix so
        // incompatible feature combinations (e.g. Vision on non-TCP, smux on Vision/XHTTP/gRPC)
        // are caught consistently across all import formats.
        List<ServerNode> capabilityValidNodes = new(parsedNodes.Count);
        foreach (ServerNode node in parsedNodes)
        {
            ProtocolCapabilities caps = ProtocolCapabilities.Inspect(node);
            string? capError = null;
            if (caps.HasVision && !caps.SupportsVision) capError = "incompatible_vision_transport";
            else if (caps.HasXhttp && !caps.SupportsXhttp) capError = "unsupported_transport:xhttp";
            else if (caps.HasReality && !caps.SupportsReality) capError = "unsupported_reality";
            else if (caps.HasSmux && !caps.SupportsSmux) capError = "incompatible_multiplex";
            else if (caps.HasEch && !caps.SupportsEch) capError = "unsupported_ech";
            else if (caps.HasTlsFragment && !caps.SupportsTlsFragment) capError = "unsupported_tls_fragment";

            if (capError is not null)
            {
                report.IncompatibleNodes++;
                string proto = candidateByName.TryGetValue(node.Name, out var c) ? c.OriginalProtocol : node.Protocol;
                report.RecordNodeSummary(node.Name, proto, NodeImportStatus.Incompatible, [capError]);
                continue;
            }

            capabilityValidNodes.Add(node);
        }
        parsedNodes = capabilityValidNodes;

        // Resolve chains and static groups across all surviving nodes; any cycle or missing/incompatible hop
        // is removed (never silently dropped to DIRECT) and recorded as Incompatible("broken_chain").
        List<ServerNode> brokenNodes = [];
        ClashRouting? fullRouting = parsedNodes.Count > 0
            ? ClashRouting.ParseStatic(parsedNodes, staticGroups, report, brokenNodes)
            : null;

        foreach (ServerNode broken in brokenNodes)
        {
            report.IncompatibleNodes++;
            string proto = candidateByName.TryGetValue(broken.Name, out var c) ? c.OriginalProtocol : broken.Protocol;
            report.RecordNodeSummary(broken.Name, proto, NodeImportStatus.Incompatible, ["broken_chain"]);
        }

        // Transitive propagation: if a Compatible node chains through a PartiallyCompatible node (or a group
        // containing one), mark it PartiallyCompatible("depends_on_partial_hop") so compatible-only mode
        // never leaves dangling hops.
        Dictionary<string, StaticProxyGroupInput> groupByName = staticGroups
            .GroupBy(g => g.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);

        HashSet<string> partialTargets = new(StringComparer.Ordinal);
        foreach (ServerNode node in parsedNodes)
        {
            if (candidateByName.TryGetValue(node.Name, out var cand) &&
                cand.Status == NodeImportStatus.PartiallyCompatible)
            {
                partialTargets.Add(node.Name);
            }
        }

        if (partialTargets.Count > 0)
        {
            for (int pass = 0; pass < 16; pass++)
            {
                bool changed = false;
                foreach (StaticProxyGroupInput grp in staticGroups)
                {
                    if (!partialTargets.Contains(grp.Name) && grp.Members.Any(partialTargets.Contains))
                    {
                        partialTargets.Add(grp.Name);
                        changed = true;
                    }
                }

                foreach (ServerNode node in parsedNodes)
                {
                    if (!candidateByName.TryGetValue(node.Name, out var cand)) continue;
                    if (!string.IsNullOrWhiteSpace(cand.DialerProxyTarget) &&
                        partialTargets.Contains(cand.DialerProxyTarget))
                    {
                        if (cand.Status != NodeImportStatus.PartiallyCompatible)
                        {
                            cand.AddPartialDifference("depends_on_partial_hop");
                            partialTargets.Add(node.Name);
                            changed = true;
                        }
                    }
                }

                if (!changed) break;
            }
        }

        List<ServerNode> compatibleNodes = [];
        List<ServerNode> partialNodes = [];

        foreach (ServerNode node in parsedNodes)
        {
            JsonProxyCandidate cand = candidateByName[node.Name];
            if (cand.Status == NodeImportStatus.PartiallyCompatible)
            {
                partialNodes.Add(node);
                report.RecordNodeSummary(node.Name, cand.OriginalProtocol, NodeImportStatus.PartiallyCompatible, cand.Differences);
            }
            else
            {
                compatibleNodes.Add(node);
                report.RecordNodeSummary(node.Name, cand.OriginalProtocol, NodeImportStatus.Compatible);
            }
        }

        report.CompatibleNodes = compatibleNodes.Count;
        report.PartialNodes = partialNodes.Count;
        report.PartialNodesIncluded = includePartial && partialNodes.Count > 0;

        List<ServerNode> effectiveNodes;
        ClashRouting? effectiveRouting;
        if (includePartial || partialNodes.Count == 0)
        {
            effectiveNodes = parsedNodes;
            effectiveRouting = fullRouting;
        }
        else
        {
            effectiveNodes = compatibleNodes;
            // Re-restore raw dialer-proxy on compatible nodes if fullRouting consumed it, then re-bind strictly
            // over compatibleNodes so no dangling references to excluded partial nodes remain.
            foreach (ServerNode node in effectiveNodes)
            {
                if (candidateByName.TryGetValue(node.Name, out var cand) &&
                    !string.IsNullOrWhiteSpace(cand.DialerProxyTarget))
                {
                    node.RawProxy["dialer-proxy"] = cand.DialerProxyTarget;
                }
                else
                {
                    node.RawProxy.Remove("dialer-proxy");
                }
                node.Routing = null;
            }

            List<StaticProxyGroupInput> compatibleGroups = [.. staticGroups.Where(g => !partialTargets.Contains(g.Name))];
            effectiveRouting = effectiveNodes.Count > 0
                ? ClashRouting.ParseStatic(effectiveNodes, compatibleGroups, report: null)
                : null;
        }

        report.ImportedNodes = effectiveNodes.Count;
        return new NormalizedSubscription(
            effectiveNodes,
            effectiveRouting,
            docMeta,
            detected,
            report,
            PartialCandidateNodes: partialNodes);
    }
}
