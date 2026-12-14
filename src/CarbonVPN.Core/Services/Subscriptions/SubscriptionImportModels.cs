using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Hard resource and structural safety bounds enforced across downloading, decompression,
/// Base64 decoding, YAML/JSON parsing, and node normalization.
/// </summary>
internal sealed record SubscriptionImportLimits(
    int MaxDownloadBytes = 8 * 1024 * 1024,
    int MaxDecompressedBytes = 16 * 1024 * 1024,
    int MaxBase64DecodedBytes = 16 * 1024 * 1024,
    int MaxStructureDepth = 32,
    int MaxParserDepth = 64,
    int MaxYamlNodeBudget = 500_000,
    int MaxNodeCount = 2_000,
    int MaxRedirects = 5)
{
    public static SubscriptionImportLimits Default { get; } = new();
}

internal enum SubscriptionFormatKind
{
    Unknown = 0,
    Html,
    ClashYaml,
    Base64ClashYaml,
    UriList,
    Base64UriList,
    SingleUri,
    XrayJson,
    Base64XrayJson,
    SingBoxJson,
    Base64SingBoxJson,
    WireGuardConf
}

internal enum NodeImportStatus
{
    Compatible = 0,
    PartiallyCompatible = 1,
    Incompatible = 2
}

internal sealed record DetectedSubscriptionFormat(
    SubscriptionFormatKind Kind,
    string FormatId,
    string EffectiveText,
    bool WasBase64Encoded);

/// <summary>
/// Extracted metadata found directly inside the subscription document body (e.g. Clash YAML headers).
/// </summary>
internal sealed class DocumentSubscriptionMeta
{
    public string? Title { get; set; }
    public string? AnnounceText { get; set; }
    public string? ProviderWebPageUrl { get; set; }
    public string? SupportUrl { get; set; }
    public int? DeviceLimit { get; set; }
    public int? ActiveDevices { get; set; }
    public int? SuggestedUpdateIntervalHours { get; set; }
    public string? InlineRoutingHeader { get; set; }

    public SubscriptionMeta? ToPartialMeta()
    {
        if (ProviderWebPageUrl is null && SupportUrl is null &&
            DeviceLimit is null && ActiveDevices is null &&
            SuggestedUpdateIntervalHours is null)
        {
            return null;
        }

        return new SubscriptionMeta
        {
            ProviderWebPageUrl = ProviderWebPageUrl,
            SupportUrl = SupportUrl,
            DeviceLimit = DeviceLimit,
            ActiveDevices = ActiveDevices,
            SuggestedUpdateIntervalHours = SuggestedUpdateIntervalHours
        };
    }
}

/// <summary>
/// Collects safe validation counters during parsing and normalization, then emits a secret-free
/// <see cref="SubscriptionImportReport"/> for UI display and persistence.
/// </summary>
internal sealed class SubscriptionValidationReport
{
    private const int MaxRecordedUnsupportedProtocols = 8;
    private const int MaxRecordedNodeDetails = 64;

    private readonly Dictionary<string, int> _unsupportedProtocols = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<NodeCompatibilitySummary> _nodeDetails = [];

    public string Format { get; set; } = string.Empty;
    public int ImportedNodes { get; set; }
    public int CompatibleNodes { get; set; }
    public int PartialNodes { get; set; }
    public int IncompatibleNodes { get; set; }
    public bool PartialNodesIncluded { get; set; }
    public int IgnoredClientSections { get; private set; }
    public int UnsupportedNodes { get; private set; }
    public int InvalidNodes { get; private set; }
    public int SchemaRejectedNodes { get; private set; }
    public int BrokenChains { get; private set; }
    public int DuplicateNodes { get; private set; }
    public int TruncatedNodes { get; private set; }
    public int SkippedParameters { get; private set; }
    public int SkippedRules { get; private set; }
    public int ProviderRulesCount { get; private set; }
    public int InvalidGroups { get; private set; }

    public int SkippedNodes =>
        UnsupportedNodes + InvalidNodes + SchemaRejectedNodes + BrokenChains + DuplicateNodes + TruncatedNodes +
        (PartialNodesIncluded ? 0 : PartialNodes);

    public IReadOnlyList<NodeCompatibilitySummary> NodeDetails => _nodeDetails;

    public void RecordIgnoredClientSections(int count = 1)
    {
        if (count > 0) IgnoredClientSections += count;
    }

    public void RecordNodeSummary(string? rawName, string? rawProtocol, NodeImportStatus status, IEnumerable<string>? differences = null)
    {
        string safeName = SanitizeNodeDisplayLabel(rawName);
        string safeProto = SanitizeProtocolLabel(rawProtocol);
        string statusStr = status switch
        {
            NodeImportStatus.Compatible => "compatible",
            NodeImportStatus.PartiallyCompatible => "partial",
            _ => "incompatible"
        };

        List<string> cleanDiffs = [];
        if (differences is not null)
        {
            foreach (string diff in differences)
            {
                if (string.IsNullOrWhiteSpace(diff)) continue;
                string sanitized = SanitizeDifferenceCode(diff);
                if (!cleanDiffs.Contains(sanitized, StringComparer.Ordinal))
                {
                    cleanDiffs.Add(sanitized);
                }
                if (cleanDiffs.Count >= 8) break;
            }
        }

        NodeCompatibilitySummary entry = new()
        {
            Name = safeName,
            Protocol = safeProto,
            Status = statusStr,
            Differences = cleanDiffs
        };

        if (_nodeDetails.Count < MaxRecordedNodeDetails)
        {
            _nodeDetails.Add(entry);
        }
        else if (status != NodeImportStatus.Compatible)
        {
            // Prioritize partial/incompatible items over compatible ones when capping the report list.
            int replaceIdx = _nodeDetails.FindLastIndex(n => n.Status == "compatible");
            if (replaceIdx >= 0)
            {
                _nodeDetails[replaceIdx] = entry;
            }
        }
    }

    public void RecordIncompatibleNode(string? rawName, string? rawProtocol, string reasonCode, bool countAsUnsupportedProtocol = false)
    {
        IncompatibleNodes++;
        if (countAsUnsupportedProtocol)
        {
            RecordUnsupportedProtocol(rawProtocol);
        }
        else if (string.Equals(reasonCode, "broken_chain", StringComparison.Ordinal))
        {
            RecordBrokenChains(1);
        }
        else
        {
            RecordInvalidNode(1);
        }

        RecordNodeSummary(rawName, rawProtocol, NodeImportStatus.Incompatible, [reasonCode]);
    }

    public void RecordUnsupportedProtocol(string? rawProtocol)
    {
        UnsupportedNodes++;
        string sanitized = SanitizeProtocolLabel(rawProtocol);
        if (_unsupportedProtocols.TryGetValue(sanitized, out int existing))
        {
            _unsupportedProtocols[sanitized] = existing + 1;
        }
        else if (_unsupportedProtocols.Count < MaxRecordedUnsupportedProtocols)
        {
            _unsupportedProtocols[sanitized] = 1;
        }
    }

    public void RecordInvalidNode(int count = 1)
    {
        if (count > 0) InvalidNodes += count;
    }

    public void RecordSchemaRejected(int count = 1)
    {
        if (count > 0) SchemaRejectedNodes += count;
    }

    public void RecordBrokenChains(int count)
    {
        if (count > 0) BrokenChains += count;
    }

    public void RecordDuplicateNode(int count = 1)
    {
        if (count > 0) DuplicateNodes += count;
    }

    public void RecordTruncatedNode(int count = 1)
    {
        if (count > 0) TruncatedNodes += count;
    }

    public void RecordSkippedParameters(int count)
    {
        if (count > 0) SkippedParameters += count;
    }

    public void RecordInvalidGroups(int count)
    {
        if (count > 0) InvalidGroups += count;
    }

    public void RecordRules(int validRules, int skippedRules)
    {
        if (validRules > 0) ProviderRulesCount += validRules;
        if (skippedRules > 0) SkippedRules += skippedRules;
    }

    public SubscriptionImportReport ToSafeReport()
    {
        List<SubscriptionImportIssue> issues = [];

        if (BrokenChains > 0)
        {
            issues.Add(new SubscriptionImportIssue("broken_chain", BrokenChains));
        }

        if (UnsupportedNodes > 0)
        {
            string? protoSummary = _unsupportedProtocols.Count > 0
                ? string.Join(", ", _unsupportedProtocols.Keys.OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
                : null;
            issues.Add(new SubscriptionImportIssue("unsupported_protocol", UnsupportedNodes, protoSummary));
        }

        int invalidTotal = InvalidNodes + SchemaRejectedNodes;
        if (invalidTotal > 0)
        {
            issues.Add(new SubscriptionImportIssue("invalid_node", invalidTotal));
        }

        if (DuplicateNodes > 0)
        {
            issues.Add(new SubscriptionImportIssue("duplicate_node", DuplicateNodes));
        }

        if (TruncatedNodes > 0)
        {
            issues.Add(new SubscriptionImportIssue("truncated_nodes", TruncatedNodes));
        }

        if (SkippedParameters > 0)
        {
            issues.Add(new SubscriptionImportIssue("incompatible_parameters", SkippedParameters));
        }

        if (SkippedRules > 0)
        {
            issues.Add(new SubscriptionImportIssue("unsupported_rules", SkippedRules));
        }

        if (InvalidGroups > 0)
        {
            issues.Add(new SubscriptionImportIssue("invalid_groups", InvalidGroups));
        }

        if (PartialNodes > 0)
        {
            issues.Add(new SubscriptionImportIssue("partial_compatibility", PartialNodes));
        }

        if (IgnoredClientSections > 0)
        {
            issues.Add(new SubscriptionImportIssue("ignored_client_sections", IgnoredClientSections));
        }

        int effectiveCompatible = CompatibleNodes > 0 || PartialNodes > 0 || IncompatibleNodes > 0
            ? CompatibleNodes
            : ImportedNodes;

        return new SubscriptionImportReport
        {
            Format = Format,
            ImportedNodes = ImportedNodes,
            CompatibleNodes = effectiveCompatible,
            PartialNodes = PartialNodes,
            IncompatibleNodes = IncompatibleNodes,
            PartialNodesIncluded = PartialNodesIncluded,
            IgnoredClientSections = IgnoredClientSections,
            SkippedNodes = SkippedNodes,
            BrokenChains = BrokenChains,
            UnsupportedNodes = UnsupportedNodes,
            InvalidNodes = invalidTotal,
            DuplicateNodes = DuplicateNodes,
            TruncatedNodes = TruncatedNodes,
            SkippedParameters = SkippedParameters,
            SkippedRules = SkippedRules,
            ProviderRulesCount = ProviderRulesCount,
            Issues = issues,
            NodeDetails = [.. _nodeDetails]
        };
    }

    private static string SanitizeProtocolLabel(string? rawProtocol)
    {
        string sanitized = CoreErrorSanitizer.SanitizeIdentifier(rawProtocol, maxLength: 32);
        return sanitized == "<invalid>" ? "unknown" : sanitized.ToLowerInvariant();
    }

    private static string SanitizeNodeDisplayLabel(string? rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return "node";
        }

        string safe = CoreErrorSanitizer.SanitizeCoreDiagnostic(rawName, maxLength: 72);
        return string.IsNullOrWhiteSpace(safe) ? "node" : safe;
    }

    private static string SanitizeDifferenceCode(string code)
    {
        string trimmed = code.Trim();
        int colon = trimmed.IndexOf(':');
        if (colon > 0)
        {
            string head = CoreErrorSanitizer.SanitizeIdentifier(trimmed[..colon], maxLength: 40);
            string tail = CoreErrorSanitizer.SanitizeIdentifier(trimmed[(colon + 1)..], maxLength: 32);
            return head == "<invalid>"
                ? "incompatible_parameter"
                : tail == "<invalid>" ? head : $"{head}:{tail}";
        }

        string clean = CoreErrorSanitizer.SanitizeIdentifier(trimmed, maxLength: 48);
        return clean == "<invalid>" ? "incompatible_parameter" : clean;
    }
}

/// <summary>
/// Unified normalized output produced by any subscription format parser.
/// </summary>
internal sealed record NormalizedSubscription(
    List<ServerNode> Nodes,
    ClashRouting? Routing,
    DocumentSubscriptionMeta DocumentMeta,
    DetectedSubscriptionFormat Format,
    SubscriptionValidationReport ValidationReport,
    IReadOnlyList<ServerNode>? PartialCandidateNodes = null)
{
    public IReadOnlyList<ServerNode> EffectivePartialCandidates => PartialCandidateNodes ?? [];
    public SubscriptionImportReport ToSafeReport() => ValidationReport.ToSafeReport();
}

/// <summary>
/// Extensible format-parser contract. Formats (Clash YAML, URI lists, Xray JSON, sing-box JSON)
/// register via <see cref="SubscriptionPipeline"/> without modifying the fetcher or coordinator.
/// </summary>
internal interface ISubscriptionFormatParser
{
    string FormatId { get; }
    bool CanParse(DetectedSubscriptionFormat detected);
    NormalizedSubscription? Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits);
    NormalizedSubscription? Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits, bool includePartial) =>
        Parse(detected, limits);
}

/// <summary>
/// Thrown when an interactive import encounters partially compatible nodes (e.g. from Xray JSON
/// or sing-box JSON) and requires explicit user confirmation with a clear list of differences.
/// </summary>
public sealed class SubscriptionPartialConfirmRequiredException : InvalidOperationException
{
    public SubscriptionImportReport Report { get; }

    public SubscriptionPartialConfirmRequiredException(string message, SubscriptionImportReport report)
        : base(message)
    {
        Report = report;
    }
}

/// <summary>
/// Thrown when a subscription payload exceeds download, decompression, or Base64 size bounds.
/// </summary>
public sealed class SubscriptionSizeLimitException : InvalidOperationException
{
    public string LimitKind { get; }

    public SubscriptionSizeLimitException(string limitKind, string message)
        : base(message)
    {
        LimitKind = limitKind;
    }
}

/// <summary>
/// Thrown when an HTTP redirect during subscription fetch violates redirect safety rules
/// (unsafe scheme, HTTPS downgrade, embedded credentials, missing target, or redirect loop).
/// </summary>
public sealed class SubscriptionRedirectException : InvalidOperationException
{
    public SubscriptionRedirectException(string message)
        : base(message)
    {
    }
}
