namespace CarbonVPN.Core.Models;

/// <summary>
/// Safe, secret-free diagnostic item describing why nodes, parameters, or rules were skipped during import.
/// </summary>
public sealed record SubscriptionImportIssue(
    string Code,
    int Count,
    string? Detail = null);

/// <summary>
/// Safe, secret-free per-node conversion outcome for Xray JSON / sing-box JSON and other structured imports.
/// Never contains credentials, UUIDs, passwords, keys, IPs, or raw config dumps.
/// </summary>
public sealed record NodeCompatibilitySummary
{
    public string Name { get; init; } = string.Empty;
    public string Protocol { get; init; } = string.Empty;
    /// <summary>
    /// One of: "compatible", "partial", "incompatible".
    /// </summary>
    public string Status { get; init; } = "compatible";
    public List<string> Differences { get; init; } = [];
}

/// <summary>
/// Safe preview of compatible routing rules supplied via HTTP <c>routing</c> header or open Happ profile.
/// Rules are never applied until the user reviews this offer and explicitly approves its <see cref="Fingerprint"/>.
/// </summary>
public sealed record ProviderRoutingOffer
{
    public string Name { get; init; } = string.Empty;
    public string Fingerprint { get; init; } = string.Empty;
    public int DirectCount { get; init; }
    public int ProxyCount { get; init; }
    public int BlockCount { get; init; }
    public int TotalRules { get; init; }
    public int IgnoredCount { get; init; }
    public bool IgnoredSystemSettings { get; init; }
    public bool Approved { get; init; }
    public List<string> SampleRules { get; init; } = [];
}

/// <summary>
/// Safe, secret-free validation and normalization summary exposed to the UI and persisted in profile metadata.
/// Never includes raw subscription URLs, credentials, IP endpoints, or raw YAML/JSON/URI text.
/// </summary>
public sealed record SubscriptionImportReport
{
    public string Format { get; init; } = string.Empty;
    public int ImportedNodes { get; init; }
    public int CompatibleNodes { get; init; }
    public int PartialNodes { get; init; }
    public int IncompatibleNodes { get; init; }
    public bool PartialNodesIncluded { get; init; }
    public int IgnoredClientSections { get; init; }
    public int SkippedNodes { get; init; }
    public int BrokenChains { get; init; }
    public int UnsupportedNodes { get; init; }
    public int InvalidNodes { get; init; }
    public int DuplicateNodes { get; init; }
    public int TruncatedNodes { get; init; }
    public int SkippedParameters { get; init; }
    public int SkippedRules { get; init; }
    public int ProviderRulesCount { get; init; }
    public bool UsedFallbackUserAgent { get; init; }
    public string? FallbackUserAgentId { get; init; }
    public string? FallbackReason { get; init; }
    public bool RedirectedCrossOrigin { get; init; }
    public List<SubscriptionImportIssue> Issues { get; init; } = [];
    public List<NodeCompatibilitySummary> NodeDetails { get; init; } = [];

    public bool HasWarnings =>
        SkippedNodes > 0 || BrokenChains > 0 || SkippedParameters > 0 || SkippedRules > 0 ||
        TruncatedNodes > 0 || PartialNodes > 0 || IncompatibleNodes > 0 || IgnoredClientSections > 0;
}
