namespace CarbonVPN.Core.Services;

/// <summary>
/// Unified extensible subscription parsing pipeline:
/// FormatDetector -> registered ISubscriptionFormatParser -> NormalizedSubscription (Nodes + ClashRouting + Meta + ValidationReport).
/// Future formats (Xray JSON, sing-box JSON, etc.) plug in via <see cref="ISubscriptionFormatParser"/>
/// without touching <see cref="SubscriptionFetcher"/> or <see cref="SubscriptionCoordinator"/>.
/// </summary>
internal sealed class SubscriptionPipeline
{
    private readonly IReadOnlyList<ISubscriptionFormatParser> _parsers;
    private readonly SubscriptionImportLimits _defaultLimits;

    public static SubscriptionPipeline Default { get; } = new(
    [
        new WireGuardConfParser(),
        new XrayJsonSubscriptionParser(),
        new SingBoxJsonSubscriptionParser(),
        new ClashYamlSubscriptionParser(),
        new UriListSubscriptionParser()
    ]);

    public SubscriptionPipeline(
        IEnumerable<ISubscriptionFormatParser> parsers,
        SubscriptionImportLimits? defaultLimits = null)
    {
        ArgumentNullException.ThrowIfNull(parsers);
        _parsers = [.. parsers];
        _defaultLimits = defaultLimits ?? SubscriptionImportLimits.Default;
    }

    public NormalizedSubscription Parse(
        string rawText,
        SubscriptionImportLimits? limitsOverride = null,
        bool includePartial = false)
    {
        SubscriptionImportLimits limits = limitsOverride ?? _defaultLimits;
        List<DetectedSubscriptionFormat> candidates = FormatDetector.DetectCandidates(rawText, limits);
        if (candidates.Count == 0)
        {
            return EmptyResult(new DetectedSubscriptionFormat(SubscriptionFormatKind.Unknown, "unknown", string.Empty, false));
        }

        if (candidates.Count == 1 && candidates[0].Kind == SubscriptionFormatKind.Html)
        {
            return EmptyResult(candidates[0]);
        }

        NormalizedSubscription? fallbackEmpty = null;
        foreach (DetectedSubscriptionFormat candidate in candidates)
        {
            foreach (ISubscriptionFormatParser parser in _parsers)
            {
                if (!parser.CanParse(candidate))
                {
                    continue;
                }

                NormalizedSubscription? parsed = parser.Parse(candidate, limits, includePartial);
                if (parsed is null)
                {
                    continue;
                }

                if (parsed.Nodes.Count > 0 || parsed.EffectivePartialCandidates.Count > 0)
                {
                    return parsed;
                }

                fallbackEmpty ??= parsed;
            }
        }

        return fallbackEmpty ?? EmptyResult(candidates[0]);
    }

    private static NormalizedSubscription EmptyResult(DetectedSubscriptionFormat format) =>
        new([], null, new DocumentSubscriptionMeta(), format, new SubscriptionValidationReport { Format = format.FormatId }, PartialCandidateNodes: []);
}
