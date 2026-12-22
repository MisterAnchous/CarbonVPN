namespace CarbonVPN.Core.Models;

// Stored in config.json. The URL and the original response only exist in
// the encrypted payload identified by Revision.
public sealed record SubscriptionProfile
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string? Revision { get; init; }
    public string Alias { get; init; } = "";
    public bool Enabled { get; init; } = true;
    public bool AutoUpdate { get; init; }
    // A confirmed withdrawal outlives later network errors. Only a new valid response clears it.
    public bool AccessWithdrawn { get; init; }
    public int IntervalHours { get; init; } = 12;
    // Per-profile HWID consent state: "private" | "pseudonym" | "denied" | "legacy" (null in legacy profiles).
    public string? HwidMode { get; init; }
    // Normalized origin (scheme://host[:port]) approved for pseudonymous HWID.
    public string? HwidOrigin { get; init; }
    // Local only. Binds an approval to the same seed and profile across launches.
    public string? HwidBinding { get; init; }
    // SHA-256 fingerprint of a user-approved routing header / Happ routing profile subset.
    public string? ApprovedRoutingFingerprint { get; init; }
    // User explicitly confirmed importing partially compatible nodes (e.g. from Xray/sing-box JSON).
    public bool AllowPartialNodes { get; init; }
    // Local confirmation only. Never inferred from a subscription title, URL or provider rules.
    public string? VerifiedVpsDigest { get; init; }
    public SubscriptionMeta Meta { get; init; } = new();
    public string Title => string.IsNullOrWhiteSpace(Alias) ? Meta.Title : Alias;
}

public sealed record SubscriptionView(string Id, string Title, bool Enabled, bool AutoUpdate,
    int IntervalHours, bool NeedsSource, bool IsLocal, SubscriptionMeta Meta,
    string HwidMode = "private", string? HwidOrigin = null, bool AllowPartialNodes = false, string? StorageStatus = null,
    ProviderRoutingOffer? ClashRules = null, bool AccessWithdrawn = false);

public sealed record SubscriptionChange(string Action, string? Id = null, string? Source = null,
    string? Title = null, bool? Enabled = null, bool? AutoUpdate = null, int? IntervalHours = null,
    string? ImportToken = null, string? MatchId = null,
    bool? HwidConsent = null, string? HwidMode = null, string? ApproveRoutingFingerprint = null,
    string? PartialMode = null, bool RenewHwid = false);

public sealed record ImportPreview(
    string Token,
    string Description,
    bool IsLocal,
    string? SuggestedTitle = null,
    string? Scheme = null);
