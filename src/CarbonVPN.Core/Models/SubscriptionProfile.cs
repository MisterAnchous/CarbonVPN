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
    public int IntervalHours { get; init; } = 12;
    public SubscriptionMeta Meta { get; init; } = new();
    public string Title => string.IsNullOrWhiteSpace(Alias) ? Meta.Title : Alias;
}

public sealed record SubscriptionView(string Id, string Title, bool Enabled, bool AutoUpdate,
    int IntervalHours, bool NeedsSource, bool IsLocal, SubscriptionMeta Meta);

public sealed record SubscriptionChange(string Action, string? Id = null, string? Source = null,
    string? Title = null, bool? Enabled = null, bool? AutoUpdate = null, int? IntervalHours = null,
    string? ImportToken = null, string? MatchId = null);

public sealed record ImportPreview(
    string Token,
    string Description,
    bool IsLocal,
    string? SuggestedTitle = null,
    string? Scheme = null);
