using System.Text.Json.Serialization;

namespace CarbonVPN.Core.Models;

// The original choice survives a temporary switch. Only the policy crosses
// the settings/backup boundary. A replacement must qualify again after restart.
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record RecoveryPolicy
{
    public bool Enabled { get; init; }
    public bool Restricted { get; init; }
    public string[] Countries { get; init; } = [];

    // Null means the pinned source or the only known source on upgrade.
    // An explicitly empty scope stays closed even if the catalog later shrinks.
    public string[]? ProfileIds { get; init; }

    internal string? Current { get; init; }

    internal RecoveryPolicy Copy() => this with { Countries = [.. Countries], ProfileIds = ProfileIds == null ? null : [.. ProfileIds] };
    internal bool SameRules(RecoveryPolicy policy) => Enabled == policy.Enabled &&
        Restricted == policy.Restricted && Countries.SequenceEqual(policy.Countries) &&
        (ProfileIds == null ? policy.ProfileIds == null :
            policy.ProfileIds != null && ProfileIds.SequenceEqual(policy.ProfileIds));

    internal static bool Valid(RecoveryPolicy? p) => p?.Countries is { Length: <= 256 } codes &&
        (!p.Restricted || codes.Length != 0) &&
        codes.All(code => code is { Length: 2 } && code.All(char.IsAsciiLetterUpper)) &&
        codes.Distinct(StringComparer.Ordinal).Count() == codes.Length &&
        (p.ProfileIds == null || p.ProfileIds is { Length: <= 256 } ids &&
            ids.All(id => Guid.TryParseExact(id, "N", out var guid) && guid.ToString("N") == id) &&
            ids.Distinct(StringComparer.Ordinal).Count() == ids.Length);

    internal RecoveryPolicy BindCountry(List<SubscriptionProfile>? profiles) =>
        ProfileIds != null || profiles is not { Count: > 0 } ? this :
        this with { ProfileIds = profiles.Count == 1 ? [profiles[0].Id] : [] };

    internal bool Allows(string country) => !Restricted || Countries.Contains(country, StringComparer.OrdinalIgnoreCase);
}

public sealed record RouteHealth(string Group, string State, bool Restricted);
