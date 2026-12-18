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

    internal string? Current { get; init; }

    internal RecoveryPolicy Copy() => this with { Countries = [.. Countries] };
    internal bool SameRules(RecoveryPolicy policy) => Enabled == policy.Enabled &&
        Restricted == policy.Restricted && Countries.SequenceEqual(policy.Countries);

    internal static bool Valid(RecoveryPolicy? p) => p?.Countries is { Length: <= 256 } codes &&
        (!p.Restricted || codes.Length != 0) &&
        codes.All(code => code is { Length: 2 } && code.All(char.IsAsciiLetterUpper)) &&
        codes.Distinct(StringComparer.Ordinal).Count() == codes.Length;

    internal bool Allows(string country) => !Restricted || Countries.Contains(country, StringComparer.OrdinalIgnoreCase);
}

public sealed record RouteHealth(string Group, string State, bool Restricted);
