namespace CarbonVPN.Core.Models;

public sealed record SmartRuleStatus(bool Enabled = false, DateTimeOffset? UpdatedAt = null,
    bool Updating = false, bool UpdateFailed = false, bool Applied = false);

internal sealed record SmartList(string[] Domains, DateTimeOffset UpdatedAt);

internal sealed class SmartRuleLists
{
    internal SmartList? RuDirect { get; set; }
    internal SmartList? AdBlock { get; set; }
}
