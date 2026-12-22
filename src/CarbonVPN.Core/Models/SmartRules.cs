namespace CarbonVPN.Core.Models;

public sealed record SmartRuleStatus(bool Enabled = false, DateTimeOffset? UpdatedAt = null,
    bool Updating = false, bool UpdateFailed = false, bool Applied = false, int PendingCount = 0);
public sealed record SmartRuleReview(Guid Token, string[] Domains);

internal sealed record SmartList(string[] Domains, DateTimeOffset UpdatedAt);

internal sealed class SmartRuleLists
{
    internal SmartList? RuDirect { get; set; }
    internal SmartList? AdBlock { get; set; }
}
