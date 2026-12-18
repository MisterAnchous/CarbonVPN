using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// A route owns its selector. Sharing COUNTRY_x across rules is safe only for
// legacy URL-test selection. A recovered route must not move its neighbours.
internal sealed record RecoveryRoute(string Group, RecoveryPolicy Policy, string Country, string? Pin,
    ServerNode[] Eligible, string? VerifyOnly = null)
{
    internal ServerNode? Selected => Policy.Current != null && Eligible.FirstOrDefault(n => n.Name == Policy.Current) is { } current
        ? current : Eligible.FirstOrDefault();
    internal string? Initial => VerifyOnly ?? Selected?.Name;

    // Applying a change to a sibling rebuilds all route descriptions. Reuse an
    // in-flight check only while this route and the actual nodes are identical.
    // A reimport can replace credentials under exactly the same server name.
    internal bool SameSelection(RecoveryRoute next) => ReferenceEquals(this, next) ||
        Group == next.Group && Country == next.Country && Pin == next.Pin && VerifyOnly == next.VerifyOnly &&
        Policy.SameRules(next.Policy) && Initial == next.Initial && ReferenceEquals(Selected, next.Selected);

    internal bool SameStandbys(RecoveryRoute next) => SameSelection(next) &&
        Eligible.SequenceEqual(next.Eligible, ReferenceEqualityComparer.Instance);

    internal List<string> Options()
    {
        if (Initial is not { } target) return ["REJECT"];
        return [target, .. Eligible.Where(n => n.Name != target).Select(n => n.Name)];
    }

    internal static RecoveryRoute? Create(AppConfig config, IReadOnlyList<ServerNode> catalog, TunnelRule? tunnel = null)
    {
        bool main = tunnel == null;
        RecoveryPolicy policy = main ? config.MainRecovery : tunnel!.Recovery;
        if (main && !config.MainVpnEnabled) return null;
        if (tunnel != null && (!tunnel.Enabled || tunnel.RouteMode is not
                (TunnelRouteMode.CountryAuto or TunnelRouteMode.PinnedServer or TunnelRouteMode.MoscowAuto))) return null;

        string? pin = main ? (string.Equals(config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase)
            ? config.MainPinnedServer : null)
            : tunnel!.RouteMode == TunnelRouteMode.PinnedServer ? tunnel.TargetKey : null;
        ServerNode? pinned = pin == null ? null : catalog.FirstOrDefault(n => n.Name == pin);
        bool moscow = tunnel?.RouteMode == TunnelRouteMode.MoscowAuto;
        string country = pinned?.CountryCode ?? (moscow ? "RU" :
            tunnel?.RouteMode == TunnelRouteMode.CountryAuto ? tunnel.TargetKey : config.MainCountryCode);
        string group = main ? "MAIN-VPN" : $"TUNNEL_{tunnel!.Id}";
        RecoveryRoute Block() => new(group, policy, country, pin, []);
        // Never replace a required hop with a plain exit. A change in the
        // provider's catalog must not bypass a saved country restriction either.
        if (UserChains.IsChain(pin) || pinned != null && UserChains.RequiresHop(pinned))
            return pinned != null && policy.Enabled &&
                (!RecoveryPolicy.Valid(policy) || !policy.Allows(country)) ? Block() : null;
        // A verified personal server supplies its own transport fallback, even
        // when provider rules and cross-server failover are both disabled.
        if (!policy.Enabled)
        {
            if (pinned is not { IsPersonalServer: true, Protocol: "hysteria2" }) return null;
            var fallback = catalog.FirstOrDefault(n => n.IsPersonalServer && n.Protocol == "vless" &&
                n.ProviderId == pinned.ProviderId && n.Server == pinned.Server && n.CountryCode == country);
            return fallback == null ? null : new(group, policy, country, pin, [pinned, fallback]);
        }
        if (!RecoveryPolicy.Valid(policy) || (pin != null && pinned == null && tunnel?.KillSwitch == true))
            return Block();
        var profile = PresetCatalog.ProviderHeuristics.EffectiveDefault;
        if (pinned != null && profile.MatchesGamingProtocolViolation(pinned)) return Block();

        IEnumerable<ServerNode> pool = moscow ? NodeCatalog.GetCleanMoscowNodes(catalog, config.HotspotLteMode) : catalog;
        // Match normal country selection on metered/LTE subscriptions. Never
        // silently choose a billed LTE node when that country has regular exits.
        var candidates = pool.Where(n => !UserChains.RequiresHop(n) && policy.Allows(n.CountryCode) &&
                !profile.MatchesGamingProtocolViolation(n))
            .GroupBy(n => n.CountryCode, StringComparer.OrdinalIgnoreCase)
            .SelectMany(g => {
                bool lte = config.HotspotLteMode ? g.Any(n => n.IsLte) : g.All(n => n.IsLte);
                return g.Where(n => n.IsLte == lte || n == pinned && (!main || !config.HotspotLteMode));
            })
            .OrderByDescending(n => n == pinned)
            .ThenByDescending(n => n.CountryCode.Equals(country, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        return new(group, policy, country, pin, candidates);
    }
}
