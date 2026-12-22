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

    internal static string[] Scope(RecoveryPolicy policy, IReadOnlyList<ServerNode> catalog, string? pin)
    {
        if (policy.ProfileIds != null) return policy.ProfileIds;
        if (UserChains.IsLeaf(pin) || UserChains.IsChain(pin)) return [pin![5..37]];
        if (pin != null && catalog.FirstOrDefault(n => n.Name == pin) is { } pinned) return [pinned.ProviderId];
        string[] sources = [.. catalog.Select(n => n.ProviderId).Distinct(StringComparer.Ordinal).Take(2)];
        return sources.Length == 1 ? sources : [];
    }

    // Service presets choose exits silently. Use the same sources and billing
    // consent as the main route for automatic choices. Explicit pins are separate.
    internal static List<ServerNode> AutomaticServices(AppConfig config, IReadOnlyList<ServerNode> nodes)
    {
        var policy = config.MainRecovery;
        if (!RecoveryPolicy.Valid(policy) || UserChains.MainRequiresHop(config, nodes)) return [];
        string? pin = config.MainSelectionMode == "PinnedServer" ? config.MainPinnedServer : null;
        var scope = Scope(policy, nodes, pin);
        var profile = PresetCatalog.ProviderHeuristics.EffectiveDefault;
        return [.. nodes.Where(n => n.Chain == null && scope.Contains(n.ProviderId) && !profile.MatchesGamingProtocolViolation(n) &&
            (!n.IsLte || config.HotspotLteMode || n.Name == pin) && (!policy.Enabled || policy.Allows(n.CountryCode)))];
    }

    internal static void ValidateMainChain(AppConfig draft, IReadOnlyList<ServerNode> catalog)
    {
        if (draft.MainSelectionMode != "PinnedServer" || !UserChains.IsChain(draft.MainPinnedServer)) return;
        if (!catalog.Any(n => n.Name == draft.MainPinnedServer && n.Chain != null))
            throw new InvalidOperationException(Localization.AppLocalization.T("sub.listChangedRetry"));
        if (Create(draft, catalog) is { Initial: null })
            throw new InvalidOperationException(Localization.AppLocalization.T("recovery.chainConflict"));
    }

    internal static RecoveryRoute? Create(AppConfig config, IReadOnlyList<ServerNode> catalog, TunnelRule? tunnel = null)
    {
        bool main = tunnel == null;
        RecoveryPolicy policy = main ? config.MainRecovery : tunnel!.Recovery;
        if (main && !config.MainVpnEnabled) return null;
        if (tunnel != null && (!tunnel.Enabled || tunnel.RouteMode is not
                (TunnelRouteMode.CountryAuto or TunnelRouteMode.PinnedServer or TunnelRouteMode.MoscowAuto))) return null;

        bool pinRequired = main ? string.Equals(config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase)
            : tunnel!.RouteMode == TunnelRouteMode.PinnedServer;
        string? pin = pinRequired ? main ? config.MainPinnedServer : tunnel!.TargetKey : null;
        ServerNode? pinned = pin == null ? null : catalog.FirstOrDefault(n => n.Name == pin);
        bool moscow = tunnel?.RouteMode == TunnelRouteMode.MoscowAuto;
        string country = pinned?.CountryCode ?? (moscow ? "RU" :
            tunnel?.RouteMode == TunnelRouteMode.CountryAuto ? tunnel.TargetKey : config.MainCountryCode);
        string group = main ? "MAIN-VPN" : $"TUNNEL_{tunnel!.Id}";
        RecoveryRoute Block() => new(group, policy, country, pin, []);
        string[] scope = Scope(policy, catalog, pin);
        bool inScope(ServerNode n) => scope.Contains(n.ProviderId, StringComparer.Ordinal);
        // Never replace a required hop with a plain exit. A change in the
        // provider's catalog must not bypass a saved country restriction either.
        if (UserChains.IsChain(pin) || pinned != null && UserChains.RequiresHop(pinned))
            return pinned != null && policy.Enabled &&
                (!RecoveryPolicy.Valid(policy) || !policy.Allows(country) || !inScope(pinned)) ? Block() : null;
        // A verified personal server supplies its own transport fallback, even
        // when provider rules and cross-server failover are both disabled.
        if (!policy.Enabled)
        {
            if (pinned is not { IsPersonalServer: true, Protocol: "hysteria2" }) return null;
            var fallback = catalog.FirstOrDefault(n => n.IsPersonalServer && n.Protocol == "vless" &&
                n.ProviderId == pinned.ProviderId && n.Server == pinned.Server && n.CountryCode == country);
            return fallback == null ? null : new(group, policy, country, pin, [pinned, fallback]);
        }
        // A missing managed pin could have been a required provider hop.
        // Its name hash alone cannot prove that a bare exit is safe.
        if (!RecoveryPolicy.Valid(policy) || (pinRequired && pinned == null &&
            (tunnel?.KillSwitch == true || UserChains.RequiresPinnedPath(config, pin, null))))
            return Block();
        var profile = PresetCatalog.ProviderHeuristics.EffectiveDefault;
        if (pinned != null && profile.MatchesGamingProtocolViolation(pinned)) return Block();

        IEnumerable<ServerNode> pool = moscow ? NodeCatalog.GetCleanMoscowNodes(catalog, config.HotspotLteMode) : catalog;
        // A missing ordinary exit is not consent to use a separately billed one.
        var candidates = pool.Where(n => inScope(n) && !UserChains.RequiresHop(n) &&
                policy.Allows(n.CountryCode) && !profile.MatchesGamingProtocolViolation(n) &&
                (!n.IsLte || config.HotspotLteMode || n == pinned))
            .OrderByDescending(n => n == pinned)
            .ThenByDescending(n => n.CountryCode.Equals(country, StringComparison.OrdinalIgnoreCase))
            .ThenBy(n => n.IsBridge)
            .ToArray();
        if (main && pin == null && config.LastVerifiedAutoServer is { } last &&
            candidates.FirstOrDefault(n => n.Name == last) is { } preferred)
        {
            country = preferred.CountryCode;
            candidates = [.. candidates.OrderByDescending(n => n == preferred)
                .ThenByDescending(n => n.CountryCode == country)];
        }
        return new(group, policy, country, pin, candidates);
    }
}
