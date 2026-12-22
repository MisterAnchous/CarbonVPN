using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed class ReviewedImport
{
    internal ReviewedImport(CatalogEntry[] before, CatalogEntry[] entries, string? replacedId)
    {
        (Before, Entries) = (before, entries);
        _changed = replacedId == null ? entries[^1] : entries.Single(e => e.Profile.Id == replacedId);
    }

    private readonly CatalogEntry _changed;

    private readonly long _deadline = Environment.TickCount64 + 180_000;
    internal bool Expired => Environment.TickCount64 >= _deadline;
    internal CatalogEntry[] Before { get; }
    internal CatalogEntry[] Entries { get; }
    public string Token { get; } = Guid.NewGuid().ToString("N");
    public int Count => _changed.Nodes.Count;
    public int Skipped => _changed.Profile.Meta.ImportReport?.SkippedNodes ?? 0;
    public bool Redirected => _changed.Profile.Meta.ImportReport?.RedirectedCrossOrigin == true;
    public string FirstRoute => FirstExit(_changed) switch
    {
        null => "unavailable",
        { IsLte: true } => "metered",
        var first when UserChains.RequiresHop(first) => "fixed",
        _ => "automatic"
    };

    internal static ServerNode? FirstExit(CatalogEntry entry) => entry.Nodes
        .Where(n => !PresetCatalog.ProviderHeuristics.EffectiveDefault.MatchesGamingProtocolViolation(n))
        .OrderBy(n => n.IsLte).ThenBy(n => n.IsBridge).FirstOrDefault();

    internal CatalogEntry[] ForNewLink(bool autoUpdate)
    {
        if (Entries.Length != Before.Length + 1 || _changed.Source?.Url.Length is not > 0)
            throw new InvalidOperationException(Localization.AppLocalization.T("sub.listChangedRetry"));
        var result = Entries.ToArray();
        result[^1] = _changed with { Profile = _changed.Profile with { AutoUpdate = autoUpdate } };
        return result;
    }
}

public sealed record FirstConnectionOptions(bool Recovery, bool AutoUpdate, bool AllowMetered = false);

public sealed partial class VpnController
{
    private bool _firstRun;
    public void DismissWelcome() => _firstRun = false;

    public Task<ReviewedImport> ReviewImportAsync(SubscriptionChange change, CancellationToken ct = default) =>
        _subscriptions.ReviewAsync(change, ct);

    public Task<AppStateSnapshot> AcceptImportAsync(ReviewedImport review, CancellationToken ct = default,
        bool? autoUpdate = null) => _subscriptions.AcceptAsync(review, ct, autoUpdate: autoUpdate);

    internal static bool CanSetUpFirstConnection(AppConfig cfg) =>
        cfg.InitialSetupPending && !cfg.GuardEnabled && cfg.MainVpnEnabled &&
        cfg.Profiles is not { Count: > 0 } && cfg.RecoveryCandidates is not { Count: > 0 } &&
        cfg.MainSelectionMode == "CountryAuto" && cfg.MainPinnedServer == null &&
        !cfg.MainRecovery.Restricted && cfg.MainRecovery.ProfileIds == null;

    internal static CatalogEntry PrepareFirstConnection(AppConfig cfg, CatalogEntry entry, FirstConnectionOptions options)
    {
        if (!CanSetUpFirstConnection(cfg) || !entry.Profile.Enabled)
            throw new InvalidOperationException(Localization.AppLocalization.T("sub.listChangedRetry"));
        var first = ReviewedImport.FirstExit(entry);
        if (first == null || first.IsLte != options.AllowMetered)
            throw new InvalidOperationException(Localization.AppLocalization.T("sub.listChangedRetry"));
        // Consent for a metered exit applies to this pin only. Required hops
        // also remain pinned, even if a stale client asks for recovery.
        bool search = options.Recovery && !first.IsLte && !UserChains.RequiresHop(first);
        cfg.MainSelectionMode = search ? "CountryAuto" : "PinnedServer";
        cfg.MainPinnedServer = search ? null : first.Name;
        cfg.MainCountryCode = first.CountryCode;
        cfg.MainRecovery = new() { Enabled = search, ProfileIds = [entry.Profile.Id] };
        return entry with { Profile = entry.Profile with { AutoUpdate = options.AutoUpdate && entry.Source?.Url.Length > 0 } };
    }

    public Task<AppStateSnapshot> AcceptFirstConnectionAsync(ReviewedImport review, FirstConnectionOptions options,
        CancellationToken ct = default) => _subscriptions.AcceptAsync(review, ct, options);

    public async Task<bool> VerifyFirstConnectionAsync(string id)
    {
        if (IsPreviewMode || IsSelfTestMode || _core.ApiClient is not { } api) return false;
        if (GetRunningMixedPortOrNull() is not int port) return false;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var ct = limit.Token;
        async Task<bool> MatchesAsync() =>
            _core.IsRunning && _core.ApiClient == api && _config.MainVpnEnabled &&
            _config.MainPinnedServer == id && _subscriptions.Nodes.Any(n => n.Name == id) &&
            (!IsSystemProxyMode || _core.IsSystemProxyApplied) &&
            (await api.ReadMainAsync(false, ct).ConfigureAwait(false)).Id == id;
        try
        {
            // mihomo's /delay can return a duration even for a captive portal response.
            // Check the actual HTTPS status through the running client's proxy.
            return await CheckExitAsync(MatchesAsync, async url =>
                (await NodeCompatibilityService.ExecuteMixedConnectExitCheckAsync(port, url, 3000, ct)
                    .ConfigureAwait(false)).Ok).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or
            InvalidDataException or JsonException or ObjectDisposedException) { return false; }
    }

    internal static async Task<bool> CheckExitAsync(Func<Task<bool>> matches, Func<string, Task<bool>> probe)
    {
        if (!await matches().ConfigureAwait(false)) return false;
        bool answered = await probe("https://www.gstatic.com/generate_204").ConfigureAwait(false) ||
            await probe(NodeCompatibilityService.DefaultFallbackProbeUrl).ConfigureAwait(false);
        return answered && await matches().ConfigureAwait(false);
    }
}
