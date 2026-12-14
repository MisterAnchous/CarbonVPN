using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed class ReviewedImport
{
    internal ReviewedImport(CatalogEntry[] before, CatalogEntry[] entries) =>
        (Before, Entries) = (before, entries);

    private readonly long _deadline = Environment.TickCount64 + 180_000;
    internal bool Expired => Environment.TickCount64 >= _deadline;
    internal CatalogEntry[] Before { get; }
    internal CatalogEntry[] Entries { get; }
    public string Token { get; } = Guid.NewGuid().ToString("N");
    public int Count => Entries[^1].Nodes.Count;
    public int Skipped => Entries[^1].Profile.Meta.ImportReport?.SkippedNodes ?? 0;
    public bool Redirected => Entries[^1].Profile.Meta.ImportReport?.RedirectedCrossOrigin == true;
}

public sealed partial class VpnController
{
    private bool _firstRun;
    public void DismissWelcome() => _firstRun = false;

    public Task<ReviewedImport> ReviewImportAsync(SubscriptionChange change, CancellationToken ct = default) =>
        _subscriptions.ReviewAsync(change, ct);

    public Task<AppStateSnapshot> AcceptImportAsync(ReviewedImport review, CancellationToken ct = default) =>
        _subscriptions.AcceptAsync(review, ct);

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
