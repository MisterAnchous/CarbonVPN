using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    public async Task<NodeCompatibilityReport> DiagnoseNodeCompatibilityAsync(
        string serverId,
        string? probeExitUrl = null,
        CancellationToken ct = default,
        string? probeDnsServer = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        (ServerNode node, List<ServerNode> catalog, AppConfig cfgCopy) = CaptureNodeForCompatibility(serverId);

        return await NodeCompatibilityService.DiagnoseNodeAsync(
            node,
            catalog,
            cfgCopy,
            _core.MihomoExePath,
            _core.ProbeWorkDir,
            isPreviewMode: IsPreviewMode,
            probeExitUrl: probeExitUrl,
            probeDnsServer: probeDnsServer,
            ct: ct).ConfigureAwait(false);
    }

    public async Task<NodeCompatibilityReport> AutoTuneNodeCompatibilityAsync(
        string serverId,
        string? probeExitUrl = null,
        CancellationToken ct = default,
        string? probeDnsServer = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        (ServerNode node, List<ServerNode> catalog, AppConfig cfgCopy) = CaptureNodeForCompatibility(serverId);

        (NodeCompatibilityReport report, NodeCompatibilityOverride? winningOverride) =
            await NodeCompatibilityService.AutoTuneNodeAsync(
                node,
                catalog,
                cfgCopy,
                _core.MihomoExePath,
                _core.ProbeWorkDir,
                isPreviewMode: IsPreviewMode,
                probeExitUrl: probeExitUrl,
                probeDnsServer: probeDnsServer,
                ct: ct).ConfigureAwait(false);

        if (winningOverride is { HasAnyEffect: true })
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await ChangeCompatibilityOverrideLockedAsync(node.Name, winningOverride, ct).ConfigureAwait(false);
            }
            finally
            {
                _opLock.Release();
            }

            NotifyStateChanged();
        }

        return report;
    }

    public async Task<AppStateSnapshot> ClearNodeCompatibilityOverrideAsync(
        string serverId,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? resolved = _subscriptions.ResolveServerKey(serverId);
            string targetKey = string.IsNullOrWhiteSpace(resolved) ? (serverId?.Trim() ?? string.Empty) : resolved;
            await ChangeCompatibilityOverrideLockedAsync(targetKey, null, ct).ConfigureAwait(false);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task ChangeCompatibilityOverrideLockedAsync(
        string key, NodeCompatibilityOverride? value, CancellationToken ct)
    {
        NodeCompatibilityOverride? previous;
        lock (_snapshotLock)
        {
            var overrides = _config.NodeCompatibilityOverrides ??= new(StringComparer.Ordinal);
            if (!overrides.TryGetValue(key, out previous) && value is null) return;
            SetOverride(value);
        }

        await ReloadAndSaveLockedAsync(
            () => SetOverride(previous), AppLocalization.T("controller.rollbackRoutesFailed"), ct)
            .ConfigureAwait(false);

        void SetOverride(NodeCompatibilityOverride? item)
        {
            if (item is null) _config.NodeCompatibilityOverrides.Remove(key);
            else _config.NodeCompatibilityOverrides[key] = item;
        }
    }

    private (ServerNode Node, List<ServerNode> Catalog, AppConfig ConfigCopy) CaptureNodeForCompatibility(string serverId)
    {
        lock (_snapshotLock)
        {
            string? resolved = _subscriptions.ResolveServerKey(serverId);
            string lookup = string.IsNullOrWhiteSpace(resolved) ? (serverId?.Trim() ?? string.Empty) : resolved;
            List<ServerNode> catalog = [.. _subscriptions.Nodes];
            ServerNode? match = catalog.FirstOrDefault(n => string.Equals(n.Name, lookup, StringComparison.Ordinal));
            AppConfig cfgCopy = _config.CopyForRoutes();
            if (match is null) throw new InvalidOperationException(AppLocalization.T("compat.error.nodeNotFound"));
            return (match, catalog, cfgCopy);
        }
    }
}
