using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;
using YamlDotNet.Serialization;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Isolated (no-TUN) node compatibility diagnostics and safe per-node mode selection.
/// Distinguishes DNS, host/port reachability, TLS, server/auth mismatch, transport incompatibility,
/// intermediate chain hop failure, and unconfirmed exit. Never weakens certificate verification
/// and never mutates the user's cached subscription.
/// </summary>
public static class NodeCompatibilityService
{
    public const string DefaultPrimaryProbeUrl = "http://www.gstatic.com/generate_204";
    public const string DefaultFallbackProbeUrl = "https://cp.cloudflare.com/generate_204";

    private static readonly ISerializer YamlSerializer = new SerializerBuilder()
        .ConfigureDefaultValuesHandling(DefaultValuesHandling.Preserve)
        .DisableAliases()
        .Build();

    public static string GetModeLabel(string? modeId)
    {
        if (string.IsNullOrWhiteSpace(modeId))
        {
            return AppLocalization.T("compat.mode.default");
        }

        string key = "compat.mode." + modeId.Trim().ToLowerInvariant();
        string translated = AppLocalization.T(key);
        return string.Equals(translated, key, StringComparison.Ordinal)
            ? modeId.Trim()
            : translated;
    }

    /// <summary>
    /// Builds safe candidate overrides strictly from the node's <see cref="ProtocolCapabilities"/>.
    /// Never generates options that weaken TLS certificate validation or alter auth/REALITY settings.
    /// </summary>
    public static List<(string ModeId, NodeCompatibilityOverride Override)> BuildSafeCandidates(
        ServerNode node,
        AppConfig config)
    {
        ProtocolCapabilities caps = ProtocolCapabilities.Inspect(node);
        config.NodeCompatibilityOverrides.TryGetValue(node.Name, out NodeCompatibilityOverride? current);

        bool effectiveFrag = current?.TlsFragmentEnabled ?? (config.TlsFragmentEnabled || caps.HasTlsFragment);
        bool effectiveEch = current?.EchEnabled ?? (config.EchEnabled || caps.HasEch);
        bool effectiveSmux = current?.SmuxEnabled ?? (config.SmuxEnabled || caps.HasSmux);

        List<(string ModeId, NodeCompatibilityOverride Override)> candidates = [];
        HashSet<string> seen = new(StringComparer.Ordinal);

        void Add(string modeId, NodeCompatibilityOverride ov)
        {
            if (ov.HasAnyEffect && seen.Add(modeId))
            {
                candidates.Add((modeId, ov with { ModeId = modeId }));
            }
        }

        // 1. If smux is active (globally or from subscription), try disabling smux first.
        if (effectiveSmux && caps.SupportsSmux)
        {
            Add("disable_smux", new NodeCompatibilityOverride { SmuxEnabled = false });
        }

        // 2. TLS ClientHello fragmentation modes for TCP+TLS protocols.
        if (caps.SupportsTlsFragment)
        {
            if (!effectiveFrag)
            {
                Add("tls_fragment_balanced", new NodeCompatibilityOverride
                {
                    TlsFragmentEnabled = true,
                    TlsFragmentPreset = AntiDpiSettings.FragmentPresetBalanced
                });
                Add("tls_fragment_aggressive", new NodeCompatibilityOverride
                {
                    TlsFragmentEnabled = true,
                    TlsFragmentPreset = AntiDpiSettings.FragmentPresetAggressive
                });
            }
            else
            {
                if (!string.Equals(current?.TlsFragmentPreset, AntiDpiSettings.FragmentPresetAggressive, StringComparison.OrdinalIgnoreCase))
                {
                    Add("tls_fragment_aggressive", new NodeCompatibilityOverride
                    {
                        TlsFragmentEnabled = true,
                        TlsFragmentPreset = AntiDpiSettings.FragmentPresetAggressive
                    });
                }
                Add("disable_tls_fragment", new NodeCompatibilityOverride
                {
                    TlsFragmentEnabled = false
                });
            }

            if (effectiveSmux && caps.SupportsSmux)
            {
                Add("tls_fragment_balanced_no_smux", new NodeCompatibilityOverride
                {
                    TlsFragmentEnabled = true,
                    TlsFragmentPreset = AntiDpiSettings.FragmentPresetBalanced,
                    SmuxEnabled = false
                });
            }
        }

        // 3. ECH toggle when supported by protocol/transport (never on REALITY/ShadowTLS/Restls/JLS).
        if (caps.SupportsEch)
        {
            if (effectiveEch)
            {
                Add("disable_ech", new NodeCompatibilityOverride { EchEnabled = false });
            }
            else
            {
                Add("ech_auto", new NodeCompatibilityOverride { EchEnabled = true });
            }
        }

        return candidates;
    }

    public static async Task<NodeCompatibilityReport> DiagnoseNodeAsync(
        ServerNode node,
        IReadOnlyList<ServerNode> catalogNodes,
        AppConfig config,
        string mihomoExePath,
        string workDir,
        bool isPreviewMode = false,
        string? probeExitUrl = null,
        string? probeDnsServer = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(catalogNodes);
        ArgumentNullException.ThrowIfNull(config);

        ProtocolCapabilities caps = ProtocolCapabilities.Inspect(node);
        config.NodeCompatibilityOverrides.TryGetValue(node.Name, out NodeCompatibilityOverride? activeOverride);
        bool hasActiveOverride = activeOverride is { HasAnyEffect: true };
        string? appliedModeId = hasActiveOverride ? activeOverride!.ModeId : null;
        string? appliedModeLabel = hasActiveOverride ? GetModeLabel(appliedModeId) : null;
        List<(string ModeId, NodeCompatibilityOverride Override)> safeCandidates = BuildSafeCandidates(node, config);

        List<NodeCompatibilityStep> steps = [];

        // 1. Static capability & transport consistency check.
        string? staticError = ValidateStaticCapabilities(node, caps);
        if (staticError is not null)
        {
            steps.Add(new NodeCompatibilityStep(
                "capabilities",
                "failed",
                AppLocalization.T("compat.step.capabilities"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic(staticError)));
            return BuildReport(
                node, caps, compatible: false,
                failureKind: NodeCompatibilityFailureKinds.TransportIncompatible,
                latencyMs: null,
                canAutoTune: false,
                autoTuned: false,
                appliedModeId, appliedModeLabel, hasActiveOverride,
                usesChain: caps.HasChain, firstHopName: null,
                steps, testedModes: []);
        }

        string capSummary = FormatCapabilitySummary(caps);
        steps.Add(new NodeCompatibilityStep(
            "capabilities",
            "ok",
            AppLocalization.T("compat.step.capabilities"),
            capSummary));

        // 2. Resolve chain (dialer-proxy) dependencies if present.
        if (!TryResolveChain(node, catalogNodes, out List<ServerNode> chainNodes, out ServerNode? firstHop, out string? chainError))
        {
            steps.Add(new NodeCompatibilityStep(
                "intermediate_hop",
                "failed",
                AppLocalization.T("compat.step.intermediateHop"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic(chainError ?? "Missing or cyclic dialer-proxy hop.")));
            return BuildReport(
                node, caps, compatible: false,
                failureKind: NodeCompatibilityFailureKinds.IntermediateHopFailed,
                latencyMs: null,
                canAutoTune: false,
                autoTuned: false,
                appliedModeId, appliedModeLabel, hasActiveOverride,
                usesChain: true, firstHopName: firstHop?.DisplayName,
                steps, testedModes: []);
        }

        bool usesChain = firstHop is not null;
        if (isPreviewMode)
        {
            steps.Add(new NodeCompatibilityStep(
                "exit_probe",
                "ok",
                AppLocalization.T("compat.step.exitProbe"),
                AppLocalization.T("compat.previewOk"),
                ElapsedMs: node.PingMs ?? 42));
            return BuildReport(
                node, caps, compatible: true,
                failureKind: NodeCompatibilityFailureKinds.Ok,
                latencyMs: node.PingMs ?? 42,
                canAutoTune: false,
                autoTuned: false,
                appliedModeId, appliedModeLabel, hasActiveOverride,
                usesChain, firstHop?.DisplayName,
                steps, testedModes: [],
                customSummary: AppLocalization.T("compat.previewOk"));
        }

        // 3. Intermediate hop DNS + TCP check when chained.
        if (usesChain && firstHop is not null)
        {
            ProtocolCapabilities hopCaps = ProtocolCapabilities.Inspect(firstHop);
            (bool hopDnsOk, bool hopFakeIp, IPAddress[] hopIps, string hopDnsDetail, int hopDnsMs) =
                await CheckDnsAsync(firstHop.Server, ct).ConfigureAwait(false);
            if (!hopDnsOk)
            {
                steps.Add(new NodeCompatibilityStep(
                    "intermediate_hop",
                    "failed",
                    AppLocalization.T("compat.step.intermediateHop"),
                    CoreErrorSanitizer.SanitizeCoreDiagnostic($"{firstHop.DisplayName}: DNS failed ({hopDnsDetail})"),
                    hopDnsMs));
                return BuildReport(
                    node, caps, compatible: false,
                    failureKind: NodeCompatibilityFailureKinds.IntermediateHopFailed,
                    latencyMs: null,
                    canAutoTune: false,
                    autoTuned: false,
                    appliedModeId, appliedModeLabel, hasActiveOverride,
                    usesChain: true, firstHopName: firstHop.DisplayName,
                    steps, testedModes: []);
            }

            if (!hopFakeIp && hopIps.Length > 0 && UsesDirectTcpEndpoint(hopCaps))
            {
                (bool hopTcpOk, string hopTcpDetail, int hopTcpMs) =
                    await CheckTcpReachabilityAsync(hopIps, firstHop.Port, ct).ConfigureAwait(false);
                if (!hopTcpOk)
                {
                    steps.Add(new NodeCompatibilityStep(
                        "intermediate_hop",
                        "failed",
                        AppLocalization.T("compat.step.intermediateHop"),
                        CoreErrorSanitizer.SanitizeCoreDiagnostic($"{firstHop.DisplayName}: TCP port {firstHop.Port} unreachable ({hopTcpDetail})"),
                        hopTcpMs));
                    return BuildReport(
                        node, caps, compatible: false,
                        failureKind: NodeCompatibilityFailureKinds.IntermediateHopFailed,
                        latencyMs: null,
                        canAutoTune: false,
                        autoTuned: false,
                        appliedModeId, appliedModeLabel, hasActiveOverride,
                        usesChain: true, firstHopName: firstHop.DisplayName,
                        steps, testedModes: []);
                }
            }

            steps.Add(new NodeCompatibilityStep(
                "intermediate_hop",
                "ok",
                AppLocalization.T("compat.step.intermediateHop"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic($"{firstHop.DisplayName} ({firstHop.Server}:{firstHop.Port}) reachable")));
        }

        // 4. Direct endpoint DNS and reachability checks (for non-chained nodes).
        IPAddress[] directIps = [];
        bool verifyDnsInCore = false;
        if (!usesChain)
        {
            if (!string.IsNullOrWhiteSpace(probeDnsServer) && !IPAddress.TryParse(node.Server, out _))
            {
                verifyDnsInCore = true;
            }
            else
            {
                (bool dnsOk, bool fakeIpDetected, IPAddress[] ips, string dnsDetail, int dnsMs) =
                    await CheckDnsAsync(node.Server, ct).ConfigureAwait(false);
                directIps = ips;
                verifyDnsInCore = fakeIpDetected;
                if (!dnsOk && !verifyDnsInCore)
                {
                    steps.Add(new NodeCompatibilityStep(
                        "dns",
                        "failed",
                        AppLocalization.T("compat.step.dns"),
                        CoreErrorSanitizer.SanitizeCoreDiagnostic($"{node.Server}: {dnsDetail}"),
                        dnsMs));
                    return BuildReport(
                        node, caps, compatible: false,
                        failureKind: NodeCompatibilityFailureKinds.DnsError,
                        latencyMs: null,
                        canAutoTune: false,
                        autoTuned: false,
                        appliedModeId, appliedModeLabel, hasActiveOverride,
                        usesChain: false, firstHopName: null,
                        steps, testedModes: []);
                }

                if (!verifyDnsInCore)
                {
                    steps.Add(new NodeCompatibilityStep(
                        "dns",
                        "ok",
                        AppLocalization.T("compat.step.dns"),
                        CoreErrorSanitizer.SanitizeCoreDiagnostic(dnsDetail),
                        dnsMs));
                }
            }

            if (!verifyDnsInCore && directIps.Length > 0 && UsesDirectTcpEndpoint(caps))
            {
                (bool tcpOk, string tcpDetail, int tcpMs) =
                    await CheckTcpReachabilityAsync(directIps, node.Port, ct).ConfigureAwait(false);
                if (!tcpOk)
                {
                    steps.Add(new NodeCompatibilityStep(
                        "reachability",
                        "failed",
                        AppLocalization.T("compat.step.reachability"),
                        CoreErrorSanitizer.SanitizeCoreDiagnostic($"{node.Server}:{node.Port} — {tcpDetail}"),
                        tcpMs));
                    return BuildReport(
                        node, caps, compatible: false,
                        failureKind: NodeCompatibilityFailureKinds.Unreachable,
                        latencyMs: null,
                        canAutoTune: false,
                        autoTuned: false,
                        appliedModeId, appliedModeLabel, hasActiveOverride,
                        usesChain: false, firstHopName: null,
                        steps, testedModes: []);
                }

                steps.Add(new NodeCompatibilityStep(
                    "reachability",
                    "ok",
                    AppLocalization.T("compat.step.reachability"),
                    CoreErrorSanitizer.SanitizeCoreDiagnostic($"{node.Server}:{node.Port} TCP OK"),
                    tcpMs));
            }
            else if (!verifyDnsInCore)
            {
                steps.Add(new NodeCompatibilityStep(
                    "reachability",
                    "skipped",
                    AppLocalization.T("compat.step.reachability"),
                    $"UDP/QUIC ({caps.Transport ?? caps.Protocol}) — verified via core probe"));
            }
        }

        // 5. Isolated no-TUN core exit probe (and intermediate hop / Fake-IP-safe DNS verification).
        if (!File.Exists(mihomoExePath))
        {
            throw new InvalidOperationException(AppLocalization.T("compat.error.coreMissing"));
        }

        CoreProbeOutcome coreOutcome = await RunIsolatedCoreProbeAsync(
            node, chainNodes, firstHop, config, mihomoExePath, workDir,
            extraCandidates: null, probeExitUrl: probeExitUrl,
            verifyDnsHost: verifyDnsInCore ? node.Server : null,
            probeDnsServer: probeDnsServer, ct: ct).ConfigureAwait(false);

        if (coreOutcome.DnsFailed)
        {
            steps.Add(new NodeCompatibilityStep(
                "dns",
                "failed",
                AppLocalization.T("compat.step.dns"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic($"{node.Server}: {coreOutcome.DelayMessage ?? "DNS resolution failed (NXDOMAIN/SERVFAIL)"}")));
            return BuildReport(
                node, caps, compatible: false,
                failureKind: NodeCompatibilityFailureKinds.DnsError,
                latencyMs: null,
                canAutoTune: false,
                autoTuned: false,
                appliedModeId, appliedModeLabel, hasActiveOverride,
                usesChain: false, firstHopName: null,
                steps, testedModes: []);
        }

        if (verifyDnsInCore)
        {
            if (directIps.Length == 0 && coreOutcome.ResolvedAddresses is { Count: > 0 })
            {
                directIps = [.. coreOutcome.ResolvedAddresses
                    .Select(s => IPAddress.TryParse(s, out IPAddress? parsed) ? parsed : null)
                    .Where(ip => ip is not null && !IsFakeIp(ip))
                    .Cast<IPAddress>()];
            }

            steps.Add(new NodeCompatibilityStep(
                "dns",
                "ok",
                AppLocalization.T("compat.step.dns"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic($"{node.Server}: resolved via isolated redir-host DNS")));
        }

        if (coreOutcome.Success)
        {
            steps.Add(new NodeCompatibilityStep(
                "exit_probe",
                "ok",
                AppLocalization.T("compat.step.exitProbe"),
                $"HTTP 204 confirmed ({coreOutcome.DelayMs} ms)",
                coreOutcome.DelayMs));

            return BuildReport(
                node, caps, compatible: true,
                failureKind: NodeCompatibilityFailureKinds.Ok,
                latencyMs: coreOutcome.DelayMs,
                canAutoTune: false,
                autoTuned: false,
                appliedModeId, appliedModeLabel, hasActiveOverride,
                usesChain, firstHop?.DisplayName,
                steps, testedModes: []);
        }

        // 6. On failure, run optional direct strict TLS check for standard TLS TCP nodes
        // so we accurately distinguish TLS errors from post-TLS auth/transport/exit failures.
        bool directTlsAttempted = false;
        bool directTlsOk = false;
        string? directTlsError = null;
        if (!usesChain && directIps.Length > 0 && ShouldRunDirectTlsCheck(caps))
        {
            directTlsAttempted = true;
            (directTlsOk, directTlsError, int tlsMs) = await VerifyDirectTlsAsync(
                directIps, node.Port, node.Server, node.RawProxy, caps, ct).ConfigureAwait(false);
            steps.Add(new NodeCompatibilityStep(
                "tls",
                directTlsOk ? "ok" : "failed",
                AppLocalization.T("compat.step.tls"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic(directTlsOk ? "Strict TLS handshake OK" : (directTlsError ?? "TLS handshake failed")),
                tlsMs));
        }

        (string failureKind, string failureDetail) = ClassifyCoreFailure(
            caps,
            directTlsAttempted,
            directTlsOk,
            directTlsError,
            coreOutcome.DelayMessage,
            coreOutcome.CoreLog,
            coreOutcome.ExitHttpStatus,
            usesChain,
            firstHop?.DisplayName,
            coreOutcome.FirstHopHealthy);

        steps.Add(new NodeCompatibilityStep(
            "exit_probe",
            "failed",
            AppLocalization.T("compat.step.exitProbe"),
            CoreErrorSanitizer.SanitizeCoreDiagnostic(failureDetail)));

        bool canAutoTune = safeCandidates.Count > 0 && failureKind is
            NodeCompatibilityFailureKinds.TlsError or
            NodeCompatibilityFailureKinds.TransportIncompatible or
            NodeCompatibilityFailureKinds.NoConfirmedExit or
            NodeCompatibilityFailureKinds.ServerMismatch;

        return BuildReport(
            node, caps, compatible: false,
            failureKind: failureKind,
            latencyMs: null,
            canAutoTune: canAutoTune,
            autoTuned: false,
            appliedModeId, appliedModeLabel, hasActiveOverride,
            usesChain, firstHop?.DisplayName,
            steps, testedModes: []);
    }

    public static async Task<(NodeCompatibilityReport Report, NodeCompatibilityOverride? WinningOverride)> AutoTuneNodeAsync(
        ServerNode node,
        IReadOnlyList<ServerNode> catalogNodes,
        AppConfig config,
        string mihomoExePath,
        string workDir,
        bool isPreviewMode = false,
        string? probeExitUrl = null,
        string? probeDnsServer = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(catalogNodes);
        ArgumentNullException.ThrowIfNull(config);

        ProtocolCapabilities caps = ProtocolCapabilities.Inspect(node);
        List<(string ModeId, NodeCompatibilityOverride Override)> candidates = BuildSafeCandidates(node, config);

        if (isPreviewMode)
        {
            if (candidates.Count == 0)
            {
            NodeCompatibilityReport baseline = await DiagnoseNodeAsync(
                node, catalogNodes, config, mihomoExePath, workDir, isPreviewMode: true, probeExitUrl, probeDnsServer, ct).ConfigureAwait(false);
            return (baseline, null);
            }

            (string modeId, NodeCompatibilityOverride win) = candidates[0];
            NodeCompatibilityOverride applied = win with { AppliedAtUtc = DateTimeOffset.UtcNow };
            string label = GetModeLabel(modeId);
            NodeCompatibilityReport previewReport = BuildReport(
                node, caps, compatible: true,
                failureKind: NodeCompatibilityFailureKinds.Ok,
                latencyMs: node.PingMs ?? 38,
                canAutoTune: false,
                autoTuned: true,
                appliedModeId: modeId,
                appliedModeLabel: label,
                hasActiveOverride: true,
                usesChain: caps.HasChain,
                firstHopName: null,
                steps: [new NodeCompatibilityStep("auto_tune", "ok", AppLocalization.T("compat.step.autoTune"), label, node.PingMs ?? 38)],
                testedModes: [label]);
            return (previewReport, applied);
        }

        // First verify baseline — if already working, no override is required.
        NodeCompatibilityReport initial = await DiagnoseNodeAsync(
            node, catalogNodes, config, mihomoExePath, workDir, isPreviewMode: false, probeExitUrl, probeDnsServer, ct).ConfigureAwait(false);
        if (initial.Compatible || candidates.Count == 0 ||
            initial.FailureKind is NodeCompatibilityFailureKinds.DnsError or
                NodeCompatibilityFailureKinds.Unreachable or
                NodeCompatibilityFailureKinds.IntermediateHopFailed)
        {
            return (initial, null);
        }

        if (!TryResolveChain(node, catalogNodes, out List<ServerNode> chainNodes, out ServerNode? firstHop, out _))
        {
            return (initial, null);
        }

        CoreProbeOutcome tuneOutcome = await RunIsolatedCoreProbeAsync(
            node, chainNodes, firstHop, config, mihomoExePath, workDir,
            extraCandidates: candidates, probeExitUrl: probeExitUrl,
            verifyDnsHost: null, probeDnsServer: probeDnsServer, ct: ct).ConfigureAwait(false);

        List<NodeCompatibilityStep> steps = [.. initial.Steps];
        List<string> testedLabels = [.. tuneOutcome.TestedCandidateLabels];

        if (tuneOutcome.Success && tuneOutcome.WinningCandidate is { } winner)
        {
            NodeCompatibilityOverride persisted = winner.Override with { AppliedAtUtc = DateTimeOffset.UtcNow };
            string label = GetModeLabel(winner.ModeId);
            steps.Add(new NodeCompatibilityStep(
                "auto_tune",
                "ok",
                AppLocalization.T("compat.step.autoTune"),
                CoreErrorSanitizer.SanitizeCoreDiagnostic($"{label} — HTTP 204 OK ({tuneOutcome.DelayMs} ms)"),
                tuneOutcome.DelayMs));

            NodeCompatibilityReport okReport = BuildReport(
                node, caps, compatible: true,
                failureKind: NodeCompatibilityFailureKinds.Ok,
                latencyMs: tuneOutcome.DelayMs,
                canAutoTune: false,
                autoTuned: true,
                appliedModeId: winner.ModeId,
                appliedModeLabel: label,
                hasActiveOverride: true,
                usesChain: firstHop is not null,
                firstHopName: firstHop?.DisplayName,
                steps: steps,
                testedModes: testedLabels);
            return (okReport, persisted);
        }

        steps.Add(new NodeCompatibilityStep(
            "auto_tune",
            "failed",
            AppLocalization.T("compat.step.autoTune"),
            CoreErrorSanitizer.SanitizeCoreDiagnostic($"Tested {testedLabels.Count} safe mode(s): none confirmed exit")));

        NodeCompatibilityReport noneReport = initial with
        {
            CanAutoTune = false,
            AutoTuned = false,
            Summary = AppLocalization.T("compat.summary.autoTuneNone"),
            Recommendation = AppLocalization.T("compat.rec.autoTuneNone"),
            Steps = steps,
            TestedModes = testedLabels,
            CheckedAtUtc = DateTimeOffset.UtcNow
        };
        return (noneReport, null);
    }

    internal static (string FailureKind, string Detail) ClassifyCoreFailure(
        ProtocolCapabilities caps,
        bool directTlsAttempted,
        bool directTlsOk,
        string? directTlsError,
        string? delayMessage,
        string? coreLog,
        int? exitHttpStatus,
        bool usesChain,
        string? firstHopName,
        bool? firstHopHealthy)
    {
        string combined = string.Join(" | ", new[] { delayMessage, coreLog }.Where(s => !string.IsNullOrWhiteSpace(s)));
        string lower = combined.ToLowerInvariant();

        // 1. Intermediate hop failure takes priority when chained and hop itself failed.
        if (usesChain && firstHopHealthy == false)
        {
            return (NodeCompatibilityFailureKinds.IntermediateHopFailed,
                $"Intermediate hop '{firstHopName ?? "hop"}' failed core probe.");
        }

        // 2. Direct strict TLS verification failed -> definitive TLS error.
        if (directTlsAttempted && !directTlsOk)
        {
            return (NodeCompatibilityFailureKinds.TlsError,
                directTlsError ?? "TLS handshake or certificate verification failed.");
        }

        // 3. Explicit HTTP status mismatch from mihomo URLTest (tunnel connected to exit URL, received non-204).
        if (lower.Contains("status code", StringComparison.Ordinal) &&
            (lower.Contains("is not in", StringComparison.Ordinal) || lower.Contains("expected", StringComparison.Ordinal)))
        {
            return (NodeCompatibilityFailureKinds.NoConfirmedExit, delayMessage ?? "Unexpected HTTP status from exit probe.");
        }

        // 4. DNS errors reported by core (common for chained / UDP / QUIC / ECH-DNS).
        if (lower.Contains("no such host", StringComparison.Ordinal) ||
            lower.Contains("dns resolve", StringComparison.Ordinal) ||
            (lower.Contains("lookup ", StringComparison.Ordinal) && lower.Contains("server misbehaving", StringComparison.Ordinal)))
        {
            return (NodeCompatibilityFailureKinds.DnsError, ExtractBestErrorLine(combined, "DNS lookup failed."));
        }

        // 5. Transport / multiplex incompatibilities.
        if (lower.Contains("websocket", StringComparison.Ordinal) ||
            lower.Contains("bad handshake", StringComparison.Ordinal) ||
            lower.Contains("httpupgrade", StringComparison.Ordinal) ||
            lower.Contains("upgrade required", StringComparison.Ordinal) ||
            lower.Contains("426 ", StringComparison.Ordinal) ||
            lower.Contains("404 not found", StringComparison.Ordinal) ||
            lower.Contains("400 bad request", StringComparison.Ordinal) ||
            lower.Contains("grpc", StringComparison.Ordinal) ||
            lower.Contains("http2:", StringComparison.Ordinal) ||
            lower.Contains("xhttp", StringComparison.Ordinal) ||
            lower.Contains("splithttp", StringComparison.Ordinal) ||
            lower.Contains("smux", StringComparison.Ordinal) ||
            lower.Contains("yamux", StringComparison.Ordinal) ||
            lower.Contains("h2mux", StringComparison.Ordinal) ||
            lower.Contains("multiplex", StringComparison.Ordinal))
        {
            return (NodeCompatibilityFailureKinds.TransportIncompatible,
                ExtractBestErrorLine(combined, "Transport or multiplex handshake rejected."));
        }

        // 6. TLS / REALITY / ECH errors reported by core.
        if (lower.Contains("x509:", StringComparison.Ordinal) ||
            lower.Contains("certificate", StringComparison.Ordinal) ||
            lower.Contains("tls:", StringComparison.Ordinal) ||
            lower.Contains("remote error: tls", StringComparison.Ordinal) ||
            lower.Contains("handshake failure", StringComparison.Ordinal) ||
            lower.Contains("reality", StringComparison.Ordinal) ||
            lower.Contains("ech", StringComparison.Ordinal) ||
            lower.Contains("alpn", StringComparison.Ordinal) ||
            lower.Contains("first record does not look like a tls", StringComparison.Ordinal))
        {
            return (NodeCompatibilityFailureKinds.TlsError,
                ExtractBestErrorLine(combined, "TLS/REALITY handshake failed."));
        }

        // 7. Server auth / protocol / cipher mismatch.
        if (lower.Contains("authentication", StringComparison.Ordinal) ||
            lower.Contains("auth fail", StringComparison.Ordinal) ||
            lower.Contains("need auth", StringComparison.Ordinal) ||
            lower.Contains("rejected username", StringComparison.Ordinal) ||
            lower.Contains("socks version", StringComparison.Ordinal) ||
            lower.Contains("no acceptable method", StringComparison.Ordinal) ||
            lower.Contains("invalid user", StringComparison.Ordinal) ||
            lower.Contains("invalid uuid", StringComparison.Ordinal) ||
            lower.Contains("password", StringComparison.Ordinal) ||
            lower.Contains("decrypt", StringComparison.Ordinal) ||
            lower.Contains("aead", StringComparison.Ordinal) ||
            lower.Contains("cipher", StringComparison.Ordinal) ||
            lower.Contains("socks5", StringComparison.Ordinal) ||
            lower.Contains("socks4", StringComparison.Ordinal) ||
            lower.Contains("proxy authentication", StringComparison.Ordinal) ||
            lower.Contains("407 ", StringComparison.Ordinal) ||
            lower.Contains("unsupported version", StringComparison.Ordinal) ||
            lower.Contains("protocol error", StringComparison.Ordinal) ||
            lower.Contains("rejected", StringComparison.Ordinal))
        {
            return (NodeCompatibilityFailureKinds.ServerMismatch,
                ExtractBestErrorLine(combined, "Server rejected authentication or protocol parameters."));
        }

        // 8. UDP/QUIC unreachability (when direct TCP check was skipped).
        if (!UsesDirectTcpEndpoint(caps) &&
            (lower.Contains("connection refused", StringComparison.Ordinal) ||
             lower.Contains("no recent network activity", StringComparison.Ordinal) ||
             lower.Contains("network is unreachable", StringComparison.Ordinal) ||
             lower.Contains("no route to host", StringComparison.Ordinal) ||
             lower.Contains("handshake timeout", StringComparison.Ordinal)))
        {
            return (NodeCompatibilityFailureKinds.Unreachable,
                ExtractBestErrorLine(combined, "UDP/QUIC server did not respond."));
        }

        // 9. Immediate EOF / connection reset right after TCP (and optional strict TLS) succeeded.
        if (lower.Contains("eof", StringComparison.Ordinal) ||
            lower.Contains("connection reset", StringComparison.Ordinal) ||
            lower.Contains("forcibly closed", StringComparison.Ordinal))
        {
            if (!directTlsAttempted && caps.UsesTls)
            {
                return (NodeCompatibilityFailureKinds.TlsError,
                    ExtractBestErrorLine(combined, "Connection reset during TLS/REALITY handshake."));
            }

            if (caps.HasSmux || caps.Transport is "WS" or "HTTPUpgrade" or "gRPC" or "H2" or "XHTTP")
            {
                return (NodeCompatibilityFailureKinds.TransportIncompatible,
                    ExtractBestErrorLine(combined, "Server closed connection during transport handshake."));
            }

            return (NodeCompatibilityFailureKinds.ServerMismatch,
                ExtractBestErrorLine(combined, "Server closed connection during protocol authentication."));
        }

        // 10. Non-204 HTTP response observed directly through the tunnel when no dial/TLS/auth failure occurred.
        if (exitHttpStatus.HasValue && exitHttpStatus.Value != 204)
        {
            return (NodeCompatibilityFailureKinds.NoConfirmedExit,
                $"Exit check returned HTTP {exitHttpStatus.Value} instead of 204.");
        }

        // 11. Otherwise connection/tunnel succeeded or timed out waiting for HTTP 204 exit confirmation.
        return (NodeCompatibilityFailureKinds.NoConfirmedExit,
            ExtractBestErrorLine(combined, "Exit connectivity check (HTTP 204) did not succeed."));
    }

    private sealed record CoreProbeOutcome(
        bool Success,
        int? DelayMs,
        string? DelayMessage,
        string? CoreLog,
        int? ExitHttpStatus,
        bool? FirstHopHealthy,
        (string ModeId, NodeCompatibilityOverride Override)? WinningCandidate,
        List<string> TestedCandidateLabels,
        bool DnsFailed = false,
        IReadOnlyList<string>? ResolvedAddresses = null);

    private static async Task<CoreProbeOutcome> RunIsolatedCoreProbeAsync(
        ServerNode targetNode,
        List<ServerNode> chainNodes,
        ServerNode? firstHop,
        AppConfig config,
        string mihomoExePath,
        string workDir,
        List<(string ModeId, NodeCompatibilityOverride Override)>? extraCandidates,
        string? probeExitUrl,
        string? verifyDnsHost,
        string? probeDnsServer,
        CancellationToken ct)
    {
        string tempDir = Path.Combine(workDir, "diag-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using MihomoProcessSupervisor supervisor = new();
        try
        {
            int apiPort = CoreSessionService.GetFreeLoopbackPort();
            int mixedPort = CoreSessionService.GetFreeLoopbackPort();
            if (mixedPort == apiPort)
            {
                mixedPort = CoreSessionService.GetFreeLoopbackPort();
            }
            string apiSecret = CoreSessionService.GenerateEphemeralApiSecret();

            // Build isolated minimal config with targetNode (+ chain hops) and optional candidate clones.
            List<ServerNode> baseNodes = [.. chainNodes];
            List<Dictionary<string, object?>> proxies = AntiDpiSettings.BuildProxiesForMihomo(config, baseNodes);
            // Deep-copy target proxy maps before adding candidate variants so nothing aliases.
            List<string> selectorMembers = [targetNode.Name];
            if (firstHop is not null && !selectorMembers.Contains(firstHop.Name, StringComparer.Ordinal))
            {
                selectorMembers.Add(firstHop.Name);
            }
            List<(string ProxyName, string ModeId, NodeCompatibilityOverride Override, bool UsesTlsFragment)> candidateProxies = [];

            if (extraCandidates is { Count: > 0 })
            {
                for (int i = 0; i < extraCandidates.Count; i++)
                {
                    (string modeId, NodeCompatibilityOverride ov) = extraCandidates[i];
                    string candName = $"diag-cand-{i}";
                    ServerNode candNode = new()
                    {
                        Name = candName,
                        Protocol = targetNode.Protocol,
                        Server = targetNode.Server,
                        Port = targetNode.Port,
                        RawProxy = new Dictionary<string, object?>(targetNode.RawProxy, StringComparer.Ordinal)
                        {
                            ["name"] = candName
                        }
                    };
                    AppConfig candConfig = new()
                    {
                        TlsFragmentEnabled = config.TlsFragmentEnabled,
                        TlsFragmentPreset = config.TlsFragmentPreset,
                        TlsFragmentLength = config.TlsFragmentLength,
                        TlsFragmentInterval = config.TlsFragmentInterval,
                        EchEnabled = config.EchEnabled,
                        EchQueryServerName = config.EchQueryServerName,
                        EchConfig = config.EchConfig,
                        SmuxEnabled = config.SmuxEnabled,
                        SmuxProtocol = config.SmuxProtocol,
                        SmuxMaxConnections = config.SmuxMaxConnections,
                        SmuxPadding = config.SmuxPadding,
                        SmuxOnlyTcp = config.SmuxOnlyTcp,
                        NodeCompatibilityOverrides = new Dictionary<string, NodeCompatibilityOverride>(StringComparer.Ordinal)
                        {
                            [candName] = ov
                        }
                    };

                    List<Dictionary<string, object?>> built = AntiDpiSettings.BuildProxiesForMihomo(candConfig, [candNode]);
                    if (built.Count == 1)
                    {
                        proxies.Add(built[0]);
                        selectorMembers.Add(candName);
                        candidateProxies.Add((candName, modeId, ov, built[0].ContainsKey("tls-fragment")));
                    }
                }
            }

            Dictionary<string, object?> doc = new(StringComparer.Ordinal)
            {
                ["mixed-port"] = mixedPort,
                ["allow-lan"] = false,
                ["bind-address"] = "127.0.0.1",
                ["mode"] = "rule",
                ["log-level"] = "warning",
                ["ipv6"] = config.Ipv6Enabled,
                ["external-controller"] = $"127.0.0.1:{apiPort}",
                ["secret"] = apiSecret,
                ["tun"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["enable"] = false },
                ["proxies"] = proxies,
                ["proxy-groups"] = new List<object?>
                {
                    new Dictionary<string, object?>(StringComparer.Ordinal)
                    {
                        ["name"] = "DIAG-SELECT",
                        ["type"] = "select",
                        ["proxies"] = selectorMembers
                    }
                },
                ["rules"] = new List<string> { "MATCH,DIAG-SELECT" }
            };

            // Add any static proxy-groups needed by chain hops (if targetNode came from Clash/sing-box group chain).
            if (targetNode.Routing is not null)
            {
                List<Dictionary<string, object?>> extraGroups = targetNode.Routing.ExportStaticGroups();
                if (extraGroups.Count > 0 && doc["proxy-groups"] is List<object?> grpList)
                {
                    foreach (Dictionary<string, object?> g in extraGroups)
                    {
                        grpList.Add(g);
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(verifyDnsHost) || !string.IsNullOrWhiteSpace(probeDnsServer))
            {
                List<string> nameservers = !string.IsNullOrWhiteSpace(probeDnsServer)
                    ? [probeDnsServer]
                    : ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "1.1.1.1"];
                doc["dns"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["enable"] = true,
                    ["ipv6"] = config.Ipv6Enabled,
                    ["enhanced-mode"] = "redir-host",
                    ["nameserver"] = nameservers
                };
            }

            string yaml = YamlSerializer.Serialize(doc);
            await supervisor.StartAsync(yaml, tempDir, mihomoExePath, apiPort, apiSecret, ct).ConfigureAwait(false);
            MihomoApiClient api = supervisor.ApiClient
                ?? throw new InvalidOperationException("Isolated diagnostic core API is unavailable.");

            List<string> resolvedAddresses = [];
            if (!string.IsNullOrWhiteSpace(verifyDnsHost))
            {
                (int dnsStatus, List<string> dnsAnswers) = await api.QueryDnsAsync(verifyDnsHost, "A", ct).ConfigureAwait(false);
                if (dnsStatus == 0 && dnsAnswers.Count > 0)
                {
                    resolvedAddresses.AddRange(dnsAnswers);
                }
                if (resolvedAddresses.Count == 0 && config.Ipv6Enabled)
                {
                    (int dnsStatus6, List<string> dnsAnswers6) = await api.QueryDnsAsync(verifyDnsHost, "AAAA", ct).ConfigureAwait(false);
                    if (dnsStatus6 == 0 && dnsAnswers6.Count > 0)
                    {
                        resolvedAddresses.AddRange(dnsAnswers6);
                    }
                }

                if (resolvedAddresses.Count == 0)
                {
                    string reason = dnsStatus == 3 ? "NXDOMAIN" : dnsStatus == 2 ? "SERVFAIL" : $"DNS status {dnsStatus}";
                    return new CoreProbeOutcome(
                        Success: false,
                        DelayMs: null,
                        DelayMessage: reason,
                        CoreLog: supervisor.GetRecentLogTail(),
                        ExitHttpStatus: null,
                        FirstHopHealthy: null,
                        WinningCandidate: null,
                        TestedCandidateLabels: [],
                        DnsFailed: true);
                }
            }

            string primaryUrl = string.IsNullOrWhiteSpace(probeExitUrl) ? DefaultPrimaryProbeUrl : probeExitUrl;
            string? fallbackUrl = string.IsNullOrWhiteSpace(probeExitUrl) ? DefaultFallbackProbeUrl : null;

            // Auto-tune candidate sweep mode: test every safe candidate in order through isolated mixed-port CONNECT
            // with strict HTTP 204 verification. TLS fragmentation on Go 1.26 post-quantum ClientHello (~1.6 KB)
            // spans dozens of paced chunks, so give fragmented probes a realistic 10 s handshake budget.
            if (candidateProxies.Count > 0)
            {
                List<string> testedLabels = [];
                foreach ((string proxyName, string modeId, NodeCompatibilityOverride ov, bool usesTlsFrag) in candidateProxies)
                {
                    ct.ThrowIfCancellationRequested();
                    string label = GetModeLabel(modeId);
                    testedLabels.Add(label);

                    (bool ok, int? delay, _, _) = await ProbeProxyThroughMixedPortAsync(
                        api, mixedPort, proxyName, primaryUrl, fallbackUrl, timeoutMs: usesTlsFrag ? 10000 : 4500, ct).ConfigureAwait(false);
                    if (ok && delay.HasValue)
                    {
                        return new CoreProbeOutcome(
                            Success: true,
                            DelayMs: delay,
                            DelayMessage: null,
                            CoreLog: null,
                            ExitHttpStatus: 204,
                            FirstHopHealthy: null,
                            WinningCandidate: (modeId, ov),
                            TestedCandidateLabels: testedLabels);
                    }
                }

                return new CoreProbeOutcome(
                    Success: false,
                    DelayMs: null,
                    DelayMessage: null,
                    CoreLog: supervisor.GetRecentLogTail(),
                    ExitHttpStatus: null,
                    FirstHopHealthy: null,
                    WinningCandidate: null,
                    TestedCandidateLabels: testedLabels);
            }

            // Single-node diagnostic mode: probe targetNode directly through isolated mixed-port CONNECT
            // so we both strictly verify HTTP 204 AND trigger mihomo's [TCP] dial warning diagnostics on failure.
            bool targetUsesTlsFragment = proxies.Any(p =>
                string.Equals(p.GetValueOrDefault("name")?.ToString(), targetNode.Name, StringComparison.Ordinal) &&
                p.ContainsKey("tls-fragment"));
            (bool targetOk, int? targetDelay, int? observedExitStatus, string? probeMsg) =
                await ProbeProxyThroughMixedPortAsync(api, mixedPort, targetNode.Name, primaryUrl, fallbackUrl, timeoutMs: targetUsesTlsFragment ? 10000 : 4500, ct)
                    .ConfigureAwait(false);
            if (targetOk && targetDelay.HasValue)
            {
                return new CoreProbeOutcome(
                    Success: true,
                    DelayMs: targetDelay,
                    DelayMessage: null,
                    CoreLog: null,
                    ExitHttpStatus: 204,
                    FirstHopHealthy: firstHop is null ? null : true,
                    WinningCandidate: null,
                    TestedCandidateLabels: []);
            }

            await Task.Delay(80, ct).ConfigureAwait(false);
            string recentLog = supervisor.GetRecentLogTail();

            // If this is a chain, check if the physical first hop itself confirms exit.
            bool? firstHopHealthy = null;
            if (firstHop is not null)
            {
                (bool hopOk, _, _, _) = await ProbeProxyThroughMixedPortAsync(
                    api, mixedPort, firstHop.Name, primaryUrl, fallbackUrl, timeoutMs: 3500, ct).ConfigureAwait(false);
                firstHopHealthy = hopOk;
            }

            return new CoreProbeOutcome(
                Success: false,
                DelayMs: null,
                DelayMessage: probeMsg,
                CoreLog: recentLog,
                ExitHttpStatus: observedExitStatus,
                FirstHopHealthy: firstHopHealthy,
                WinningCandidate: null,
                TestedCandidateLabels: [],
                ResolvedAddresses: resolvedAddresses);
        }
        finally
        {
            try { await supervisor.StopAsync().ConfigureAwait(false); } catch { }
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup of temp diagnostic folder.
            }
        }
    }

    private static async Task<(bool Ok, int? DelayMs, int? ExitHttpStatus, string? ErrorMessage)> ProbeProxyThroughMixedPortAsync(
        MihomoApiClient api,
        int mixedPort,
        string proxyName,
        string primaryUrl,
        string? fallbackUrl,
        int timeoutMs,
        CancellationToken ct)
    {
        await api.SelectProxyAsync("DIAG-SELECT", proxyName, ct).ConfigureAwait(false);

        (bool ok1, int? delay1, int? status1, string? err1) =
            await ExecuteMixedConnectExitCheckAsync(mixedPort, primaryUrl, timeoutMs, ct).ConfigureAwait(false);
        if (ok1)
        {
            return (true, delay1, 204, null);
        }

        if (!string.IsNullOrWhiteSpace(fallbackUrl))
        {
            int fallbackTimeout = timeoutMs > 5000 ? timeoutMs : Math.Min(timeoutMs, 3500);
            (bool ok2, int? delay2, int? status2, string? err2) =
                await ExecuteMixedConnectExitCheckAsync(mixedPort, fallbackUrl, fallbackTimeout, ct).ConfigureAwait(false);
            if (ok2)
            {
                return (true, delay2, 204, null);
            }

            return (false, null, status2 ?? status1, err1 ?? err2);
        }

        return (false, null, status1, err1);
    }

    internal static async Task<(bool Ok, int? DelayMs, int? ExitHttpStatus, string? ErrorMessage)> ExecuteMixedConnectExitCheckAsync(
        int mixedPort,
        string probeUrl,
        int timeoutMs,
        CancellationToken ct)
    {
        if (!Uri.TryCreate(probeUrl, UriKind.Absolute, out Uri? uri))
        {
            return (false, null, null, "Invalid probe URL");
        }

        Stopwatch sw = Stopwatch.StartNew();
        try
        {
            using TcpClient tcp = new(AddressFamily.InterNetwork);
            using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Math.Max(1000, timeoutMs));
            await tcp.ConnectAsync(IPAddress.Loopback, mixedPort, cts.Token).ConfigureAwait(false);

            NetworkStream ns = tcp.GetStream();
            string connectReq = $"CONNECT {uri.Host}:{uri.Port} HTTP/1.1\r\nHost: {uri.Host}:{uri.Port}\r\nConnection: close\r\n\r\n";
            await ns.WriteAsync(System.Text.Encoding.ASCII.GetBytes(connectReq), cts.Token).ConfigureAwait(false);
            await ns.FlushAsync(cts.Token).ConfigureAwait(false);

            int? connectStatus = await ReadHttpStatusLineAsync(ns, cts.Token).ConfigureAwait(false);
            if (connectStatus != 200)
            {
                return (false, null, null, connectStatus.HasValue ? $"Proxy CONNECT failed ({connectStatus.Value})" : "Proxy CONNECT closed");
            }

            Stream tunnelStream = ns;
            SslStream? ssl = null;
            try
            {
                if (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase))
                {
                    ssl = new SslStream(ns, leaveInnerStreamOpen: true);
                    await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                    {
                        TargetHost = uri.Host,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                    }, cts.Token).ConfigureAwait(false);
                    tunnelStream = ssl;
                }

                string headReq = $"HEAD {uri.PathAndQuery} HTTP/1.1\r\nHost: {uri.Authority}\r\nUser-Agent: CarbonVPN-Probe/1.0\r\nConnection: close\r\n\r\n";
                await tunnelStream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(headReq), cts.Token).ConfigureAwait(false);
                await tunnelStream.FlushAsync(cts.Token).ConfigureAwait(false);

                int? exitStatus = await ReadHttpStatusLineAsync(tunnelStream, cts.Token).ConfigureAwait(false);
                sw.Stop();
                if (exitStatus == 204)
                {
                    return (true, Math.Max(1, (int)sw.ElapsedMilliseconds), 204, null);
                }

                return (false, null, exitStatus, exitStatus.HasValue
                    ? $"HTTP status code {exitStatus.Value} is not in expected 204"
                    : "EOF before HTTP response");
            }
            finally
            {
                if (ssl is not null)
                {
                    await ssl.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return (false, null, null, "Exit probe timed out");
        }
        catch (Exception ex)
        {
            return (false, null, null, ex.InnerException?.Message ?? ex.Message);
        }
    }

    private static async Task<int?> ReadHttpStatusLineAsync(Stream stream, CancellationToken ct)
    {
        byte[] buf = new byte[1024];
        int total = 0;
        while (total < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), ct).ConfigureAwait(false);
            if (n <= 0) break;
            total += n;
            // Wait until end of headers ("\r\n\r\n") so we don't leave CONNECT response headers unread in the stream!
            ReadOnlySpan<byte> span = buf.AsSpan(0, total);
            if (span.IndexOf("\r\n\r\n"u8) >= 0)
            {
                break;
            }
        }

        if (total == 0) return null;
        string text = System.Text.Encoding.ASCII.GetString(buf, 0, total);
        int eol = text.IndexOf('\n');
        string firstLine = eol >= 0 ? text[..eol] : text;
        string[] parts = firstLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 && int.TryParse(parts[1], out int statusCode) ? statusCode : null;
    }

    private static string? ValidateStaticCapabilities(ServerNode node, ProtocolCapabilities caps)
    {
        if (string.IsNullOrWhiteSpace(node.Server) || node.Port is <= 0 or > 65535)
        {
            return "Invalid server host or port.";
        }

        if (caps.HasVision && !caps.SupportsVision) return "Vision flow requires VLESS over TCP+TLS/REALITY.";
        if (caps.HasXhttp && !caps.SupportsXhttp) return "XHTTP transport is only supported for VLESS.";
        if (caps.HasReality && !caps.SupportsReality) return "REALITY is not supported for this protocol/transport.";
        if (caps.HasSmux && !caps.SupportsSmux) return "smux multiplexing is incompatible with this protocol/transport.";
        if (caps.HasEch && !caps.SupportsEch) return "ECH is incompatible with REALITY/ShadowTLS or this protocol.";
        if (caps.HasTlsFragment && !caps.SupportsTlsFragment) return "TLS fragmentation requires TCP+TLS transport.";

        string? rawNetwork = node.RawProxy.GetValueOrDefault("network")?.ToString()?.Trim();
        if (!string.IsNullOrWhiteSpace(rawNetwork) &&
            !ProtocolCapabilities.IsTransportSupported(node.Protocol, rawNetwork))
        {
            return $"Unsupported transport '{rawNetwork}' for {node.Protocol}.";
        }

        return null;
    }

    private static bool TryResolveChain(
        ServerNode targetNode,
        IReadOnlyList<ServerNode> catalogNodes,
        out List<ServerNode> chainNodes,
        out ServerNode? firstHop,
        out string? error)
    {
        chainNodes = [targetNode];
        firstHop = null;
        error = null;

        Dictionary<string, ServerNode> byName = new(catalogNodes.Count, StringComparer.Ordinal);
        foreach (ServerNode n in catalogNodes)
        {
            byName.TryAdd(n.Name, n);
        }

        HashSet<string> visited = new(StringComparer.Ordinal) { targetNode.Name };
        ServerNode current = targetNode;
        for (int depth = 0; depth < 16; depth++)
        {
            string? via = current.RawProxy.GetValueOrDefault("dialer-proxy")?.ToString()?.Trim();
            if (string.IsNullOrWhiteSpace(via))
            {
                return true;
            }

            if (string.Equals(via, "DIRECT", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (byName.TryGetValue(via, out ServerNode? next))
            {
                if (!visited.Add(next.Name))
                {
                    error = "Cyclic dialer-proxy chain detected.";
                    return false;
                }

                chainNodes.Add(next);
                firstHop = next;
                current = next;
                continue;
            }

            // Check static group members from Clash/sing-box routing if dialer-proxy points to a group.
            if (targetNode.Routing is not null && targetNode.Routing.TryResolveFirstGroupHop(via, byName, out ServerNode? groupHop))
            {
                if (!visited.Add(groupHop.Name))
                {
                    error = "Cyclic group dialer-proxy chain detected.";
                    return false;
                }

                chainNodes.Add(groupHop);
                firstHop = groupHop;
                current = groupHop;
                continue;
            }

            error = $"Missing intermediate hop '{via}'.";
            return false;
        }

        error = "Chain depth limit exceeded.";
        return false;
    }

    private static async Task<(bool Ok, bool FakeIpDetected, IPAddress[] Addresses, string Detail, int ElapsedMs)> CheckDnsAsync(
        string host,
        CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            sw.Stop();
            return (true, false, [literal], $"IP literal ({literal.AddressFamily})", Math.Max(1, (int)sw.ElapsedMilliseconds));
        }

        try
        {
            using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(3.5));
            IPAddress[] ips = await Dns.GetHostAddressesAsync(host, cts.Token).ConfigureAwait(false);
            sw.Stop();
            if (ips.Length == 0)
            {
                return (false, false, [], "No DNS records returned", Math.Max(1, (int)sw.ElapsedMilliseconds));
            }

            IPAddress[] realIps = [.. ips.Where(ip => !IsFakeIp(ip))];
            if (realIps.Length == 0)
            {
                // Active TUN Fake-IP (198.18.0.0/15) answered OS DNS; defer real resolution to isolated redir-host core.
                return (true, true, [], "OS DNS returned Fake-IP; verifying via isolated core DNS", Math.Max(1, (int)sw.ElapsedMilliseconds));
            }

            return (true, false, realIps, $"Resolved {realIps.Length} address(es) ({sw.ElapsedMilliseconds} ms)", Math.Max(1, (int)sw.ElapsedMilliseconds));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            sw.Stop();
            return (false, false, [], ex.Message, Math.Max(1, (int)sw.ElapsedMilliseconds));
        }
    }

    private static bool IsFakeIp(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        byte[] bytes = ip.GetAddressBytes();
        return bytes.Length == 4 && bytes[0] == 198 && bytes[1] is 18 or 19;
    }

    private static async Task<(bool Ok, string Detail, int ElapsedMs)> CheckTcpReachabilityAsync(
        IPAddress[] ips,
        int port,
        CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        string lastError = "Connection failed";

        foreach (IPAddress ip in ips.Take(4))
        {
            try
            {
                using Socket socket = new(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(3));
                await socket.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
                sw.Stop();
                return (true, $"Connected ({sw.ElapsedMilliseconds} ms)", Math.Max(1, (int)sw.ElapsedMilliseconds));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (OperationCanceledException)
            {
                lastError = "Connection timed out";
            }
            catch (SocketException ex)
            {
                lastError = ex.SocketErrorCode.ToString();
            }
            catch (Exception ex)
            {
                lastError = ex.Message;
            }
        }

        sw.Stop();
        return (false, lastError, Math.Max(1, (int)sw.ElapsedMilliseconds));
    }

    private static bool UsesDirectTcpEndpoint(ProtocolCapabilities caps) =>
        !caps.UsesQuic &&
        caps.Protocol is not ("wireguard" or "hysteria" or "hysteria2" or "tuic" or "shadowquic") &&
        !(caps.Protocol == "masque" && !string.Equals(caps.Transport, "H2", StringComparison.OrdinalIgnoreCase)) &&
        !(caps.Protocol == "openvpn" && !string.Equals(caps.Transport, "TCP", StringComparison.OrdinalIgnoreCase)) &&
        !(caps.Protocol == "mieru" && string.Equals(caps.Transport, "UDP", StringComparison.OrdinalIgnoreCase));

    private static bool ShouldRunDirectTlsCheck(ProtocolCapabilities caps) =>
        caps.UsesTls &&
        !caps.UsesQuic &&
        !caps.HasReality &&
        !caps.HasEch &&
        !caps.HasTlsFragment &&
        caps.Security == "TLS" &&
        UsesDirectTcpEndpoint(caps);

    private static async Task<(bool Ok, string? Error, int ElapsedMs)> VerifyDirectTlsAsync(
        IPAddress[] ips,
        int port,
        string serverHost,
        Dictionary<string, object?> rawProxy,
        ProtocolCapabilities caps,
        CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        string targetHost = rawProxy.GetValueOrDefault("sni")?.ToString()?.Trim()
            ?? rawProxy.GetValueOrDefault("servername")?.ToString()?.Trim()
            ?? serverHost;
        if (string.IsNullOrWhiteSpace(targetHost)) targetHost = serverHost;

        string? pinnedFingerprint = rawProxy.GetValueOrDefault("fingerprint")?.ToString()?.Trim()
            ?.Replace(":", "", StringComparison.Ordinal)
            .Replace(" ", "", StringComparison.Ordinal);

        string? lastError = null;
        foreach (IPAddress ip in ips.Take(2))
        {
            try
            {
                using TcpClient tcp = new(ip.AddressFamily);
                using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(TimeSpan.FromSeconds(3.5));
                await tcp.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);

                await using SslStream ssl = new(
                    tcp.GetStream(),
                    leaveInnerStreamOpen: false,
                    userCertificateValidationCallback: (_, cert, _, errors) =>
                    {
                        // Strict validation: never weaken cert checks; only honor explicit SHA-256 certificate pin
                        // (same strict pinning semantics as mihomo's `fingerprint` field).
                        if (!string.IsNullOrEmpty(pinnedFingerprint) && cert is not null)
                        {
                            using X509Certificate2 cert2 = cert as X509Certificate2 ?? new X509Certificate2(cert);
                            string actualHex = Convert.ToHexStringLower(cert2.GetCertHash(HashAlgorithmName.SHA256));
                            return string.Equals(actualHex, pinnedFingerprint, StringComparison.OrdinalIgnoreCase);
                        }

                        if (caps.AllowsInsecureTls)
                        {
                            // If the subscription itself already explicitly declared skip-cert-verify: true,
                            // do not report a false TLS cert error for a certificate the user's node allows.
                            return true;
                        }

                        return errors == SslPolicyErrors.None;
                    });

                SslClientAuthenticationOptions authOpts = new()
                {
                    TargetHost = targetHost,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };
                await ssl.AuthenticateAsClientAsync(authOpts, cts.Token).ConfigureAwait(false);
                sw.Stop();
                return (true, null, Math.Max(1, (int)sw.ElapsedMilliseconds));
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastError = ex.InnerException?.Message ?? ex.Message;
            }
        }

        sw.Stop();
        return (false, lastError ?? "TLS handshake failed", Math.Max(1, (int)sw.ElapsedMilliseconds));
    }

    private static string ExtractBestErrorLine(string combined, string fallback)
    {
        if (string.IsNullOrWhiteSpace(combined)) return fallback;
        string[] lines = combined.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        for (int i = lines.Length - 1; i >= 0; i--)
        {
            string line = lines[i].Trim();
            if (line.Contains("dial", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("fail", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("tls", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("x509", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("websocket", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("status code", StringComparison.OrdinalIgnoreCase))
            {
                return line;
            }
        }
        return lines.Length > 0 ? lines[^1].Trim() : fallback;
    }

    private static string FormatCapabilitySummary(ProtocolCapabilities caps)
    {
        List<string> tags = [caps.Protocol.ToUpperInvariant()];
        if (!string.IsNullOrEmpty(caps.Transport)) tags.Add(caps.Transport);
        if (!string.IsNullOrEmpty(caps.Security)) tags.Add(caps.Security);
        if (caps.SupportsTlsFragment) tags.Add("TLS-Fragment");
        if (caps.SupportsEch) tags.Add("ECH");
        if (caps.SupportsSmux) tags.Add("smux");
        if (caps.SupportsHttp3) tags.Add("HTTP/3");
        if (caps.SupportsUdp) tags.Add("UDP");
        return string.Join(" · ", tags);
    }

    private static NodeCompatibilityReport BuildReport(
        ServerNode node,
        ProtocolCapabilities caps,
        bool compatible,
        string failureKind,
        int? latencyMs,
        bool canAutoTune,
        bool autoTuned,
        string? appliedModeId,
        string? appliedModeLabel,
        bool hasActiveOverride,
        bool usesChain,
        string? firstHopName,
        List<NodeCompatibilityStep> steps,
        List<string> testedModes,
        string? customSummary = null)
    {
        string summary;
        string recommendation;

        if (!string.IsNullOrWhiteSpace(customSummary))
        {
            summary = customSummary;
            recommendation = AppLocalization.T("compat.rec.ok");
        }
        else if (compatible && autoTuned && !string.IsNullOrWhiteSpace(appliedModeLabel))
        {
            summary = AppLocalization.F("compat.summary.okAutoTuned", appliedModeLabel, latencyMs ?? 1);
            recommendation = AppLocalization.T("compat.rec.okAutoTuned");
        }
        else if (compatible)
        {
            summary = AppLocalization.F("compat.summary.ok", latencyMs ?? 1);
            recommendation = AppLocalization.T("compat.rec.ok");
        }
        else
        {
            (summary, recommendation) = failureKind switch
            {
                NodeCompatibilityFailureKinds.DnsError =>
                    (AppLocalization.T("compat.summary.dnsError"), AppLocalization.T("compat.rec.dnsError")),
                NodeCompatibilityFailureKinds.Unreachable =>
                    (AppLocalization.T("compat.summary.unreachable"), AppLocalization.T("compat.rec.unreachable")),
                NodeCompatibilityFailureKinds.TlsError =>
                    (AppLocalization.T("compat.summary.tlsError"), AppLocalization.T("compat.rec.tlsError")),
                NodeCompatibilityFailureKinds.ServerMismatch =>
                    (AppLocalization.T("compat.summary.serverMismatch"), AppLocalization.T("compat.rec.serverMismatch")),
                NodeCompatibilityFailureKinds.TransportIncompatible =>
                    (AppLocalization.T("compat.summary.transportIncompatible"), AppLocalization.T("compat.rec.transportIncompatible")),
                NodeCompatibilityFailureKinds.IntermediateHopFailed =>
                    (AppLocalization.F("compat.summary.intermediateHopFailed", firstHopName ?? "hop"), AppLocalization.T("compat.rec.intermediateHopFailed")),
                _ =>
                    (AppLocalization.T("compat.summary.noConfirmedExit"), AppLocalization.T("compat.rec.noConfirmedExit"))
            };
        }

        return new NodeCompatibilityReport
        {
            NodeId = node.Name,
            NodeName = node.DisplayName,
            Protocol = node.Protocol,
            Transport = caps.Transport,
            Security = caps.Security,
            Compatible = compatible,
            FailureKind = failureKind,
            Summary = summary,
            Recommendation = recommendation,
            LatencyMs = latencyMs,
            CanAutoTune = canAutoTune,
            AutoTuned = autoTuned,
            AppliedModeId = appliedModeId,
            AppliedModeLabel = appliedModeLabel,
            HasActiveOverride = hasActiveOverride,
            UsesChain = usesChain,
            FirstHopName = firstHopName,
            Capabilities = caps.ToDto(),
            Steps = steps,
            TestedModes = testedModes,
            CheckedAtUtc = DateTimeOffset.UtcNow
        };
    }
}
