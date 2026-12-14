namespace CarbonVPN.Core.Models;

/// <summary>
/// Safe, secret-free summary of core capabilities supported by a node's protocol + transport + security combination.
/// </summary>
public sealed record ProtocolCapabilitiesDto
{
    public bool TlsFragment { get; init; }
    public bool Ech { get; init; }
    public bool Smux { get; init; }
    public bool Vision { get; init; }
    public bool Reality { get; init; }
    public bool Xhttp { get; init; }
    public bool Http3 { get; init; }
    public bool Udp { get; init; }
    public bool Chains { get; init; }
}

/// <summary>
/// Per-node compatibility mode override persisted in AppConfig without mutating the cached subscription.
/// Structurally excludes any TLS verification weakening or authentication/REALITY mutations.
/// </summary>
public sealed record NodeCompatibilityOverride
{
    public string ModeId { get; init; } = string.Empty;
    public bool? TlsFragmentEnabled { get; init; }
    public string? TlsFragmentPreset { get; init; }
    public bool? EchEnabled { get; init; }
    public bool? SmuxEnabled { get; init; }
    public DateTimeOffset? AppliedAtUtc { get; init; }

    public bool HasAnyEffect =>
        TlsFragmentEnabled.HasValue || EchEnabled.HasValue || SmuxEnabled.HasValue;
}

public static class NodeCompatibilityFailureKinds
{
    public const string Ok = "ok";
    public const string DnsError = "dns_error";
    public const string Unreachable = "unreachable";
    public const string TlsError = "tls_error";
    public const string ServerMismatch = "server_mismatch";
    public const string TransportIncompatible = "transport_incompatible";
    public const string IntermediateHopFailed = "intermediate_hop_failed";
    public const string NoConfirmedExit = "no_confirmed_exit";
}

public sealed record NodeCompatibilityStep(
    string Id,
    string Status,
    string Label,
    string Detail,
    int? ElapsedMs = null);

public sealed record NodeCompatibilityReport
{
    public string NodeId { get; init; } = string.Empty;
    public string NodeName { get; init; } = string.Empty;
    public string Protocol { get; init; } = string.Empty;
    public string? Transport { get; init; }
    public string? Security { get; init; }
    public bool Compatible { get; init; }
    public string FailureKind { get; init; } = NodeCompatibilityFailureKinds.Ok;
    public string Summary { get; init; } = string.Empty;
    public string Recommendation { get; init; } = string.Empty;
    public int? LatencyMs { get; init; }
    public bool CanAutoTune { get; init; }
    public bool AutoTuned { get; init; }
    public string? AppliedModeId { get; init; }
    public string? AppliedModeLabel { get; init; }
    public bool HasActiveOverride { get; init; }
    public bool UsesChain { get; init; }
    public string? FirstHopName { get; init; }
    public ProtocolCapabilitiesDto Capabilities { get; init; } = new();
    public List<NodeCompatibilityStep> Steps { get; init; } = [];
    public List<string> TestedModes { get; init; } = [];
    public DateTimeOffset CheckedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}
