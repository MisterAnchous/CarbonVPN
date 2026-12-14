namespace CarbonVPN.Core.Services;

/// <summary>
/// Compiled-in public keys (ECDSA P-256 SubjectPublicKeyInfo PEM) trusted to verify
/// detached release manifests (release.json + release.json.sig).
///
/// SECURITY INVARIANTS:
/// - Private keys MUST NEVER be placed in this repository, Git history, logs, or GitHub Actions.
/// - Public keys are baked into the client and elevated updater at compile time and cannot be
///   replaced by network responses, config files, CLI arguments, or environment variables.
/// - Provision offline keys outside the repository and sync only the public keys here via:
///     pwsh .\scripts\Release-Sign.ps1 -Action InitKeys -KeyDir "D:\OfflineVault\CarbonVPN-Keys"
///     pwsh .\scripts\Release-Sign.ps1 -Action InstallPublicKeys -PublicKeysFile "D:\OfflineVault\CarbonVPN-Keys\public-keys.json"
/// </summary>
internal static class ReleaseTrustKeys
{
    internal const string PrimaryKeyId = "carbonvpn-release-primary-2026";
    internal const string PrimaryPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEgEpuLiZ0VMyXjLMfVlxT4K+tuqu/
        07m7e40wZyLmnLBDxgdS59qhG6KJ6Ci18cIrHWrFcJ3264qAdSn+DAZcmA==
        -----END PUBLIC KEY-----
        """;

    internal const string BackupKeyId = "carbonvpn-release-backup-2026";
    internal const string BackupPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvxfBRGfaVBWuqRKPf2q6QshvmGN0
        logQWc6VLjVGTqA3cKAso7bQRPY7gxDpZC7UsRG7pPJx0kDs2QIe+cjKWg==
        -----END PUBLIC KEY-----
        """;

    /// <summary>
    /// Key IDs permanently revoked in this build (populated during key rotation or compromise response).
    /// </summary>
    internal static readonly string[] RevokedKeyIds = [];
}
