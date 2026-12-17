using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public static class SubscriptionHwidModes
{
    public const string Private = "private";
    public const string Pseudonym = "pseudonym";
    public const string Denied = "denied";
    public const string Legacy = "legacy";

    public static string Normalize(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        Pseudonym => Pseudonym,
        Denied => Denied,
        Legacy => Legacy,
        _ => Private
    };

    public static bool IsValid(string? value) => value?.Trim().ToLowerInvariant() is
        Private or Pseudonym or Denied or Legacy;
}

/// <summary>
/// Thrown when an interactive subscription operation encounters a panel that explicitly
/// requires HWID (e.g., Remnawave <c>x-hwid-not-supported: true</c>) and the user has not
/// yet approved sending a per-provider device pseudonym to this origin.
/// </summary>
public sealed class SubscriptionHwidConsentRequiredException : SubscriptionAccessException
{
    public string Origin { get; }
    public string? ProfileId { get; }
    public SubscriptionMeta PartialMeta { get; }

    public SubscriptionHwidConsentRequiredException(
        string message,
        string origin,
        string? profileId,
        SubscriptionMeta partialMeta)
        : base(SubscriptionIssue.HWID_CONSENT_REQUIRED, message)
    {
        Origin = origin;
        ProfileId = profileId;
        PartialMeta = partialMeta;
    }
}

/// <summary>
/// Generates stable, unlinkable per-provider device pseudonyms backed by a DPAPI-protected
/// local random seed (<c>hwid_seed.dat</c>). Each provider origin gets its own distinct
/// <c>x-hwid</c> value without exposing the machine GUID or Windows computer name.
/// </summary>
internal sealed class HwidPrivacyStore
{
    private readonly string _seedPath;
    private readonly object _gate = new();
    private byte[]? _cachedSeed;

    public HwidPrivacyStore(string baseDataDir)
    {
        _seedPath = Path.Combine(baseDataDir, "hwid_seed.dat");
    }

    public static string? NormalizeOrigin(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) ||
            !Uri.TryCreate(url.Trim(), UriKind.Absolute, out Uri? uri) ||
            uri.Scheme is not ("http" or "https") ||
            string.IsNullOrWhiteSpace(uri.Host))
        {
            return null;
        }

        string scheme = uri.Scheme.ToLowerInvariant();
        string host = uri.IdnHost.ToLowerInvariant();
        return uri.IsDefaultPort ? $"{scheme}://{host}" : $"{scheme}://{host}:{uri.Port}";
    }

    /// <summary>
    /// Computes a deterministic 32-character lowercase hex pseudonym scoped to the given provider origin.
    /// Complies with Remnawave's <c>x-hwid</c> constraints (10-64 ASCII alphanumeric/dash/equals characters).
    /// </summary>
    public string GetPseudonymForOrigin(string normalizedOrigin)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(normalizedOrigin);
        byte[] seed = GetOrCreateSeed();
        byte[] input = Encoding.UTF8.GetBytes("carbonvpn-hwid-v1|" + normalizedOrigin.Trim().ToLowerInvariant());
        byte[] mac = HMACSHA256.HashData(seed, input);
        return Convert.ToHexStringLower(mac.AsSpan(0, 16));
    }

    public IReadOnlyDictionary<string, string> BuildPseudonymHeaders(string normalizedOrigin)
    {
        string pseudonym = GetPseudonymForOrigin(normalizedOrigin);
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["x-hwid"] = pseudonym,
            ["x-device-os"] = "Windows",
            ["x-ver-os"] = "x64",
            ["x-device-model"] = "CarbonVPN Desktop"
        };
    }

    private byte[] GetOrCreateSeed()
    {
        lock (_gate)
        {
            if (_cachedSeed is not null)
            {
                return _cachedSeed;
            }

            if (File.Exists(_seedPath))
            {
                try
                {
                    byte[] protectedBytes = File.ReadAllBytes(_seedPath);
                    byte[] plain = ProtectedData.Unprotect(protectedBytes, optionalEntropy: null, DataProtectionScope.CurrentUser);
                    if (plain.Length == 32)
                    {
                        _cachedSeed = plain;
                        return _cachedSeed;
                    }

                    CryptographicOperations.ZeroMemory(plain);
                }
                catch
                {
                    // Regenerate a fresh local seed if corrupted or migrated from another Windows user.
                }
            }

            byte[] fresh = RandomNumberGenerator.GetBytes(32);
            Directory.CreateDirectory(Path.GetDirectoryName(_seedPath)!);
            byte[] encrypted = ProtectedData.Protect(fresh, optionalEntropy: null, DataProtectionScope.CurrentUser);
            string tmp = _seedPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            File.WriteAllBytes(tmp, encrypted);
            File.Move(tmp, _seedPath, overwrite: true);
            _cachedSeed = fresh;
            return _cachedSeed;
        }
    }
}
