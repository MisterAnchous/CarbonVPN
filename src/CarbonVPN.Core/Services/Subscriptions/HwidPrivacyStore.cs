using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Localization;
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
        SubscriptionMeta partialMeta,
        bool renewal = false)
        : base(renewal ? SubscriptionIssue.HWID_RENEW_REQUIRED : SubscriptionIssue.HWID_CONSENT_REQUIRED, message)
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

    // Keep the 2.1.0–2.1.3 derivation byte-for-byte identical. The binding is
    // profile-specific, stays out of the WebView, and is never sent to the panel.
    public IReadOnlyDictionary<string, string> BuildPseudonymHeaders(
        string origin, SubscriptionProfile profile, bool hasPreviousApproval, bool renew, out string binding)
    {
        try
        {
            using var guard = DataFileLock.Acquire(_seedPath);
            byte[] seed = ReadOrCreateSeed(hasPreviousApproval, renew, origin, profile.Id);
            try
            {
                binding = Convert.ToHexStringLower(HMACSHA256.HashData(seed,
                    Encoding.UTF8.GetBytes("carbonvpn-consent-v1|" + profile.Id + "|" + origin)));
                if (!renew && profile.HwidMode == SubscriptionHwidModes.Pseudonym &&
                    (profile.HwidBinding is { } saved ? saved != binding : File.Exists(_seedPath + ".renewed")))
                    throw RequireRenewal(origin, profile.Id);

                byte[] mac = HMACSHA256.HashData(seed, Encoding.UTF8.GetBytes("carbonvpn-hwid-v1|" + origin));
                return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["x-hwid"] = Convert.ToHexStringLower(mac.AsSpan(0, 16)),
                    ["x-device-os"] = "Windows",
                    ["x-ver-os"] = "x64",
                    ["x-device-model"] = "CarbonVPN Desktop"
                };
            }
            finally { CryptographicOperations.ZeroMemory(seed); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            throw new SubscriptionAccessException(SubscriptionIssue.HWID_UNAVAILABLE);
        }
    }

    private static SubscriptionHwidConsentRequiredException RequireRenewal(string origin, string id) =>
        new(AppLocalization.T("sub.hwidRenew"), origin, id,
            new SubscriptionMeta { HwidConsentNeeded = true }, renewal: true);

    // Copy an already verified encrypted seed before the first network refresh.
    // A profile must remain usable offline even when DPAPI or storage is busy.
    public void EnsureBackup()
    {
        try
        {
            using var guard = DataFileLock.Acquire(_seedPath);
            var seed = ReadSeedPair();
            if (seed != null) CryptographicOperations.ZeroMemory(seed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException) { }
    }

    // Local update verification must never generate a new identity.
    internal string? GetUpdateProof()
    {
        using var guard = DataFileLock.Acquire(_seedPath);
        byte[]? seed = ReadSeedPair();
        if (seed == null) return null;
        try { return Convert.ToHexStringLower(HMACSHA256.HashData(seed, "carbonvpn-update-v1"u8)); }
        finally { CryptographicOperations.ZeroMemory(seed); }
    }

    private byte[] ReadOrCreateSeed(bool hasPreviousApproval, bool renew, string origin, string id)
    {
        string backupPath = _seedPath + ".bak";
        var existing = ReadSeedPair();
        if (existing != null) return existing;
        bool replacing = hasPreviousApproval || File.Exists(_seedPath) || File.Exists(backupPath) ||
                         File.Exists(_seedPath + ".renewed");
        if (replacing)
        {
            if (!renew) throw RequireRenewal(origin, id);
            // Old approvals lack a binding. After a reset, require a decision
            // for each such profile, even if the request itself later fails.
            PendingFile.Write(_seedPath + ".renewed", [1]);
            foreach (var path in new[] { _seedPath, backupPath })
                if (File.Exists(path)) File.Copy(path, path + ".unreadable." + Guid.NewGuid().ToString("N"));
        }
        byte[] fresh = RandomNumberGenerator.GetBytes(32);
        try
        {
            byte[] encrypted = ProtectedData.Protect(fresh, null, DataProtectionScope.CurrentUser);
            using var backup = new PendingFile(backupPath, encrypted);
            PendingFile.Write(_seedPath, encrypted);
            backup.Commit();
            return fresh;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(fresh);
            throw;
        }
    }

    private byte[]? ReadSeedPair()
    {
        string backupPath = _seedPath + ".bak";
        byte[]? primary = ReadEncrypted(_seedPath);
        byte[]? backup = ReadEncrypted(backupPath);
        if (primary == null && backup == null) return null;
        byte[]? seed = Unprotect(primary);
        if (seed != null && primary!.AsSpan().SequenceEqual(backup)) return seed;

        var second = Unprotect(backup);
        if (seed != null && second != null)
        {
            bool equal = CryptographicOperations.FixedTimeEquals(seed, second);
            CryptographicOperations.ZeroMemory(second);
            if (equal) return seed;
            CryptographicOperations.ZeroMemory(seed);
            throw new CryptographicException();
        }
        if (seed == null && second == null) return null;

        // Only repair a missing or damaged copy after successfully decrypting
        // its peer. Never interpret a sharing violation as a lost secret.
        try
        {
            if (seed == null) PendingFile.Write(_seedPath, backup!);
            else PendingFile.Write(backupPath, primary!);
            return seed ?? second;
        }
        catch
        {
            CryptographicOperations.ZeroMemory((seed ?? second)!);
            throw;
        }
    }

    private static byte[]? ReadEncrypted(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            if (stream.Length > 16384) throw new IOException();
            byte[] data = new byte[stream.Length];
            stream.ReadExactly(data);
            return data;
        }
        catch (FileNotFoundException) { return null; }
    }

    private static byte[]? Unprotect(byte[]? encrypted)
    {
        if (encrypted is not { Length: > 0 }) return null;
        try
        {
            byte[] bytes = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser);
            if (bytes.Length == 32) return bytes;
            CryptographicOperations.ZeroMemory(bytes);
        }
        catch (CryptographicException) { }
        return null;
    }
}
