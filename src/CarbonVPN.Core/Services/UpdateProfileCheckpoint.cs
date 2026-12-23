using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// A bounded, per-user receipt for one update. No links, node lists, paths or
// identifiers travel through the command line, update scripts or diagnostics.
internal sealed class UpdateProfileCheckpoint(string dataDir)
{
    internal const string FileName = "update-profiles.check";
    private readonly string _path = Path.Combine(dataDir, FileName);
    private sealed record Receipt(int ParentPid, string Version, DateTimeOffset Created, string Digest,
        string? PolicyDigest = null, bool ReturnToTray = false);

    internal static InvalidDataException Mismatch() => new(AppLocalization.T("update.profilesChanged"));

    internal void Capture(int parentPid, string version, AppConfig config, CatalogEntry[] entries,
        bool returnToTray = false)
    {
        if (parentPid <= 0 || string.IsNullOrWhiteSpace(version)) throw Mismatch();
        var value = new Receipt(parentPid, AppUpdateService.NormalizeVersionString(version),
            DateTimeOffset.UtcNow, Fingerprint(config, entries, recheckFiles: true), PolicyFingerprint(config, entries),
            returnToTray);
        PendingFile.Write(_path, ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(value),
            null, DataProtectionScope.CurrentUser));
        if (Read() != value) throw Mismatch();
    }

    internal bool Verify(int parentPid, string version, AppConfig config, CatalogEntry[] entries)
    {
        // Old helpers only pass --after-update. They can still reject unreadable
        // profiles and pending recovery, but cannot supply a pre-update digest.
        EnsureReadable(config, entries);
        if (parentPid == 0) return false;
        Receipt value = Read();
        TimeSpan age = DateTimeOffset.UtcNow - value.Created;
        if (value.ParentPid != parentPid || value.Version != AppUpdateService.NormalizeVersionString(version) ||
            age < TimeSpan.FromMinutes(-1) || age > TimeSpan.FromMinutes(30) ||
            value.Digest != Fingerprint(config, entries, recheckFiles: false) ||
            value.PolicyDigest is not null && value.PolicyDigest != PolicyFingerprint(config, entries))
            throw Mismatch();
        Discard(parentPid);
        return value.ReturnToTray;
    }

    internal void Discard(int parentPid)
    {
        try
        {
            if (Read().ParentPid == parentPid) File.Delete(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { }
    }

    private Receipt Read()
    {
        try
        {
            using var file = File.OpenRead(_path);
            if (file.Length is <= 0 or > 4096) throw Mismatch();
            byte[] data = new byte[file.Length];
            file.ReadExactly(data);
            byte[] json = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
            try { return JsonSerializer.Deserialize<Receipt>(json) ?? throw Mismatch(); }
            finally { CryptographicOperations.ZeroMemory(json); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            throw Mismatch();
        }
    }

    private static void EnsureReadable(AppConfig config, CatalogEntry[] entries)
    {
        if (config.RecoveryCandidates is { Count: > 0 } || (config.Profiles?.Count ?? 0) != entries.Length ||
            entries.Any(e => e.StorageStatus is not (null or "recovered") ||
                             (e.Profile.Revision != null && e.Source == null)))
            throw Mismatch();
    }

    // Keep the 2.1.6 profile digest intact. New writers also bind user choices,
    // including the order of rules and sources. Omit runtime selectors, ping
    // history, leases and other results that can legitimately change at logon.
    private static string PolicyFingerprint(AppConfig c, CatalogEntry[] entries)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(new
        {
            Format = 1,
            c.GuardEnabled, c.ConnectionMode, c.MainVpnEnabled, c.MainSelectionMode,
            c.MainCountryCode, c.MainPinnedServer, c.MainRecovery, c.Tunnels, c.UserChains,
            c.SpeedLimits, c.GameServer, c.GameRegion, c.GamePriority, c.HotspotLteMode, c.PreferredHotspotInterface,
            c.ProviderRulesEnabled, c.ProviderRuleApprovals, c.RuDirectEnabled, c.AdBlockEnabled,
            c.DnsPreset, c.CustomDnsServers, c.RegionalDnsPreset, c.DnsFakeIpEnabled, c.Ipv6Enabled,
            c.AllowLanEnabled, c.ChromeCompatibilityEnabled, c.GeminiCalibrationEnabled,
            c.FaceitMoscowWhitelistEnabled, c.FaceitMoscowServer, c.FaceitFarServer, c.ZapretPreference, c.ZapretPendingAction, c.ZapretCatalog,
            c.TlsFragmentEnabled, c.TlsFragmentPreset, c.TlsFragmentLength, c.TlsFragmentInterval,
            c.EchEnabled, c.EchQueryServerName, c.EchConfig, c.SmuxEnabled, c.SmuxProtocol,
            c.SmuxMaxConnections, c.SmuxPadding, c.SmuxOnlyTcp,
            c.SimpleMode, c.Language, c.AutostartEnabled, c.StartMinimizedToTray,
            c.AutoPingEnabled, c.AppMaintenance, c.OfferAppMaintenance, c.InitialSetupPending,
            c.AutoUpdateSubscriptionEnabled, c.AutoUpdateSubscriptionIntervalHours,
            c.SubscriptionRequestsPaused, c.ExpiryReminders,
            c.FavoriteServers,
            Overrides = c.NodeCompatibilityOverrides.OrderBy(x => x.Key, StringComparer.Ordinal),
            Bindings = entries.Where(e => e.BackupKeys != null)
                .SelectMany(e => e.BackupKeys!).OrderBy(p => p.Key, StringComparer.Ordinal),
            Profiles = c.Profiles?.Select(p => new
            {
                p.Id, p.Alias, p.AutoUpdate, p.IntervalHours, p.AccessWithdrawn, p.HwidOrigin,
                p.AllowPartialNodes, p.ApprovedRoutingFingerprint, p.VerifiedVpsDigest
            })
        });
        try
        {
            // Preserve the digest of profiles created before the optional video strategy existed.
            if (c.ZapretVideoProfile == 0) return Convert.ToHexStringLower(SHA256.HashData(json));
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            hash.AppendData(json);
            hash.AppendData([c.ZapretVideoProfile]);
            return Convert.ToHexStringLower(hash.GetHashAndReset());
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    private string Fingerprint(AppConfig config, CatalogEntry[] entries, bool recheckFiles)
    {
        EnsureReadable(config, entries);
        if (recheckFiles)
        {
            var catalog = new SubscriptionCatalog(dataDir);
            foreach (var entry in entries)
            {
                var disk = catalog.Load(entry.Profile);
                if (!disk.SamePayload(entry)) throw Mismatch();
            }
        }

        // Stable across profile sorting, locale changes and repair from a valid
        // encrypted backup. Keep unlinked and disabled slots in the comparison.
        var profiles = entries.OrderBy(e => e.Profile.Id, StringComparer.Ordinal).Select(e => new
        {
            e.Profile.Id, e.Profile.Revision, e.Profile.Enabled, e.Profile.HwidMode, e.Profile.HwidBinding,
            Source = e.Source is null ? null : Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(e.Source.Url))),
            BodyHash = e.Source?.BodyHash, Nodes = e.Nodes.Count
        }).ToArray();
        string? identity = new HwidPrivacyStore(dataDir).GetUpdateProof();
        return Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
            new { Format = 1, Profiles = profiles, Identity = identity, config.HideDeviceHwid })));
    }
}
