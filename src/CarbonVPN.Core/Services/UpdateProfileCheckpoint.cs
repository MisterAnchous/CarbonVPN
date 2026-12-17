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
    private sealed record Receipt(int ParentPid, string Version, DateTimeOffset Created, string Digest);

    internal static InvalidDataException Mismatch() => new(AppLocalization.T("update.profilesChanged"));

    internal void Capture(int parentPid, string version, AppConfig config, CatalogEntry[] entries)
    {
        if (parentPid <= 0 || string.IsNullOrWhiteSpace(version)) throw Mismatch();
        var value = new Receipt(parentPid, AppUpdateService.NormalizeVersionString(version),
            DateTimeOffset.UtcNow, Fingerprint(config, entries, recheckFiles: true));
        PendingFile.Write(_path, ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(value),
            null, DataProtectionScope.CurrentUser));
        if (Read() != value) throw Mismatch();
    }

    internal void Verify(int parentPid, string version, AppConfig config, CatalogEntry[] entries)
    {
        // Old helpers only pass --after-update. They can still reject unreadable
        // profiles and pending recovery, but cannot supply a pre-update digest.
        EnsureReadable(config, entries);
        if (parentPid == 0) return;
        Receipt value = Read();
        TimeSpan age = DateTimeOffset.UtcNow - value.Created;
        if (value.ParentPid != parentPid || value.Version != AppUpdateService.NormalizeVersionString(version) ||
            age < TimeSpan.FromMinutes(-1) || age > TimeSpan.FromMinutes(30) ||
            value.Digest != Fingerprint(config, entries, recheckFiles: false))
            throw Mismatch();
        Discard(parentPid);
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

    private string Fingerprint(AppConfig config, CatalogEntry[] entries, bool recheckFiles)
    {
        EnsureReadable(config, entries);
        if (recheckFiles)
        {
            var catalog = new SubscriptionCatalog(dataDir);
            foreach (var entry in entries)
            {
                var disk = catalog.Load(entry.Profile);
                if (disk.Source != entry.Source || disk.Nodes.Count != entry.Nodes.Count) throw Mismatch();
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
