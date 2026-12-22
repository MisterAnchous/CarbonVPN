using System.Security.Cryptography;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// A schedule is consent to one already verified package, never a package
// location or an instruction to fetch one. The signed cache is authoritative.
internal sealed class UpdateSchedule(string directory, string installDirectory)
{
    private readonly string _file = Path.Combine(directory, "boot.dat");
    private readonly string _home = Path.TrimEndingDirectorySeparator(Path.GetFullPath(installDirectory));
    private sealed record Decision(string Home, string Current, string Version, string Kind, string Sha256,
        DateTimeOffset Created, bool Attempted);

    private static bool Ready(AppUpdateInfo info, DateTimeOffset now) =>
        info.Status == "ready" && info.UpdateAvailable && info.ManifestExpiresAt > now &&
        info.AssetKind is "installer" or "portable" && !string.IsNullOrEmpty(info.LatestVersion) &&
        info.ExpectedSha256 is { Length: 64 } digest && digest.All(char.IsAsciiHexDigit);

    private Decision? Read()
    {
        try
        {
            if (!File.Exists(_file) || File.GetAttributes(_file).HasFlag(FileAttributes.ReparsePoint)) return null;
            using var stream = File.OpenRead(_file);
            if (stream.Length is <= 0 or > 8192) return null;
            byte[] data = new byte[stream.Length];
            stream.ReadExactly(data);
            byte[] json = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
            try { return JsonSerializer.Deserialize<Decision>(json); }
            finally { CryptographicOperations.ZeroMemory(json); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or JsonException)
        {
            return null;
        }
    }

    private void Save(Decision value)
    {
        Directory.CreateDirectory(directory);
        if (File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint)) throw new IOException();
        PendingFile.Write(_file, ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(value),
            null, DataProtectionScope.CurrentUser));
        if (Read() != value) throw new IOException(AppLocalization.T("config.writeFailed"));
    }

    private Decision? Matching(AppUpdateInfo info)
    {
        var item = Read();
        return item != null && item.Current == info.CurrentVersion && item.Version == info.LatestVersion &&
            item.Kind == info.AssetKind && item.Sha256 == info.ExpectedSha256 &&
            string.Equals(item.Home, _home, StringComparison.OrdinalIgnoreCase) ? item : null;
    }

    internal void Inspect(AppUpdateInfo info, DateTimeOffset now)
    {
        var item = Matching(info);
        info.InstallAtBoot = item is { Attempted: false } && item.Created <= now && Ready(info, now);
        info.BootInstallAttempted = item is { Attempted: true };
    }

    internal void Change(AppUpdateInfo info, bool enabled, string version, string digest, bool autostart, DateTimeOffset now)
    {
        if (version != info.LatestVersion || digest != info.ExpectedSha256 || info.Status != "ready")
            throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
        var prior = Matching(info);
        if (enabled)
        {
            if (!autostart || !Ready(info, now) || prior is { Attempted: true })
                throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
            Save(new(_home, info.CurrentVersion, version, info.AssetKind!, digest, now, false));
        }
        else if (prior is { Attempted: false }) File.Delete(_file);
        Inspect(info, now);
        if (enabled != info.InstallAtBoot) throw new IOException(AppLocalization.T("config.writeFailed"));
    }

    private Decision? Eligible(AppUpdateInfo info, DateTimeOffset now, long bootTicks, bool safe) =>
        safe && Ready(info, now) && bootTicks > 0 && bootTicks <= now.UtcTicks &&
        now.UtcTicks - bootTicks <= TimeSpan.FromMinutes(2).Ticks &&
        Matching(info) is { Attempted: false } item && item.Created.UtcTicks < bootTicks ? item : null;

    internal bool CanBegin(AppUpdateInfo info, DateTimeOffset now, long bootTicks, bool safe) =>
        Eligible(info, now, bootTicks, safe) != null;

    internal bool TryBegin(AppUpdateInfo info, DateTimeOffset now, long bootTicks, bool safe)
    {
        if (Eligible(info, now, bootTicks, safe) is not { } item) return false;
        // Recheck after staging. Consume before prompting, even on denial or rollback.
        Save(item with { Attempted = true });
        Inspect(info, now);
        return info.BootInstallAttempted;
    }

    internal void BeginManual(AppUpdateInfo info, DateTimeOffset now)
    {
        if (!Ready(info, now)) throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
        // If this handoff is denied or rolls back, the same package may be
        // retried deliberately but must never trigger another boot prompt.
        Save(new(_home, info.CurrentVersion, info.LatestVersion!, info.AssetKind!, info.ExpectedSha256!, now, true));
        Inspect(info, now);
        if (!info.BootInstallAttempted) throw new IOException(AppLocalization.T("config.writeFailed"));
    }

    internal void CancelPending()
    {
        if (Read() is { Attempted: false } item &&
            string.Equals(item.Home, _home, StringComparison.OrdinalIgnoreCase)) File.Delete(_file);
    }
}
