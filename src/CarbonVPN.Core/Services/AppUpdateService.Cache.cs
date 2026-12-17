using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class AppUpdateService
{
    // Only the signed manifest determines the file name. Never persist URLs from redirects.
    internal AppUpdateInfo ReadBundle(string directory, string current, string mode)
    {
        static byte[] ReadBounded(string path, int limit)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException();
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length <= 0 || file.Length > limit) throw new InvalidDataException();
            byte[] data = new byte[(int)file.Length];
            file.ReadExactly(data);
            return data;
        }

        if (new Uri(Path.GetFullPath(directory)).IsUnc ||
            (File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException();

        var manifest = ReadBounded(Path.Combine(directory, ReleaseManifestVerifier.ManifestFileName), ReleaseManifestVerifier.MaxManifestBytes);
        var signature = ReadBounded(Path.Combine(directory, ReleaseManifestVerifier.SignatureFileName), ReleaseManifestVerifier.MaxSignatureBytes);
        var release = ReleaseManifestVerifier.Verify(manifest, signature, _trustStore, _utcNowProvider(),
            currentVersion: current, requiredInstallMode: mode);
        var file = release.GetFileByKind(mode) ?? throw new InvalidDataException();
        return new AppUpdateInfo
        {
            CurrentVersion = current, LatestVersion = release.Version, Status = "ready", UpdateAvailable = true,
            AssetKind = mode, AssetName = file.Name, ExpectedSha256 = file.Sha256, TotalBytes = file.Size,
            DownloadedBytes = file.Size, DownloadProgress = 100, ManifestBytes = manifest, SignatureBytes = signature,
            VerifiedKeyId = release.VerifiedKeyId, ManifestExpiresAt = release.ExpiresAtUtc,
            ReleaseUrl = $"{Releases}/tag/{release.Tag}", DownloadUrl = $"{Releases}/download/{release.Tag}/{file.Name}"
        };
    }

    internal async Task<AppUpdateInfo?> RestoreAsync(string cache, string current, string mode, CancellationToken ct)
    {
        try
        {
            if (!Directory.Exists(cache)) return null;
            var info = ReadBundle(cache, current, mode);
            var file = new FileInfo(Path.Combine(cache, info.AssetName!));
            if (!file.Exists || file.Length != info.TotalBytes || file.Attributes.HasFlag(FileAttributes.ReparsePoint))
                return null;
            var hash = await ComputeSha256HexAsync(file.FullName, ct).ConfigureAwait(false);
            return hash.Equals(info.ExpectedSha256, StringComparison.OrdinalIgnoreCase) ? info : null;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ReleaseVerificationException)
        {
            return null;
        }
    }

    internal static void RequireSpace(string dir, long bytes)
    {
        var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(dir))!);
        if (drive.AvailableFreeSpace < bytes) throw new IOException(AppLocalization.T("update.noSpace"));
    }

    internal async Task DownloadToCacheAsync(AppUpdateInfo info, string cache, string mode, int? port,
        Action<int, long, long> progress, CancellationToken ct)
    {
        var release = ReleaseManifestVerifier.Verify(info.ManifestBytes, info.SignatureBytes, _trustStore,
            _utcNowProvider(), info.CurrentVersion, "v" + info.LatestVersion, mode);
        var target = release.GetFileByKind(mode) ?? throw new InvalidDataException();
        if (info.AssetName != target.Name || info.AssetKind != mode) throw new InvalidDataException();
        RequireSpace(cache, target.Size + 16 * 1024 * 1024);
        Directory.CreateDirectory(cache);
        if (File.GetAttributes(cache).HasFlag(FileAttributes.ReparsePoint)) throw new InvalidDataException();
        var temp = Path.Combine(cache, Guid.NewGuid().ToString("N") + ".part");
        try
        {
            await DownloadFileWithFallbackAsync(info.DownloadUrl!, temp, info.CurrentVersion, target.Size, port,
                progress, ct, info.PackageAssetId).ConfigureAwait(false);
            await ReleaseManifestVerifier.VerifyFileAgainstManifestAsync(temp, target, MinPackageBytes, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            File.Move(temp, Path.Combine(cache, target.Name), true);
            await File.WriteAllBytesAsync(Path.Combine(cache, ReleaseManifestVerifier.ManifestFileName), info.ManifestBytes!, ct);
            await File.WriteAllBytesAsync(Path.Combine(cache, ReleaseManifestVerifier.SignatureFileName), info.SignatureBytes!, ct);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }
}
