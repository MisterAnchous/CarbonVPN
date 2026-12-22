using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class AppUpdateService
{
    internal DateTimeOffset UtcNow => _utcNowProvider();

    private const string RetiredMarker = ".retired";

    private static void RequireLocalDirectory(string directory)
    {
        if (new Uri(Path.GetFullPath(directory)).IsUnc || File.GetAttributes(directory).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidDataException();
    }

    private static (byte[] Manifest, byte[] Signature) ReadMetadata(string directory)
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

        RequireLocalDirectory(directory);

        var manifest = ReadBounded(Path.Combine(directory, ReleaseManifestVerifier.ManifestFileName), ReleaseManifestVerifier.MaxManifestBytes);
        var signature = ReadBounded(Path.Combine(directory, ReleaseManifestVerifier.SignatureFileName), ReleaseManifestVerifier.MaxSignatureBytes);
        return (manifest, signature);
    }

    // Only the signed manifest determines the file name. Never persist URLs from redirects.
    internal AppUpdateInfo ReadBundle(string directory, string current, string mode)
    {
        RequireLocalDirectory(Path.GetDirectoryName(Path.GetFullPath(directory))!);
        var (manifest, signature) = ReadMetadata(directory);
        if (File.Exists(Path.Combine(directory, RetiredMarker))) throw new InvalidDataException();
        var release = ReleaseManifestVerifier.Verify(manifest, signature, _trustStore, UtcNow,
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

    // A successful check supersedes the older package even if startup could
    // not read it. Only a signed manifest can authorize deleting an asset.
    internal void RetireSuperseded(string cache, string mode, AppUpdateInfo? previous, AppUpdateInfo latest)
    {
        if (!Directory.Exists(cache)) return;
        RequireLocalDirectory(Path.GetDirectoryName(Path.GetFullPath(cache))!);
        RequireLocalDirectory(cache);
        string marker = Path.Combine(cache, RetiredMarker);
        string name;
        try
        {
            var (manifest, signature) = ReadMetadata(cache);
            if (previous != null && manifest.AsSpan().SequenceEqual(previous.ManifestBytes) &&
                signature.AsSpan().SequenceEqual(previous.SignatureBytes))
            {
                // A package verified earlier in this session can have expired.
                name = previous.AssetName!;
            }
            else
            {
                // The old package can already be installed. Its signed name is
                // used for cleanup only. Restore and install require an upgrade.
                try
                {
                    var release = ReleaseManifestVerifier.Verify(manifest, signature, _trustStore, UtcNow,
                        requiredInstallMode: mode);
                    var file = release.GetFileByKind(mode) ?? throw new InvalidDataException();
                    if (latest.UpdateAvailable && latest.LatestVersion == release.Version &&
                        latest.AssetKind == mode && latest.ExpectedSha256 == file.Sha256) return;
                    name = file.Name;
                }
                catch (ReleaseVerificationException ex) when (ex.ErrorCode == ReleaseVerificationError.ExpiredManifest)
                {
                    name = ReleaseManifestVerifier.SignedCacheName(manifest, signature, _trustStore, UtcNow, mode);
                }
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException or
            InvalidDataException or ReleaseVerificationException) { return; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            PendingFile.Write(marker, [1]);
            throw;
        }

        // If a file is locked, subsequent starts must leave this cache alone
        // until cleanup or a newly verified download completes.
        PendingFile.Write(marker, [1]);
        File.Delete(Path.Combine(cache, name));
        File.Delete(Path.Combine(cache, ReleaseManifestVerifier.SignatureFileName));
        File.Delete(Path.Combine(cache, ReleaseManifestVerifier.ManifestFileName));
        File.Delete(marker);
    }

    internal static void RequireSpace(string dir, long bytes)
    {
        var drive = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(dir))!);
        if (drive.AvailableFreeSpace < bytes) throw new IOException(AppLocalization.T("update.noSpace"));
    }

    internal async Task DownloadToCacheAsync(AppUpdateInfo info, string cache, string mode, int? port,
        Action<int, long, long> progress, CancellationToken ct, bool proxyOnly = false)
    {
        var release = ReleaseManifestVerifier.Verify(info.ManifestBytes, info.SignatureBytes, _trustStore,
            _utcNowProvider(), info.CurrentVersion, "v" + info.LatestVersion, mode);
        var target = release.GetFileByKind(mode) ?? throw new InvalidDataException();
        if (info.AssetName != target.Name || info.AssetKind != mode) throw new InvalidDataException();
        string parent = Path.GetDirectoryName(Path.GetFullPath(cache))!;
        if (new Uri(parent).IsUnc) throw new InvalidDataException();
        Directory.CreateDirectory(parent);
        RequireLocalDirectory(parent);
        RequireSpace(cache, target.Size + 16 * 1024 * 1024);
        Directory.CreateDirectory(cache);
        RequireLocalDirectory(cache);
        var temp = Path.Combine(cache, Guid.NewGuid().ToString("N") + ".part");
        try
        {
            await DownloadFileWithFallbackAsync(info.DownloadUrl!, temp, info.CurrentVersion, target.Size, port,
                progress, ct, info.PackageAssetId, proxyOnly).ConfigureAwait(false);
            await ReleaseManifestVerifier.VerifyFileAgainstManifestAsync(temp, target, MinPackageBytes, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            RetireSuperseded(cache, mode, null, info);
            File.Move(temp, Path.Combine(cache, target.Name), true);
            PendingFile.Write(Path.Combine(cache, ReleaseManifestVerifier.ManifestFileName), info.ManifestBytes!);
            PendingFile.Write(Path.Combine(cache, ReleaseManifestVerifier.SignatureFileName), info.SignatureBytes!);
            File.Delete(Path.Combine(cache, RetiredMarker));
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }
}
