using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed record GitHubReleaseAsset(
    string Name,
    string DownloadUrl,
    long Size,
    string? Digest);

public sealed record PreparedAppUpdate(
    string Version,
    string AssetKind,
    string? HelperScriptPath,
    string WorkingDirectory,
    bool RequiresElevation = false,
    string? ElevatedUpdaterExePath = null,
    string? StagedAssetPath = null,
    int ParentPid = 0,
    bool RelaunchWithStartOnLaunch = false,
    int? LocalProxyPort = null);

/// <summary>
/// On-demand (user-initiated) self-updater backed by GitHub Releases.
/// Never checks, downloads, or installs updates automatically in the background.
/// Enforces trusted HTTPS GitHub-only domains with zero HTTP downgrade, SHA-256 verification,
/// and a TOCTOU-free elevation boundary (re-verifying releases inside an Admins/SYSTEM-only staging dir).
/// </summary>
public sealed class AppUpdateService
{
    private static void DeleteStagingDirectory(string path)
    {
        try { Directory.Delete(path, recursive: true); }
        catch (DirectoryNotFoundException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Trace.TraceWarning("Update staging cleanup failed ({0})", ex.GetType().Name);
        }
    }

    public const string RepositoryOwner = "MisterAnchous";
    public const string RepositoryName = "CarbonVPN";
    public const string LatestReleaseApiUrl =
        $"https://api.github.com/repos/{RepositoryOwner}/{RepositoryName}/releases/latest";

    private const string Releases = $"https://github.com/{RepositoryOwner}/{RepositoryName}/releases";
    private const string RepoReleasesPath = $"/{RepositoryOwner}/{RepositoryName}/releases";
    private const string RepoReleasesPathPrefix = $"/{RepositoryOwner}/{RepositoryName}/releases/";
    private const string RepoReleasesDownloadPathPrefix = $"/{RepositoryOwner}/{RepositoryName}/releases/download/";
    private const string RepoReleasesApiPathPrefix = $"/repos/{RepositoryOwner}/{RepositoryName}/releases";
    private const long MaxStagedAssetBytes = 512L * 1024 * 1024;
    private const int MaxRedirects = 5;

    private static readonly HashSet<string> TrustedAssetCdnHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com"
    };

    private static readonly string[] RequiredPortableFiles =
    [
        "CarbonVPN.exe",
        "CarbonVPN.dll",
        "CarbonVPN.Core.dll",
        "CarbonVPN.deps.json",
        "CarbonVPN.runtimeconfig.json",
        @"wwwroot\index.html",
        @"runtime\mihomo.exe"
    ];

    private readonly Func<IWebProxy?, HttpMessageHandler> _handlerFactory;
    private readonly ReleaseTrustStore _trustStore;
    private readonly Func<DateTimeOffset> _utcNowProvider;

    internal long MinPackageBytes { get; init; } = 1024 * 1024;

    public AppUpdateService() : this(CreateHttpHandler, ReleaseTrustStore.Default, null) { }

    internal AppUpdateService(
        Func<IWebProxy?, HttpMessageHandler> handlerFactory,
        ReleaseTrustStore? trustStore = null,
        Func<DateTimeOffset>? utcNowProvider = null)
    {
        _handlerFactory = handlerFactory;
        _trustStore = trustStore ?? ReleaseTrustStore.Default;
        _utcNowProvider = utcNowProvider ?? (() => DateTimeOffset.UtcNow);
    }

    public static string GetCurrentVersion(Assembly? assembly = null)
    {
        Assembly target = assembly ?? Assembly.GetEntryAssembly() ?? typeof(AppUpdateService).Assembly;
        string? infoVer = target
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            return NormalizeVersionString(infoVer);
        }

        Version? asmVer = target.GetName().Version;
        if (asmVer is not null)
        {
            return $"{asmVer.Major}.{asmVer.Minor}.{Math.Max(0, asmVer.Build)}";
        }

        return "2.1.1";
    }

    public static string NormalizeVersionString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "0.0.0";
        }

        string s = raw.Trim();
        if (s.StartsWith('v') || s.StartsWith('V'))
        {
            s = s[1..];
        }

        int plusIdx = s.IndexOf('+');
        if (plusIdx >= 0)
        {
            s = s[..plusIdx];
        }

        return s.Trim();
    }

    public static bool IsNewerVersion(string currentVersion, string candidateVersion)
    {
        ParsedSemVer current = ParseSemVer(currentVersion);
        ParsedSemVer candidate = ParseSemVer(candidateVersion);
        return candidate.CompareTo(current) > 0;
    }

    public static string DetectInstallMode(string appBaseDir)
    {
        if (!string.IsNullOrWhiteSpace(appBaseDir) &&
            File.Exists(Path.Combine(appBaseDir, "unins000.exe")))
        {
            return "installer";
        }

        return "portable";
    }

    internal static bool IsTrustedGitHubUri(Uri? uri, bool allowAssetCdnHosts)
    {
        if (uri is null ||
            !uri.IsAbsoluteUri ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !uri.IsDefaultPort ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            HasPathTraversal(uri))
        {
            return false;
        }

        string host = uri.Host;
        string path = uri.AbsolutePath;

        if (string.Equals(host, "api.github.com", StringComparison.OrdinalIgnoreCase))
        {
            return !allowAssetCdnHosts &&
                   path.StartsWith(RepoReleasesApiPathPrefix, StringComparison.OrdinalIgnoreCase);
        }

        if (string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return path.StartsWith(RepoReleasesPathPrefix, StringComparison.OrdinalIgnoreCase);
        }

        if (allowAssetCdnHosts && TrustedAssetCdnHosts.Contains(host))
        {
            return path.Length > 1;
        }

        return false;
    }

    internal static bool IsTrustedDownloadUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) &&
        IsTrustedDownloadUri(uri);

    internal static bool IsTrustedDownloadUri(Uri? uri)
    {
        if (uri is null ||
            !uri.IsAbsoluteUri ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !uri.IsDefaultPort ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            HasPathTraversal(uri))
        {
            return false;
        }

        if (string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return uri.AbsolutePath.StartsWith(RepoReleasesDownloadPathPrefix, StringComparison.OrdinalIgnoreCase);
        }

        return TrustedAssetCdnHosts.Contains(uri.Host) && uri.AbsolutePath.Length > 1;
    }

    public static bool TryNormalizeTrustedReleasePageUrl(string? url, out string safeUrl)
    {
        safeUrl = string.Empty;
        if (string.IsNullOrWhiteSpace(url) || url.Any(char.IsControl))
        {
            return false;
        }

        string trimmed = url.Trim();
        if (trimmed.Contains('\\', StringComparison.Ordinal))
        {
            return false;
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri) ||
            !uri.IsAbsoluteUri ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !uri.IsDefaultPort ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            HasPathTraversal(uri) ||
            !string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        bool validPath = uri.AbsolutePath.Equals(RepoReleasesPath, StringComparison.OrdinalIgnoreCase) ||
                         uri.AbsolutePath.StartsWith(RepoReleasesPathPrefix, StringComparison.OrdinalIgnoreCase);
        if (!validPath)
        {
            return false;
        }

        safeUrl = uri.AbsoluteUri;
        return true;
    }

    internal static bool IsTrustedReleasePageUrl(string? url) =>
        TryNormalizeTrustedReleasePageUrl(url, out _);

    private static bool HasPathTraversal(Uri uri)
    {
        string raw = uri.OriginalString;
        if (raw.Contains("\\", StringComparison.Ordinal))
        {
            return true;
        }

        // Also inspect raw pre-canonicalization path segments so inputs like /releases/../../other
        // are always rejected even if canonicalization happens to stay inside or leave the prefix.
        int schemeSep = raw.IndexOf("://", StringComparison.Ordinal);
        if (schemeSep >= 0)
        {
            int pathStart = raw.IndexOf('/', schemeSep + 3);
            if (pathStart >= 0)
            {
                int queryOrFrag = raw.IndexOfAny(['?', '#'], pathStart);
                string rawPath = queryOrFrag >= 0 ? raw[pathStart..queryOrFrag] : raw[pathStart..];
                foreach (string seg in rawPath.Split('/', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (seg is "." or "..")
                    {
                        return true;
                    }
                }
            }
        }

        string decodedPath = uri.AbsolutePath;
        for (int pass = 0; pass < 2; pass++)
        {
            try { decodedPath = Uri.UnescapeDataString(decodedPath); }
            catch { return true; }

            if (decodedPath.Contains('\\'))
            {
                return true;
            }

            foreach (string seg in decodedPath.Split('/', StringSplitOptions.RemoveEmptyEntries))
            {
                if (seg is "." or "..")
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static Uri ValidateTrustedDownloadUrl(string? url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || !IsTrustedDownloadUri(uri))
        {
            throw new InvalidDataException(AppLocalization.T("update.untrustedUrl"));
        }

        return uri;
    }

    public static GitHubReleaseAsset? SelectBestAsset(
        IReadOnlyList<GitHubReleaseAsset> assets,
        string installMode)
    {
        if (assets is null || assets.Count == 0)
        {
            return null;
        }

        GitHubReleaseAsset? setupExe = assets.FirstOrDefault(a =>
            a.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
            a.Name.Contains("setup", StringComparison.OrdinalIgnoreCase) &&
            a.Name.Contains("x64", StringComparison.OrdinalIgnoreCase))
            ?? assets.FirstOrDefault(a => a.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));

        GitHubReleaseAsset? portableZip = assets.FirstOrDefault(a =>
            a.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
            a.Name.Contains("x64", StringComparison.OrdinalIgnoreCase))
            ?? assets.FirstOrDefault(a =>
                a.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
                !a.Name.Contains("source", StringComparison.OrdinalIgnoreCase));

        return string.Equals(installMode, "installer", StringComparison.OrdinalIgnoreCase)
            ? (setupExe ?? portableZip)
            : (portableZip ?? setupExe);
    }

    internal static AppUpdateInfo ParseReleaseJson(
        string json,
        string currentVersion,
        string installMode,
        DateTimeOffset? checkedAtUtc = null)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;

        string tagName = root.TryGetProperty("tag_name", out JsonElement tagEl) && tagEl.ValueKind == JsonValueKind.String
            ? tagEl.GetString() ?? string.Empty
            : string.Empty;
        string latestVersion = NormalizeVersionString(tagName);
        if (string.IsNullOrWhiteSpace(latestVersion) || latestVersion == "0.0.0")
        {
            throw new InvalidOperationException(AppLocalization.T("update.invalidVersion"));
        }

        string? rawReleaseUrl = root.TryGetProperty("html_url", out JsonElement urlEl) && urlEl.ValueKind == JsonValueKind.String
            ? urlEl.GetString()
            : null;
        string? releaseUrl = IsTrustedReleasePageUrl(rawReleaseUrl) ? rawReleaseUrl : null;
        string? releaseNotes = root.TryGetProperty("body", out JsonElement bodyEl) && bodyEl.ValueKind == JsonValueKind.String
            ? bodyEl.GetString()?.Trim()
            : null;

        DateTimeOffset? publishedAt = null;
        if (root.TryGetProperty("published_at", out JsonElement pubEl) &&
            pubEl.ValueKind == JsonValueKind.String &&
            DateTimeOffset.TryParse(pubEl.GetString(), out DateTimeOffset parsedDate))
        {
            publishedAt = parsedDate;
        }

        List<GitHubReleaseAsset> assets = [];
        if (root.TryGetProperty("assets", out JsonElement assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement item in assetsEl.EnumerateArray())
            {
                string name = item.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String
                    ? n.GetString() ?? string.Empty
                    : string.Empty;
                string dlUrl = item.TryGetProperty("browser_download_url", out JsonElement d) && d.ValueKind == JsonValueKind.String
                    ? d.GetString() ?? string.Empty
                    : string.Empty;
                long size = item.TryGetProperty("size", out JsonElement s) && s.TryGetInt64(out long parsedSize)
                    ? parsedSize
                    : 0;
                string? digest = item.TryGetProperty("digest", out JsonElement dig) && dig.ValueKind == JsonValueKind.String
                    ? dig.GetString()
                    : null;

                // Ignore any asset pointing outside trusted HTTPS GitHub release domains.
                if (!string.IsNullOrWhiteSpace(name) && IsTrustedDownloadUrl(dlUrl))
                {
                    assets.Add(new GitHubReleaseAsset(name, dlUrl, size, digest));
                }
            }
        }

        GitHubReleaseAsset? selected = SelectBestAsset(assets, installMode);
        GitHubReleaseAsset? manifestAsset = assets.FirstOrDefault(a =>
            string.Equals(a.Name, ReleaseManifestVerifier.ManifestFileName, StringComparison.Ordinal));
        GitHubReleaseAsset? signatureAsset = assets.FirstOrDefault(a =>
            string.Equals(a.Name, ReleaseManifestVerifier.SignatureFileName, StringComparison.Ordinal));
        bool isNewer = IsNewerVersion(currentVersion, latestVersion);
        string? sha256 = ExtractSha256Hex(selected?.Digest);
        string? assetKind = selected is null
            ? null
            : selected.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? "installer"
                : "portable";

        return new AppUpdateInfo
        {
            CurrentVersion = NormalizeVersionString(currentVersion),
            LatestVersion = latestVersion,
            UpdateAvailable = isNewer && selected is not null,
            Status = isNewer && selected is not null ? "available" : "up_to_date",
            TotalBytes = selected?.Size ?? 0,
            AssetName = selected?.Name,
            AssetKind = assetKind,
            DownloadUrl = selected?.DownloadUrl,
            ExpectedSha256 = sha256,
            ManifestUrl = manifestAsset?.DownloadUrl,
            SignatureUrl = signatureAsset?.DownloadUrl,
            ReleaseUrl = releaseUrl,
            ReleaseNotes = releaseNotes,
            PublishedAt = publishedAt,
            CheckedAt = checkedAtUtc ?? DateTimeOffset.UtcNow,
            Error = isNewer && selected is null
                ? AppLocalization.F("update.noWinX64Asset", latestVersion)
                : null
        };
    }

    public async Task<AppUpdateInfo> CheckForUpdatesAsync(
        string currentVersion,
        string appBaseDir,
        int? localProxyPort,
        CancellationToken ct = default)
    {
        string mode = DetectInstallMode(appBaseDir);
        Exception? lastError = null;
        bool limited = false;
        foreach (var proxy in BuildProxyAttempts(localProxyPort))
        {
            using var client = CreateClient(proxy, currentVersion, allowAssetCdnHosts: false);
            if (!limited)
            {
                try
                {
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(TimeSpan.FromSeconds(6));
                    using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseApiUrl);
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                    request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
                    using var response = await client.SendAsync(request, timeout.Token).ConfigureAwait(false);
                    limited = response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests;
                    response.EnsureSuccessStatusCode();
                    var info = ParseReleaseJson(await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false),
                        currentVersion, mode, _utcNowProvider());
                    if (info.Error is not null)
                    {
                        return info;
                    }

                    if (!info.UpdateAvailable)
                    {
                        return info;
                    }

                    return await VerifyAndBindSignedReleaseAsync(info, currentVersion, mode, localProxyPort, ct)
                        .ConfigureAwait(false);
                }
                catch (ReleaseVerificationException)
                {
                    throw;
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException or InvalidDataException)
                {
                    ct.ThrowIfCancellationRequested();
                    lastError = ex;
                }
            }

            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(12));
                var pageInfo = await CheckReleasePageAsync(client, currentVersion, mode, timeout.Token).ConfigureAwait(false);
                if (!pageInfo.UpdateAvailable)
                {
                    return pageInfo;
                }

                return await VerifyAndBindSignedReleaseAsync(pageInfo, currentVersion, mode, localProxyPort, ct)
                    .ConfigureAwait(false);
            }
            catch (ReleaseVerificationException)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidDataException)
            {
                ct.ThrowIfCancellationRequested();
                lastError = ex;
            }
        }
        throw new InvalidOperationException(AppLocalization.T("update.checkFailed"), lastError);
    }

    private async Task<AppUpdateInfo> VerifyAndBindSignedReleaseAsync(
        AppUpdateInfo candidate,
        string currentVersion,
        string installMode,
        int? localProxyPort,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(candidate.LatestVersion))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.VersionMismatch,
                AppLocalization.T("update.invalidVersion"));
        }

        string normalizedCurrent = NormalizeVersionString(currentVersion);
        if (!IsNewerVersion(normalizedCurrent, candidate.LatestVersion))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.DowngradeBlocked,
                AppLocalization.F("update.downgradeBlocked", normalizedCurrent, candidate.LatestVersion));
        }

        if (string.IsNullOrWhiteSpace(candidate.ManifestUrl))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingManifest,
                AppLocalization.T("update.manifestMissing"));
        }

        if (string.IsNullOrWhiteSpace(candidate.SignatureUrl))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingSignature,
                AppLocalization.T("update.signatureMissing"));
        }

        byte[] manifestBytes = await DownloadBytesWithFallbackAsync(
            candidate.ManifestUrl,
            currentVersion,
            ReleaseManifestVerifier.MaxManifestBytes,
            localProxyPort,
            ReleaseVerificationError.MissingManifest,
            ct).ConfigureAwait(false);

        byte[] signatureBytes = await DownloadBytesWithFallbackAsync(
            candidate.SignatureUrl,
            currentVersion,
            ReleaseManifestVerifier.MaxSignatureBytes,
            localProxyPort,
            ReleaseVerificationError.MissingSignature,
            ct).ConfigureAwait(false);

        string expectedTag = "v" + NormalizeVersionString(candidate.LatestVersion);
        VerifiedReleaseManifest verified = ReleaseManifestVerifier.Verify(
            manifestBytes,
            signatureBytes,
            _trustStore,
            _utcNowProvider(),
            currentVersion: normalizedCurrent,
            expectedReleaseTag: expectedTag,
            requiredInstallMode: installMode);

        string expectedKind = string.Equals(installMode, "installer", StringComparison.OrdinalIgnoreCase)
            ? "installer"
            : "portable";
        ReleaseManifestFile targetFile = verified.GetFileByKind(expectedKind)
            ?? throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingTargetAsset,
                AppLocalization.F("update.noWinX64Asset", verified.Version));

        if (!string.Equals(candidate.AssetName, targetFile.Name, StringComparison.Ordinal))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingTargetAsset,
                AppLocalization.T("update.manifestMismatch"));
        }

        Uri downloadUri = ValidateTrustedDownloadUrl(candidate.DownloadUrl);
        if (!downloadUri.AbsolutePath.EndsWith("/" + targetFile.Name, StringComparison.Ordinal))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingTargetAsset,
                AppLocalization.T("update.manifestMismatch"));
        }

        if (candidate.TotalBytes > 0 && candidate.TotalBytes != targetFile.Size)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.AssetSizeMismatch,
                AppLocalization.F("update.sizeMismatch", candidate.TotalBytes, targetFile.Size));
        }

        string? githubDigest = ExtractSha256Hex(candidate.ExpectedSha256);
        if (githubDigest is not null &&
            !string.Equals(githubDigest, targetFile.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.AssetHashMismatch,
                AppLocalization.T("update.sha256Mismatch"));
        }

        // Authoritative size, filename, kind, and SHA-256 ALWAYS come from the signed manifest.
        candidate.LatestVersion = verified.Version;
        candidate.AssetKind = targetFile.Kind;
        candidate.AssetName = targetFile.Name;
        candidate.TotalBytes = targetFile.Size;
        candidate.ExpectedSha256 = targetFile.Sha256;
        candidate.VerifiedKeyId = verified.VerifiedKeyId;
        candidate.ManifestExpiresAt = verified.ExpiresAtUtc;
        candidate.ManifestBytes = manifestBytes;
        candidate.SignatureBytes = signatureBytes;
        candidate.UpdateAvailable = true;
        candidate.Status = "available";
        candidate.Error = null;
        return candidate;
    }

    public async Task<PreparedAppUpdate> DownloadAndPrepareUpdateAsync(
        AppUpdateInfo update,
        string appBaseDir,
        bool coreWasRunning,
        int currentPid,
        int? localProxyPort,
        Action<int, long, long>? onProgress,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(update);
        if (!update.UpdateAvailable || string.IsNullOrWhiteSpace(update.DownloadUrl) || string.IsNullOrWhiteSpace(update.AssetName))
        {
            throw new InvalidOperationException(AppLocalization.T("update.noneToInstall"));
        }

        if (update.ManifestBytes is not { Length: > 0 })
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingManifest,
                AppLocalization.T("update.manifestMissing"));
        }

        if (update.SignatureBytes is not { Length: > 0 })
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingSignature,
                AppLocalization.T("update.signatureMissing"));
        }

        string installDir = Path.GetFullPath(appBaseDir).TrimEnd('\\', '/');
        string installMode = DetectInstallMode(installDir);
        string expectedKind = string.Equals(update.AssetKind, "installer", StringComparison.OrdinalIgnoreCase) ||
                              string.Equals(installMode, "installer", StringComparison.OrdinalIgnoreCase) ||
                              update.AssetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? "installer"
            : "portable";

        string normalizedCurrent = NormalizeVersionString(update.CurrentVersion);
        string? expectedTag = string.IsNullOrWhiteSpace(update.LatestVersion)
            ? null
            : "v" + NormalizeVersionString(update.LatestVersion);

        // Independently re-verify the detached signature, expiration, and anti-downgrade before downloading.
        VerifiedReleaseManifest verified = ReleaseManifestVerifier.Verify(
            update.ManifestBytes,
            update.SignatureBytes,
            _trustStore,
            _utcNowProvider(),
            currentVersion: normalizedCurrent,
            expectedReleaseTag: expectedTag,
            requiredInstallMode: expectedKind);

        ReleaseManifestFile targetFile = verified.GetFileByKind(expectedKind)
            ?? throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingTargetAsset,
                AppLocalization.F("update.noWinX64Asset", verified.Version));

        Uri downloadUri = ValidateTrustedDownloadUrl(update.DownloadUrl);
        if (!downloadUri.AbsolutePath.EndsWith("/" + targetFile.Name, StringComparison.Ordinal))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingTargetAsset,
                AppLocalization.T("update.manifestMismatch"));
        }

        string safeVersion = verified.Version;
        string safeAssetName = targetFile.Name;
        string expectedSha256 = targetFile.Sha256;
        long expectedSize = targetFile.Size;

        bool isInstaller = string.Equals(targetFile.Kind, "installer", StringComparison.Ordinal);
        bool isElevated = IsCurrentProcessElevated();
        bool requiresElevation = !isElevated && (isInstaller || !CanWriteToDirectory(installDir));

        string trustedUpdaterExe = Path.Combine(installDir, "CarbonVPN.exe");
        if (requiresElevation && !AutostartService.ValidateElevatedExecutablePath(trustedUpdaterExe, out _))
        {
            throw new InvalidOperationException(AppLocalization.T("update.elevatedPathUntrusted"));
        }

        string workDir = CreateUpdateStagingDirectory(isElevated);
        try
        {
            string downloadedPath = Path.Combine(workDir, safeAssetName);

            await DownloadFileWithFallbackAsync(
                update.DownloadUrl,
                downloadedPath,
                normalizedCurrent,
                expectedSize,
                localProxyPort,
                onProgress,
                ct).ConfigureAwait(false);

            await ReleaseManifestVerifier.VerifyFileAgainstManifestAsync(
                downloadedPath,
                targetFile,
                minReasonableBytes: MinPackageBytes,
                ct).ConfigureAwait(false);

            // When elevation is required, NEVER write apply-update.ps1 into a user-writable directory
            // and NEVER elevate PowerShell over user-writable files. Instead, hand off to the trusted
            // Program Files CarbonVPN.exe --apply-update binary, which re-verifies the detached signature
            // and release package independently inside an Admins/SYSTEM-only directory.
            if (requiresElevation)
            {
                return new PreparedAppUpdate(
                    Version: safeVersion,
                    AssetKind: targetFile.Kind,
                    HelperScriptPath: null,
                    WorkingDirectory: workDir,
                    RequiresElevation: true,
                    ElevatedUpdaterExePath: trustedUpdaterExe,
                    StagedAssetPath: downloadedPath,
                    ParentPid: currentPid,
                    RelaunchWithStartOnLaunch: coreWasRunning,
                    LocalProxyPort: localProxyPort);
            }

            string stagedManifestPath = Path.Combine(workDir, ReleaseManifestVerifier.ManifestFileName);
            string stagedSignaturePath = Path.Combine(workDir, ReleaseManifestVerifier.SignatureFileName);
            await File.WriteAllBytesAsync(stagedManifestPath, update.ManifestBytes, ct).ConfigureAwait(false);
            await File.WriteAllBytesAsync(stagedSignaturePath, update.SignatureBytes, ct).ConfigureAwait(false);

            // Re-verify directly from staged files right before generating apply-update.ps1.
            byte[] stagedManifestBytes = await File.ReadAllBytesAsync(stagedManifestPath, ct).ConfigureAwait(false);
            byte[] stagedSignatureBytes = await File.ReadAllBytesAsync(stagedSignaturePath, ct).ConfigureAwait(false);
            VerifiedReleaseManifest finalManifest = ReleaseManifestVerifier.Verify(
                stagedManifestBytes,
                stagedSignatureBytes,
                _trustStore,
                _utcNowProvider(),
                currentVersion: normalizedCurrent,
                expectedReleaseTag: verified.Tag,
                requiredInstallMode: expectedKind);
            ReleaseManifestFile finalTarget = finalManifest.GetFileByKind(expectedKind)!;
            await ReleaseManifestVerifier.VerifyFileAgainstManifestAsync(
                downloadedPath,
                finalTarget,
                minReasonableBytes: MinPackageBytes,
                ct).ConfigureAwait(false);

            string helperPs1Path = await WriteVerifiedHelperScriptAsync(
                isInstaller: isInstaller,
                verifiedAssetPath: downloadedPath,
                installDir: installDir,
                parentPid: currentPid,
                helperPid: null,
                relaunchWithStartOnLaunch: coreWasRunning,
                workDir: workDir,
                expectedSha256: finalTarget.Sha256,
                expectedSize: finalTarget.Size,
                isElevated: isElevated,
                ct: ct).ConfigureAwait(false);

            return new PreparedAppUpdate(
                Version: finalManifest.Version,
                AssetKind: finalTarget.Kind,
                HelperScriptPath: helperPs1Path,
                WorkingDirectory: workDir,
                RequiresElevation: false,
                ParentPid: currentPid,
                RelaunchWithStartOnLaunch: coreWasRunning,
                LocalProxyPort: localProxyPort);
        }
        catch
        {
            DeleteStagingDirectory(workDir);
            throw;
        }
    }

    internal sealed record ElevatedStagerContext(
        Func<bool> IsElevated,
        Func<string?> GetSelfPath,
        Func<string, bool> ValidateElevatedPath,
        Func<string> GetCurrentVersion,
        Func<string> CreateProtectedStagingDir,
        Action<string, string> LaunchHelperScript);

    internal static int MapVerificationErrorToExitCode(ReleaseVerificationError error) => error switch
    {
        ReleaseVerificationError.NoTrustedKeysConfigured => 20,
        ReleaseVerificationError.MissingManifest or ReleaseVerificationError.MissingSignature => 21,
        ReleaseVerificationError.InvalidSignature
            or ReleaseVerificationError.InvalidSignatureFormat
            or ReleaseVerificationError.UntrustedKey
            or ReleaseVerificationError.RevokedKey
            or ReleaseVerificationError.ForbiddenFieldInPayload => 22,
        ReleaseVerificationError.ExpiredManifest or ReleaseVerificationError.NotYetValidManifest => 23,
        ReleaseVerificationError.DowngradeBlocked
            or ReleaseVerificationError.VersionMismatch
            or ReleaseVerificationError.ProjectMismatch
            or ReleaseVerificationError.ArchitectureMismatch
            or ReleaseVerificationError.InvalidManifestFormat => 24,
        ReleaseVerificationError.MissingTargetAsset
            or ReleaseVerificationError.AssetSizeMismatch
            or ReleaseVerificationError.AssetHashMismatch => 25,
        _ => 29
    };

    /// <summary>
    /// Runs inside the elevated trusted CarbonVPN.exe (--apply-update) process.
    /// Independently queries GitHub Releases over trusted HTTPS domains, cryptographically verifies
    /// release.json + release.json.sig using compiled-in public keys, copies/downloads the release
    /// into an Admins/SYSTEM-only staging directory, repeats full signature + size + SHA-256 verification
    /// inside that protected directory immediately before install, spawns the elevated PowerShell runner
    /// from that protected directory, and exits immediately so no files in Program Files remain locked.
    /// </summary>
    public Task<int> RunElevatedUpdateStagerAsync(
        int parentPid,
        string? candidateStagedFile,
        bool relaunchWithStartOnLaunch,
        int? localProxyPort,
        CancellationToken ct = default)
    {
        var context = new ElevatedStagerContext(
            IsElevated: IsCurrentProcessElevated,
            GetSelfPath: () => Environment.ProcessPath,
            ValidateElevatedPath: path => AutostartService.ValidateElevatedExecutablePath(path, out _),
            GetCurrentVersion: () => GetCurrentVersion(),
            CreateProtectedStagingDir: () => CreateUpdateStagingDirectory(isElevated: true),
            LaunchHelperScript: (ps1, workDir) => { using Process _ = StartUnattendedHelperScript(ps1, workDir); });

        return RunElevatedUpdateStagerCoreAsync(
            parentPid,
            candidateStagedFile,
            relaunchWithStartOnLaunch,
            localProxyPort,
            context,
            ct);
    }

    internal async Task<int> RunElevatedUpdateStagerCoreAsync(
        int parentPid,
        string? candidateStagedFile,
        bool relaunchWithStartOnLaunch,
        int? localProxyPort,
        ElevatedStagerContext context,
        CancellationToken ct = default)
    {
        if (!context.IsElevated())
        {
            return 740;
        }

        string? selfPath = context.GetSelfPath();
        if (string.IsNullOrWhiteSpace(selfPath) || !context.ValidateElevatedPath(selfPath))
        {
            return 5;
        }

        string installDir = Path.GetDirectoryName(Path.GetFullPath(selfPath))!;
        string installMode = DetectInstallMode(installDir);
        string currentVersion = NormalizeVersionString(context.GetCurrentVersion());

        AppUpdateInfo authoritative;
        try
        {
            authoritative = await CheckForUpdatesAsync(currentVersion, installDir, localProxyPort, ct)
                .ConfigureAwait(false);
        }
        catch (ReleaseVerificationException ex)
        {
            return MapVerificationErrorToExitCode(ex.ErrorCode);
        }

        if (!authoritative.UpdateAvailable ||
            string.IsNullOrWhiteSpace(authoritative.DownloadUrl) ||
            string.IsNullOrWhiteSpace(authoritative.AssetName))
        {
            return 2;
        }

        if (authoritative.ManifestBytes is not { Length: > 0 } ||
            authoritative.SignatureBytes is not { Length: > 0 })
        {
            return 21;
        }

        ValidateTrustedDownloadUrl(authoritative.DownloadUrl);
        string? expectedSha256 = ExtractSha256Hex(authoritative.ExpectedSha256);
        if (expectedSha256 is null || authoritative.TotalBytes <= 0)
        {
            return 13;
        }

        string safeAssetName = Path.GetFileName(authoritative.AssetName);
        if (string.IsNullOrWhiteSpace(safeAssetName))
        {
            return 13;
        }

        bool isInstaller = string.Equals(authoritative.AssetKind, "installer", StringComparison.OrdinalIgnoreCase) ||
                           safeAssetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

        string adminWorkDir = context.CreateProtectedStagingDir();
        try
        {
            string protectedManifestPath = Path.Combine(adminWorkDir, ReleaseManifestVerifier.ManifestFileName);
            string protectedSignaturePath = Path.Combine(adminWorkDir, ReleaseManifestVerifier.SignatureFileName);
            await File.WriteAllBytesAsync(protectedManifestPath, authoritative.ManifestBytes, ct).ConfigureAwait(false);
            await File.WriteAllBytesAsync(protectedSignaturePath, authoritative.SignatureBytes, ct).ConfigureAwait(false);

            string protectedAssetPath = Path.Combine(adminWorkDir, safeAssetName);
            bool verifiedCandidate = await TryCopyAndVerifyStagedAssetAsync(
                candidateStagedFile,
                protectedAssetPath,
                authoritative.TotalBytes,
                expectedSha256,
                MinPackageBytes,
                ct).ConfigureAwait(false);

            if (!verifiedCandidate)
            {
                await DownloadFileWithFallbackAsync(
                    authoritative.DownloadUrl,
                    protectedAssetPath,
                    currentVersion,
                    authoritative.TotalBytes,
                    localProxyPort,
                    onProgress: null,
                    ct).ConfigureAwait(false);
            }

            // Final independent cryptographic verification inside the protected Admins/SYSTEM-only directory
            // immediately before generating and launching the install runner.
            byte[] protectedManifestBytes = await File.ReadAllBytesAsync(protectedManifestPath, ct).ConfigureAwait(false);
            byte[] protectedSignatureBytes = await File.ReadAllBytesAsync(protectedSignaturePath, ct).ConfigureAwait(false);
            VerifiedReleaseManifest finalVerified = ReleaseManifestVerifier.Verify(
                protectedManifestBytes,
                protectedSignatureBytes,
                _trustStore,
                _utcNowProvider(),
                currentVersion: currentVersion,
                expectedReleaseTag: "v" + NormalizeVersionString(authoritative.LatestVersion),
                requiredInstallMode: installMode);

            string expectedKind = string.Equals(installMode, "installer", StringComparison.OrdinalIgnoreCase)
                ? "installer"
                : "portable";
            ReleaseManifestFile finalTarget = finalVerified.GetFileByKind(expectedKind)
                ?? throw new ReleaseVerificationException(
                    ReleaseVerificationError.MissingTargetAsset,
                    AppLocalization.F("update.noWinX64Asset", finalVerified.Version));

            await ReleaseManifestVerifier.VerifyFileAgainstManifestAsync(
                protectedAssetPath,
                finalTarget,
                minReasonableBytes: MinPackageBytes,
                ct).ConfigureAwait(false);

            string helperPs1Path = await WriteVerifiedHelperScriptAsync(
                isInstaller: isInstaller,
                verifiedAssetPath: protectedAssetPath,
                installDir: installDir,
                parentPid: parentPid,
                helperPid: Environment.ProcessId,
                relaunchWithStartOnLaunch: relaunchWithStartOnLaunch,
                workDir: adminWorkDir,
                expectedSha256: finalTarget.Sha256,
                expectedSize: finalTarget.Size,
                isElevated: true,
                ct: ct).ConfigureAwait(false);

            context.LaunchHelperScript(helperPs1Path, adminWorkDir);
            return 0;
        }
        catch (ReleaseVerificationException ex)
        {
            DeleteStagingDirectory(adminWorkDir);
            return MapVerificationErrorToExitCode(ex.ErrorCode);
        }
        catch
        {
            DeleteStagingDirectory(adminWorkDir);
            throw;
        }
    }

    internal static Task<bool> TryCopyAndVerifyStagedAssetAsync(
        string? candidatePath,
        string protectedDestinationPath,
        long expectedSize,
        string expectedSha256,
        CancellationToken ct) =>
        TryCopyAndVerifyStagedAssetAsync(candidatePath, protectedDestinationPath, expectedSize, expectedSha256, 1024 * 1024, ct);

    internal static async Task<bool> TryCopyAndVerifyStagedAssetAsync(
        string? candidatePath,
        string protectedDestinationPath,
        long expectedSize,
        string expectedSha256,
        long minPackageBytes,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return false;
        }

        try
        {
            string fullCandidate = Path.GetFullPath(candidatePath);
            if (!File.Exists(fullCandidate))
            {
                return false;
            }

            FileInfo info = new(fullCandidate);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0 ||
                info.Length < minPackageBytes ||
                info.Length > MaxStagedAssetBytes ||
                (expectedSize > 0 && info.Length != expectedSize))
            {
                return false;
            }

            // Copy into the Admins/SYSTEM-only staging directory FIRST, then hash ONLY the protected copy
            // so the unprivileged user has zero window to tamper with the verified bytes.
            await using (FileStream src = new(fullCandidate, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true))
            await using (FileStream dst = new(protectedDestinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                await src.CopyToAsync(dst, 81920, ct).ConfigureAwait(false);
                await dst.FlushAsync(ct).ConfigureAwait(false);
            }

            FileInfo copied = new(protectedDestinationPath);
            if (copied.Length < minPackageBytes ||
                copied.Length > MaxStagedAssetBytes ||
                (expectedSize > 0 && copied.Length != expectedSize))
            {
                File.Delete(protectedDestinationPath);
                return false;
            }

            string actualHash = await ComputeSha256HexAsync(protectedDestinationPath, ct).ConfigureAwait(false);
            if (string.Equals(actualHash, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            File.Delete(protectedDestinationPath);
            return false;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            try { if (File.Exists(protectedDestinationPath)) File.Delete(protectedDestinationPath); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Trace.TraceWarning("Temporary file cleanup failed ({0})", ex.GetType().Name);
            }
            return false;
        }
    }

    private static async Task<string> WriteVerifiedHelperScriptAsync(
        bool isInstaller,
        string verifiedAssetPath,
        string installDir,
        int parentPid,
        int? helperPid,
        bool relaunchWithStartOnLaunch,
        string workDir,
        string expectedSha256,
        long expectedSize,
        bool isElevated,
        CancellationToken ct)
    {
        string helperPs1Path = Path.Combine(workDir, "apply-update.ps1");
        if (isInstaller)
        {
            string ps1 = BuildInstallerHelperScript(
                installerPath: verifiedAssetPath,
                installDir: installDir,
                parentPid: parentPid,
                relaunchWithStartOnLaunch: relaunchWithStartOnLaunch,
                workDir: workDir,
                expectedSha256: expectedSha256,
                helperPid: helperPid,
                isElevated: isElevated,
                expectedSize: expectedSize);
            await File.WriteAllTextAsync(helperPs1Path, ps1, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct)
                .ConfigureAwait(false);
            return helperPs1Path;
        }

        string extractDir = Path.Combine(workDir, "extracted");
        ExtractZipSafely(verifiedAssetPath, extractDir);
        string payloadDir = ResolveExtractedPayloadDir(extractDir);

        foreach (string req in RequiredPortableFiles)
        {
            if (!File.Exists(Path.Combine(payloadDir, req)))
            {
                throw new InvalidOperationException(AppLocalization.F("update.missingRequiredArchiveFile", req));
            }
        }

        string portablePs1 = BuildPortableHelperScript(
            sourceDir: payloadDir,
            installDir: installDir,
            parentPid: parentPid,
            relaunchWithStartOnLaunch: relaunchWithStartOnLaunch,
            workDir: workDir,
            archivePath: verifiedAssetPath,
            expectedSha256: expectedSha256,
            helperPid: helperPid,
            isElevated: isElevated,
            expectedSize: expectedSize);
        await File.WriteAllTextAsync(helperPs1Path, portablePs1, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct)
            .ConfigureAwait(false);
        return helperPs1Path;
    }

    internal static void ExtractZipSafely(string zipPath, string destinationDir)
    {
        string destFull = Path.GetFullPath(destinationDir);
        if (!destFull.EndsWith(Path.DirectorySeparatorChar))
        {
            destFull += Path.DirectorySeparatorChar;
        }

        Directory.CreateDirectory(destFull);
        using ZipArchive archive = ZipFile.OpenRead(zipPath);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string candidate = Path.GetFullPath(Path.Combine(destFull, entry.FullName));
            if (!candidate.StartsWith(destFull, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Archive entry escapes destination directory: {entry.FullName}");
            }

            if (string.IsNullOrEmpty(entry.Name))
            {
                Directory.CreateDirectory(candidate);
                continue;
            }

            string? parent = Path.GetDirectoryName(candidate);
            if (!string.IsNullOrWhiteSpace(parent))
            {
                Directory.CreateDirectory(parent);
            }

            entry.ExtractToFile(candidate, overwrite: true);
        }
    }

    private static string CreateUpdateStagingDirectory(bool isElevated)
    {
        if (isElevated)
        {
            // A fresh directory directly under Program Files created atomically with Admins/SYSTEM-only ACL.
            string workDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                $"CarbonVPN-update-{Guid.NewGuid():N}");
            DirectorySecurity security = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
            FileSystemAclExtensions.CreateDirectory(security, workDir);
            DirectorySecurity actual = new DirectoryInfo(workDir).GetAccessControl();
            if (!CorePipeSecurity.IsProtectedDirectorySecurityTrusted(actual, out string? reason))
            {
                DeleteStagingDirectory(workDir);
                throw new UnauthorizedAccessException($"Protected update staging directory failed ACL check: {reason}");
            }

            return workDir;
        }

        string updatesRoot = Path.Combine(ConfigStore.ResolveDefaultDataDirectory(), "updates");
        Directory.CreateDirectory(updatesRoot);
        string userWorkDir = Path.Combine(updatesRoot, $"update-{Guid.NewGuid():N}");
        var userSec = new DirectorySecurity();
        userSec.SetAccessRuleProtection(true, false);
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (identity.User is not null)
        {
            userSec.AddAccessRule(new FileSystemAccessRule(identity.User, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }
        foreach (var sid in new[]
                 {
                     new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                     new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)
                 })
        {
            userSec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }
        FileSystemAclExtensions.CreateDirectory(userSec, userWorkDir);
        return userWorkDir;
    }

    private static bool CanWriteToDirectory(string dir)
    {
        try
        {
            string probe = Path.Combine(dir, $".cvpn-write-test-{Guid.NewGuid():N}.tmp");
            File.WriteAllBytes(probe, []);
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static void LaunchPreparedUpdate(PreparedAppUpdate prepared)
    {
        using Process _ = StartPreparedUpdate(prepared);
    }

    public static Process StartPreparedUpdate(PreparedAppUpdate prepared)
    {
        ArgumentNullException.ThrowIfNull(prepared);

        if (prepared.RequiresElevation)
        {
            string updaterExe = prepared.ElevatedUpdaterExePath ?? string.Empty;
            if (string.IsNullOrWhiteSpace(updaterExe) ||
                !AutostartService.ValidateElevatedExecutablePath(updaterExe, out _))
            {
                throw new InvalidOperationException(AppLocalization.T("update.elevatedPathUntrusted"));
            }

            List<string> argParts =
            [
                "--apply-update",
                "--parent-pid",
                prepared.ParentPid.ToString(System.Globalization.CultureInfo.InvariantCulture)
            ];
            if (!string.IsNullOrWhiteSpace(prepared.StagedAssetPath))
            {
                argParts.Add("--staged-file");
                argParts.Add($"\"{prepared.StagedAssetPath.Replace("\"", "\\\"", StringComparison.Ordinal)}\"");
            }
            if (prepared.RelaunchWithStartOnLaunch)
            {
                argParts.Add("--start-on-launch");
            }
            if (prepared.LocalProxyPort is > 0 and <= 65535)
            {
                argParts.Add("--proxy-port");
                argParts.Add(prepared.LocalProxyPort.Value.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }

            ProcessStartInfo elevatedPsi = new(updaterExe)
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Path.GetDirectoryName(updaterExe)!,
                Arguments = string.Join(' ', argParts)
            };

            return Process.Start(elevatedPsi)
                ?? throw new InvalidOperationException(AppLocalization.T("update.launchProcessFailed"));
        }

        if (string.IsNullOrWhiteSpace(prepared.HelperScriptPath))
        {
            throw new InvalidOperationException(AppLocalization.T("update.launchProcessFailed"));
        }

        return StartUnattendedHelperScript(prepared.HelperScriptPath, prepared.WorkingDirectory);
    }

    private static Process StartUnattendedHelperScript(string helperScriptPath, string workingDirectory)
    {
        string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        ProcessStartInfo psi = new(powershell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = workingDirectory
        };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", helperScriptPath })
        {
            psi.ArgumentList.Add(arg);
        }

        return Process.Start(psi)
            ?? throw new InvalidOperationException(AppLocalization.T("update.launchProcessFailed"));
    }

    internal static string BuildInstallerHelperScript(
        string installerPath,
        string installDir,
        int parentPid,
        bool relaunchWithStartOnLaunch,
        string workDir,
        string? expectedSha256 = null,
        int? helperPid = null,
        bool isElevated = true,
        long expectedSize = 0)
    {
        string escInstaller = EscapePsSingleQuoted(installerPath);
        string escInstallDir = EscapePsSingleQuoted(installDir);
        string escWorkDir = EscapePsSingleQuoted(workDir);
        string escHash = EscapePsSingleQuoted(expectedSha256 ?? string.Empty);
        string launchArgs = relaunchWithStartOnLaunch ? "'--start-on-launch'" : "@()";
        string waitPidsLiteral = helperPid.HasValue && helperPid.Value > 0
            ? $"@({parentPid}, {helperPid.Value})"
            : $"@({parentPid})";
        string elevatedFlag = isElevated ? "$true" : "$false";
        string expectedSizeLiteral = expectedSize.ToString(System.Globalization.CultureInfo.InvariantCulture);

        return $$"""
            $ErrorActionPreference = 'Stop'
            $logPath = Join-Path '{{escWorkDir}}' 'CarbonVPN-SelfUpdate.log'
            $installerPath = '{{escInstaller}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $expectedSha256 = '{{escHash}}'
            $expectedSize = [int64]{{expectedSizeLiteral}}
            $waitPids = {{waitPidsLiteral}}
            $isElevated = {{elevatedFlag}}

            function Write-Log([string]$msg) {
                $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
                Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
            }

            function Start-CarbonDeElevated([string]$filePath, [string[]]$argList, [string]$workingDir) {
                $argString = if ($argList -and $argList.Count -gt 0) { $argList -join ' ' } else { '' }
                try {
                    $task = Get-ScheduledTask -TaskName 'CarbonVPN' -ErrorAction SilentlyContinue
                    if ($task -and $task.State -ne 'Disabled' -and $task.Principal.RunLevel -eq 'Limited' -and
                        $task.Actions.Count -gt 0 -and $task.Actions[0].Execute -ieq $filePath -and $task.Actions[0].Arguments -eq $argString) {
                        Start-ScheduledTask -TaskName 'CarbonVPN'
                        return
                    }
                } catch {
                    Write-Log "De-elevated task launch unavailable: $($_.Exception.Message)"
                }
                try {
                    $explorer = New-Object -ComObject Shell.Application
                    $hwnd = 0
                    $desktop = $explorer.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)
                    if ($desktop -and $desktop.Document -and $desktop.Document.Application) {
                        $desktop.Document.Application.ShellExecute($filePath, $argString, $workingDir, 'open', 1)
                        return
                    }
                } catch {
                    Write-Log "De-elevated shell launch unavailable: $($_.Exception.Message)"
                }
                if (-not $isElevated) {
                    if ($argList -and $argList.Count -gt 0) {
                        Start-Process -FilePath $filePath -ArgumentList $argList -WorkingDirectory $workingDir
                    } else {
                        Start-Process -FilePath $filePath -WorkingDirectory $workingDir
                    }
                } else {
                    Write-Log "Skipping elevated UI relaunch fallback to keep WebView2 unprivileged."
                }
            }

            try {
                Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
                Write-Log "Self-update (installer) started. Waiting for PIDs $($waitPids -join ', ')..."

                $deadline = (Get-Date).AddSeconds(25)
                while ((Get-Date) -lt $deadline) {
                    $alive = $false
                    foreach ($pidToWait in $waitPids) {
                        if ($pidToWait -gt 0 -and (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {
                            $alive = $true
                            break
                        }
                    }
                    if (-not $alive) { break }
                    Start-Sleep -Milliseconds 200
                }

                if ($expectedSize -gt 0) {
                    $actualSize = (Get-Item -LiteralPath $installerPath).Length
                    if ($actualSize -ne $expectedSize) {
                        throw "Installer size verification failed before launch ($actualSize != $expectedSize)."
                    }
                }

                if ($expectedSha256) {
                    $actualHash = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash
                    if ($actualHash -ine $expectedSha256) {
                        throw "Installer SHA-256 verification failed before launch."
                    }
                }

                Write-Log "Running silent installer: $installerPath"
                $args = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CLOSEAPPLICATIONS', '/SP-', ('/DIR="' + $installDir + '"'))
                $proc = Start-Process -FilePath $installerPath -ArgumentList $args -Wait -PassThru
                Write-Log "Installer exited with code $($proc.ExitCode)"
                if ($proc.ExitCode -ne 0) {
                    throw "Installer exited with code $($proc.ExitCode)"
                }

                $exePath = Join-Path $installDir 'CarbonVPN.exe'
                if (Test-Path -LiteralPath $exePath -PathType Leaf) {
                    Write-Log "Relaunching $exePath"
                    $relaunchArgs = {{launchArgs}}
                    Start-CarbonDeElevated $exePath $relaunchArgs $installDir
                }
                Write-Log 'Self-update (installer) completed.'
            }
            catch {
                Write-Log "[ERROR] $($_.Exception.Message)"
                exit 1
            }
            finally {
                Start-Sleep -Seconds 2
                try { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
            }
            """;
    }

    internal static string BuildPortableHelperScript(
        string sourceDir,
        string installDir,
        int parentPid,
        bool relaunchWithStartOnLaunch,
        string workDir,
        string? archivePath = null,
        string? expectedSha256 = null,
        int? helperPid = null,
        bool isElevated = false,
        long expectedSize = 0)
    {
        string escSource = EscapePsSingleQuoted(sourceDir);
        string escInstallDir = EscapePsSingleQuoted(installDir);
        string escWorkDir = EscapePsSingleQuoted(workDir);
        string escArchive = EscapePsSingleQuoted(archivePath ?? string.Empty);
        string escHash = EscapePsSingleQuoted(expectedSha256 ?? string.Empty);
        string launchArgs = relaunchWithStartOnLaunch ? "'--start-on-launch'" : "@()";
        string waitPidsLiteral = helperPid.HasValue && helperPid.Value > 0
            ? $"@({parentPid}, {helperPid.Value})"
            : $"@({parentPid})";
        string elevatedFlag = isElevated ? "$true" : "$false";
        string expectedSizeLiteral = expectedSize.ToString(System.Globalization.CultureInfo.InvariantCulture);

        return $$"""
            $ErrorActionPreference = 'Stop'
            $logPath = Join-Path '{{escWorkDir}}' 'CarbonVPN-SelfUpdate.log'
            $sourceDir = '{{escSource}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $backupDir = Join-Path $workDir 'rollback-backup'
            $archivePath = '{{escArchive}}'
            $expectedSha256 = '{{escHash}}'
            $expectedSize = [int64]{{expectedSizeLiteral}}
            $waitPids = {{waitPidsLiteral}}
            $isElevated = {{elevatedFlag}}
            $exePath = Join-Path $installDir 'CarbonVPN.exe'
            $corePath = Join-Path $installDir 'runtime\mihomo.exe'
            $guardPath = Join-Path $installDir 'guard\CarbonVPN.Guard.exe'
            $resumeGuard = $false
            $didMirror = $false
            function Invoke-GuardMaintenance([string]$mode) {
                $proc = Start-Process -FilePath $guardPath -ArgumentList $mode -WorkingDirectory $installDir -Wait -PassThru -WindowStyle Hidden
                if ($proc.ExitCode -ne 0) { throw 'CarbonVPN Guard maintenance failed.' }
            }
            $requiredFiles = @(
                'CarbonVPN.exe', 'CarbonVPN.dll', 'CarbonVPN.Core.dll',
                'CarbonVPN.deps.json', 'CarbonVPN.runtimeconfig.json', 'wwwroot\index.html', 'runtime\mihomo.exe'
            )

            function Write-Log([string]$msg) {
                $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
                Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
            }

            function Start-CarbonDeElevated([string]$filePath, [string[]]$argList, [string]$workingDir) {
                $argString = if ($argList -and $argList.Count -gt 0) { $argList -join ' ' } else { '' }
                try {
                    $task = Get-ScheduledTask -TaskName 'CarbonVPN' -ErrorAction SilentlyContinue
                    if ($task -and $task.State -ne 'Disabled' -and $task.Principal.RunLevel -eq 'Limited' -and
                        $task.Actions.Count -gt 0 -and $task.Actions[0].Execute -ieq $filePath -and $task.Actions[0].Arguments -eq $argString) {
                        Start-ScheduledTask -TaskName 'CarbonVPN'
                        return
                    }
                } catch {
                    Write-Log "De-elevated task launch unavailable: $($_.Exception.Message)"
                }
                try {
                    $explorer = New-Object -ComObject Shell.Application
                    $hwnd = 0
                    $desktop = $explorer.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)
                    if ($desktop -and $desktop.Document -and $desktop.Document.Application) {
                        $desktop.Document.Application.ShellExecute($filePath, $argString, $workingDir, 'open', 1)
                        return
                    }
                } catch {
                    Write-Log "De-elevated shell launch unavailable: $($_.Exception.Message)"
                }
                if (-not $isElevated) {
                    if ($argList -and $argList.Count -gt 0) {
                        Start-Process -FilePath $filePath -ArgumentList $argList -WorkingDirectory $workingDir
                    } else {
                        Start-Process -FilePath $filePath -WorkingDirectory $workingDir
                    }
                } else {
                    Write-Log "Skipping elevated UI relaunch fallback to keep WebView2 unprivileged."
                }
            }

            try {
                Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
                Write-Log "Self-update (portable) started. Waiting for PIDs $($waitPids -join ', ')..."

                $deadline = (Get-Date).AddSeconds(25)
                while ((Get-Date) -lt $deadline) {
                    $alive = $false
                    foreach ($pidToWait in $waitPids) {
                        if ($pidToWait -gt 0 -and (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {
                            $alive = $true
                            break
                        }
                    }
                    if (-not $alive) { break }
                    Start-Sleep -Milliseconds 200
                }

                if ($archivePath -and $expectedSize -gt 0) {
                    $actualSize = (Get-Item -LiteralPath $archivePath).Length
                    if ($actualSize -ne $expectedSize) {
                        throw "Archive size verification failed before extraction ($actualSize != $expectedSize)."
                    }
                }

                if ($archivePath -and $expectedSha256) {
                    $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash
                    if ($actualHash -ine $expectedSha256) {
                        throw 'Archive SHA-256 verification failed before extraction.'
                    }
                }

                foreach ($rel in $requiredFiles) {
                    if (-not (Test-Path -LiteralPath (Join-Path $sourceDir $rel) -PathType Leaf)) {
                        throw "Staged update is missing required file: $rel"
                    }
                }

                # Ensure no leftover process from target directory still holds file locks
                foreach ($target in @($exePath, $corePath)) {
                    $name = [IO.Path]::GetFileName($target)
                    Get-CimInstance Win32_Process -Filter "Name='$name'" -ErrorAction SilentlyContinue |
                        Where-Object { $_.ExecutablePath -eq $target } |
                        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
                }

                if ($installDir -ieq (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CarbonVPN') -and
                    (Get-Service -Name 'CarbonVPNGuard' -ErrorAction SilentlyContinue)) {
                    if (-not (Test-Path -LiteralPath (Join-Path $sourceDir 'guard\CarbonVPN.Guard.exe'))) {
                        throw 'This update lacks CarbonVPN Guard.'
                    }
                    Invoke-GuardMaintenance '--prepare-update'
                    $resumeGuard = $true
                    $requiredFiles += 'guard\CarbonVPN.Guard.exe', 'CarbonVPN.Guard.dll'
                }
                $lockDeadline = (Get-Date).AddSeconds(15)
                do {
                    $locked = $null
                    foreach ($rel in $requiredFiles) {
                        $full = Join-Path $installDir $rel
                        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
                        try {
                            $fs = [IO.File]::Open($full, 'Open', 'ReadWrite', 'None')
                            $fs.Dispose()
                        } catch [IO.IOException] {
                            $locked = $full
                            break
                        }
                    }
                    if ($locked) { Start-Sleep -Milliseconds 300 }
                } while ($locked -and (Get-Date) -lt $lockDeadline)

                if ($locked) {
                    throw "File remains locked: $locked"
                }

                if (Test-Path -LiteralPath $installDir -PathType Container) {
                    Write-Log "Backing up existing installation to $backupDir"
                    & "$env:SystemRoot\System32\robocopy.exe" $installDir $backupDir /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview /XF config.json subscription.dat subscription.txt | Out-Null
                    if ($LASTEXITCODE -ge 8) {
                        throw "Backup of existing installation failed with code $LASTEXITCODE"
                    }
                }

                $didMirror = $true
                Write-Log "Mirroring files from $sourceDir to $installDir"
                & "$env:SystemRoot\System32\robocopy.exe" $sourceDir $installDir /MIR /R:3 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview /XF config.json subscription.dat subscription.txt |
                    ForEach-Object { if ($_ -and $_.Trim().Length -gt 0) { Write-Log $_ } }
                if ($LASTEXITCODE -ge 8) {
                    throw "Robocopy failed with code $LASTEXITCODE"
                }

                foreach ($rel in $requiredFiles) {
                    if (-not (Test-Path -LiteralPath (Join-Path $installDir $rel) -PathType Leaf)) {
                        throw "Post-update verification failed: missing $rel"
                    }
                }

                if ($resumeGuard) {
                    Invoke-GuardMaintenance '--resume'
                    $resumeGuard = $false
                }
                Write-Log "Relaunching $exePath"
                $relaunchArgs = {{launchArgs}}
                Start-CarbonDeElevated $exePath $relaunchArgs $installDir
                Write-Log 'Self-update (portable) completed.'
            }
            catch {
                Write-Log "[ERROR] $($_.Exception.Message)"
                if ($didMirror -and (Test-Path -LiteralPath $backupDir -PathType Container)) {
                    try {
                        Write-Log "Restoring previous working installation from $backupDir"
                        & "$env:SystemRoot\System32\robocopy.exe" $backupDir $installDir /MIR /R:3 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview /XF config.json subscription.dat subscription.txt | Out-Null
                        Write-Log "Rollback completed (robocopy exit code $LASTEXITCODE)."
                    } catch {
                        Write-Log "[ROLLBACK ERROR] $($_.Exception.Message)"
                    }
                }
                exit 1
            }
            finally {
                if ($resumeGuard) { try { Invoke-GuardMaintenance '--resume' } catch { Write-Log 'Could not restart CarbonVPN Guard.' } }
                Start-Sleep -Seconds 2
                try { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
            }
            """;
    }

    private static string ResolveExtractedPayloadDir(string extractDir)
    {
        if (File.Exists(Path.Combine(extractDir, "CarbonVPN.exe")))
        {
            return extractDir;
        }

        string[] subDirs = Directory.GetDirectories(extractDir);
        if (subDirs.Length == 1 && File.Exists(Path.Combine(subDirs[0], "CarbonVPN.exe")))
        {
            return subDirs[0];
        }

        return extractDir;
    }

    private HttpClient CreateClient(IWebProxy? proxy, string version, bool allowAssetCdnHosts)
    {
        HttpMessageHandler inner = _handlerFactory(proxy);
        var guarded = new TrustedGitHubRedirectHandler(inner, allowAssetCdnHosts);
        var client = new HttpClient(guarded) { Timeout = Timeout.InfiniteTimeSpan };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"CarbonVPN/{NormalizeVersionString(version)}");
        return client;
    }

    // Public Releases pages are available independently of the REST quota shared by a VPN exit.
    internal static async Task<AppUpdateInfo> CheckReleasePageAsync(
        HttpClient client, string current, string mode, CancellationToken ct)
    {
        using var latest = await client.GetAsync($"{Releases}/latest", HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        latest.EnsureSuccessStatusCode();
        string url = latest.RequestMessage?.RequestUri?.AbsoluteUri ?? "";
        string prefix = $"{Releases}/tag/";
        if (!url.StartsWith(prefix, StringComparison.Ordinal) ||
            !Regex.IsMatch(url[prefix.Length..], @"\Av[0-9]{1,9}(\.[0-9]{1,9}){2}\z"))
            throw new InvalidDataException(AppLocalization.T("update.githubVersionFailed"));

        string tag = url[prefix.Length..];
        string version = tag[1..];
        bool newer = IsNewerVersion(current, version);
        var result = new AppUpdateInfo
        {
            CurrentVersion = NormalizeVersionString(current), LatestVersion = version,
            ReleaseUrl = url, CheckedAt = DateTimeOffset.UtcNow, UpdateAvailable = newer,
            Status = newer ? "available" : "up_to_date"
        };
        if (!newer) return result;

        string assetsUrl = $"{Releases}/expanded_assets/{tag}";
        using var response = await client.GetAsync(assetsUrl, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.RequestMessage?.RequestUri?.AbsoluteUri != assetsUrl)
            throw new InvalidDataException(AppLocalization.T("update.githubAssetsUrlUnexpected"));
        string html = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        string name = mode == "installer" ? $"CarbonVPN-Setup-{version}-win-x64.exe" : $"CarbonVPN-{tag}-win-x64.zip";
        var download = new Uri($"{Releases}/download/{tag}/{name}");
        var manifestUri = new Uri($"{Releases}/download/{tag}/{ReleaseManifestVerifier.ManifestFileName}");
        var signatureUri = new Uri($"{Releases}/download/{tag}/{ReleaseManifestVerifier.SignatureFileName}");
        // Associate any optional GitHub HTML digest with its exact asset and reject ambiguous duplicates.
        var hashes = Regex.Matches(html, """<clipboard-copy\s[^>]*>""", RegexOptions.NonBacktracking)
            .Select(m => m.Value)
            .Where(el => el.Contains($" aria-label=\"Copy to clipboard digest for {name}\"", StringComparison.Ordinal))
            .Select(el => Regex.Match(el, "\\svalue=\"sha256:([a-fA-F0-9]{64})\"").Groups[1].Value)
            .ToArray();
        if (!html.Contains($"href=\"{download.AbsolutePath}\"", StringComparison.Ordinal) ||
            hashes.Length > 1 ||
            (hashes.Length == 1 && hashes[0].Length != 64))
            throw new InvalidDataException(AppLocalization.T("update.githubFileVerifyFailed"));

        if (!html.Contains($"href=\"{manifestUri.AbsolutePath}\"", StringComparison.Ordinal))
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingManifest,
                AppLocalization.T("update.manifestMissing"));

        if (!html.Contains($"href=\"{signatureUri.AbsolutePath}\"", StringComparison.Ordinal))
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingSignature,
                AppLocalization.T("update.signatureMissing"));

        result.AssetKind = mode;
        result.AssetName = name;
        result.DownloadUrl = download.AbsoluteUri;
        result.ManifestUrl = manifestUri.AbsoluteUri;
        result.SignatureUrl = signatureUri.AbsoluteUri;
        result.ExpectedSha256 = hashes.Length == 1 ? hashes[0] : null;
        return result;
    }

    private async Task<byte[]> DownloadBytesWithFallbackAsync(
        string url,
        string currentVersion,
        int maxBytes,
        int? localProxyPort,
        ReleaseVerificationError missingError,
        CancellationToken ct)
    {
        ValidateTrustedDownloadUrl(url);

        var proxies = BuildProxyAttempts(localProxyPort);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromSeconds(25));
        Exception? lastError = null;

        for (int attempt = 0; attempt < Math.Max(2, proxies.Count); attempt++)
        {
            try
            {
                if (attempt > 0) await Task.Delay(250 * attempt, budget.Token).ConfigureAwait(false);
                using var client = CreateClient(proxies[attempt % proxies.Count], currentVersion, allowAssetCdnHosts: true);
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
                idle.CancelAfter(TimeSpan.FromSeconds(12));
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idle.Token)
                    .ConfigureAwait(false);

                if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Gone)
                {
                    throw new ReleaseVerificationException(
                        missingError,
                        AppLocalization.T(missingError == ReleaseVerificationError.MissingSignature
                            ? "update.signatureMissing"
                            : "update.manifestMissing"));
                }

                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength is long declared && declared > maxBytes)
                {
                    throw new ReleaseVerificationException(
                        missingError == ReleaseVerificationError.MissingSignature
                            ? ReleaseVerificationError.InvalidSignatureFormat
                            : ReleaseVerificationError.InvalidManifestFormat,
                        AppLocalization.T(missingError == ReleaseVerificationError.MissingSignature
                            ? "update.signatureInvalid"
                            : "update.manifestInvalid"));
                }

                await using Stream stream = await response.Content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
                using MemoryStream ms = new();
                byte[] buffer = new byte[8192];
                int totalRead = 0;
                while (true)
                {
                    int read = await stream.ReadAsync(buffer, idle.Token).ConfigureAwait(false);
                    if (read == 0) break;
                    totalRead += read;
                    if (totalRead > maxBytes)
                    {
                        throw new ReleaseVerificationException(
                            missingError == ReleaseVerificationError.MissingSignature
                                ? ReleaseVerificationError.InvalidSignatureFormat
                                : ReleaseVerificationError.InvalidManifestFormat,
                            AppLocalization.T(missingError == ReleaseVerificationError.MissingSignature
                                ? "update.signatureInvalid"
                                : "update.manifestInvalid"));
                    }
                    ms.Write(buffer, 0, read);
                }

                return ms.ToArray();
            }
            catch (ReleaseVerificationException)
            {
                throw;
            }
            catch (InvalidDataException)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
            {
                ct.ThrowIfCancellationRequested();
                lastError = ex;
                if (budget.IsCancellationRequested) break;
            }
        }

        throw new InvalidOperationException(AppLocalization.T("update.checkFailed"), lastError);
    }

    internal async Task DownloadFileWithFallbackAsync(
        string url, string destinationPath, string currentVersion, long expectedSize,
        int? localProxyPort, Action<int, long, long>? onProgress, CancellationToken ct)
    {
        // Strictly restrict initial download URL to trusted HTTPS GitHub domains before connecting.
        ValidateTrustedDownloadUrl(url);

        var proxies = BuildProxyAttempts(localProxyPort);
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(ct);
        budget.CancelAfter(TimeSpan.FromMinutes(10));
        Exception? lastError = null;
        long total = expectedSize;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                if (attempt > 0) await Task.Delay(400 * attempt, budget.Token).ConfigureAwait(false);
                using var client = CreateClient(proxies[attempt % proxies.Count], currentVersion, allowAssetCdnHosts: true);
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                long offset = attempt > 0 && File.Exists(destinationPath) ? new FileInfo(destinationPath).Length : 0;
                if (offset > 0) request.Headers.Range = new RangeHeaderValue(offset, null);
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(budget.Token);
                idle.CancelAfter(TimeSpan.FromSeconds(20));
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idle.Token)
                    .ConfigureAwait(false);
                response.EnsureSuccessStatusCode();
                var headers = response.Content.Headers;
                if (response.StatusCode == HttpStatusCode.PartialContent)
                {
                    var range = headers.ContentRange;
                    if (range == null || range.Unit != "bytes" || range.From != offset || range.Length is not > 0 ||
                        range.To != range.Length - 1 || (total > 0 && range.Length != total))
                        throw new HttpRequestException(AppLocalization.T("update.invalidRange"));
                    total = range.Length.Value;
                }
                else if (response.StatusCode == HttpStatusCode.OK)
                {
                    offset = 0; // A server ignoring Range sent the entire file.
                    if (total <= 0) total = headers.ContentLength ?? 0;
                }
                else throw new HttpRequestException(AppLocalization.T("update.fileNotFound"));

                if (total > 0 && headers.ContentLength is long length && length != total - offset)
                    throw new HttpRequestException(AppLocalization.T("update.responseSizeMismatch"));

                await using var input = await response.Content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
                await using var output = new FileStream(destinationPath, offset == 0 ? FileMode.Create : FileMode.Append,
                    FileAccess.Write, FileShare.None, 81920, useAsync: true);
                byte[] buffer = new byte[81920];
                long downloaded = offset;
                long lastReport = Environment.TickCount64 - 250;
                while (total <= 0 || downloaded < total)
                {
                    idle.CancelAfter(TimeSpan.FromSeconds(12));
                    int count = await input.ReadAsync(buffer, idle.Token).ConfigureAwait(false);
                    if (count == 0) break;
                    downloaded += count;
                    if (total > 0 && downloaded > total) throw new InvalidDataException(AppLocalization.T("update.fileLargerThanExpected"));
                    await output.WriteAsync(buffer.AsMemory(0, count), budget.Token).ConfigureAwait(false);
                    if (Environment.TickCount64 - lastReport >= 250 && downloaded != total)
                    {
                        lastReport = Environment.TickCount64;
                        onProgress?.Invoke(total > 0 ? (int)(downloaded * 100 / total) : 0, downloaded, total);
                    }
                }
                if (downloaded == 0 || (total > 0 && downloaded != total))
                    throw new HttpRequestException(AppLocalization.T("update.downloadInterrupted"));
                await output.FlushAsync(budget.Token).ConfigureAwait(false);
                onProgress?.Invoke(100, downloaded, downloaded);
                return;
            }
            catch (InvalidDataException)
            {
                // Fail immediately on HTTPS downgrade, untrusted redirect, or size overflow without retrying.
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
            {
                ct.ThrowIfCancellationRequested();
                lastError = ex;
                if (budget.IsCancellationRequested) break;
            }
        }

        throw new InvalidOperationException(AppLocalization.T("update.downloadInterruptedHint"), lastError);
    }

    private static List<IWebProxy?> BuildProxyAttempts(int? localProxyPort)
    {
        List<IWebProxy?> attempts = [];
        if (localProxyPort is > 0 and <= 65535)
        {
            attempts.Add(new WebProxy($"http://127.0.0.1:{localProxyPort.Value}"));
        }

        attempts.Add(null); // Direct without proxy
        return attempts;
    }

    private static SocketsHttpHandler CreateHttpHandler(IWebProxy? proxy)
    {
        SocketsHttpHandler handler = new()
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            // Redirects are validated hop-by-hop by TrustedGitHubRedirectHandler (HTTPS-only, trusted GitHub hosts).
            AllowAutoRedirect = false,
            SslOptions =
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            }
        };

        if (proxy is not null)
        {
            handler.Proxy = proxy;
            handler.UseProxy = true;
        }
        else
        {
            handler.UseProxy = false;
        }

        return handler;
    }

    /// <summary>
    /// Enforces HTTPS-only, trusted GitHub host allowlists across the initial request and every redirect hop,
    /// explicitly blocking HTTPS->HTTP downgrades and off-domain redirects.
    /// </summary>
    private sealed class TrustedGitHubRedirectHandler(HttpMessageHandler innerHandler, bool allowAssetCdnHosts)
        : DelegatingHandler(innerHandler)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Uri? currentUri = request.RequestUri;
            ValidateHopUri(currentUri);

            HttpRequestMessage currentRequest = request;
            bool ownsCurrentRequest = false;
            try
            {
                for (int hop = 0; hop <= MaxRedirects; hop++)
                {
                    HttpResponseMessage response = await base.SendAsync(currentRequest, cancellationToken).ConfigureAwait(false);
                    if (!IsRedirectStatus(response.StatusCode))
                    {
                        // Also verify final RequestUri if a test stub replaced RequestMessage.
                        if (response.RequestMessage?.RequestUri is { } finalUri)
                        {
                            ValidateHopUri(finalUri);
                        }
                        return response;
                    }

                    Uri? location = response.Headers.Location;
                    response.Dispose();

                    if (location is null || hop == MaxRedirects)
                    {
                        throw new InvalidDataException(AppLocalization.T("update.untrustedUrl"));
                    }

                    Uri nextUri = location.IsAbsoluteUri
                        ? location
                        : new Uri(currentUri!, location);
                    ValidateHopUri(nextUri);

                    HttpRequestMessage nextRequest = CloneRedirectRequest(currentRequest, nextUri, response.StatusCode);
                    if (ownsCurrentRequest)
                    {
                        currentRequest.Dispose();
                    }

                    currentRequest = nextRequest;
                    currentUri = nextUri;
                    ownsCurrentRequest = true;
                }

                throw new InvalidDataException(AppLocalization.T("update.untrustedUrl"));
            }
            finally
            {
                if (ownsCurrentRequest)
                {
                    currentRequest.Dispose();
                }
            }
        }

        private void ValidateHopUri(Uri? uri)
        {
            if (!IsTrustedGitHubUri(uri, allowAssetCdnHosts))
            {
                throw new InvalidDataException(AppLocalization.T("update.untrustedUrl"));
            }
        }

        private static bool IsRedirectStatus(HttpStatusCode status) =>
            status is HttpStatusCode.MovedPermanently
                or HttpStatusCode.Found
                or HttpStatusCode.SeeOther
                or HttpStatusCode.TemporaryRedirect
                or HttpStatusCode.PermanentRedirect;

        private static HttpRequestMessage CloneRedirectRequest(HttpRequestMessage original, Uri nextUri, HttpStatusCode status)
        {
            HttpMethod method = status == HttpStatusCode.SeeOther ? HttpMethod.Get : original.Method;
            HttpRequestMessage clone = new(method, nextUri);
            foreach (KeyValuePair<string, IEnumerable<string>> header in original.Headers)
            {
                if (string.Equals(header.Key, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(original.RequestUri?.Host, nextUri.Host, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
            return clone;
        }
    }

    private static string? ExtractSha256Hex(string? digest)
    {
        if (string.IsNullOrWhiteSpace(digest))
        {
            return null;
        }

        string trimmed = digest.Trim();
        if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["sha256:".Length..].Trim();
        }
        return trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit) ? trimmed : null;
    }

    private static async Task<string> ComputeSha256HexAsync(string path, CancellationToken ct)
    {
        await using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        byte[] hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool IsCurrentProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static string EscapePsSingleQuoted(string value) => value.Replace("'", "''", StringComparison.Ordinal);

    private readonly record struct ParsedSemVer(int Major, int Minor, int Patch, int Revision, bool IsPreRelease, string PreRelease)
        : IComparable<ParsedSemVer>
    {
        public int CompareTo(ParsedSemVer other)
        {
            int c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            c = Patch.CompareTo(other.Patch);
            if (c != 0) return c;
            c = Revision.CompareTo(other.Revision);
            if (c != 0) return c;

            if (IsPreRelease != other.IsPreRelease)
            {
                return IsPreRelease ? -1 : 1;
            }

            return string.Compare(PreRelease, other.PreRelease, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static ParsedSemVer ParseSemVer(string? raw)
    {
        string normalized = NormalizeVersionString(raw);
        string core = normalized;
        string pre = string.Empty;
        int dashIdx = normalized.IndexOf('-');
        if (dashIdx >= 0)
        {
            core = normalized[..dashIdx];
            pre = normalized[(dashIdx + 1)..];
        }

        string[] parts = core.Split('.', StringSplitOptions.RemoveEmptyEntries);
        int major = parts.Length > 0 && int.TryParse(parts[0], out int v0) ? v0 : 0;
        int minor = parts.Length > 1 && int.TryParse(parts[1], out int v1) ? v1 : 0;
        int patch = parts.Length > 2 && int.TryParse(parts[2], out int v2) ? v2 : 0;
        int rev = parts.Length > 3 && int.TryParse(parts[3], out int v3) ? v3 : 0;

        return new ParsedSemVer(major, minor, patch, rev, !string.IsNullOrEmpty(pre), pre);
    }
}
