using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed record GitHubReleaseAsset(
    string Name,
    string DownloadUrl,
    long Size,
    string? Digest);

public sealed record PreparedAppUpdate(
    string Version,
    string AssetKind,
    string HelperScriptPath,
    string WorkingDirectory);

/// <summary>
/// On-demand (user-initiated) self-updater backed by GitHub Releases.
/// Never checks, downloads, or installs updates automatically in the background.
/// Supports both Inno Setup installations and portable/dist deployments.
/// </summary>
public sealed class AppUpdateService
{
    public const string RepositoryOwner = "MisterAnchous";
    public const string RepositoryName = "CarbonVPN";
    public const string LatestReleaseApiUrl =
        $"https://api.github.com/repos/{RepositoryOwner}/{RepositoryName}/releases/latest";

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

        return "1.0.0";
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
            ?? assets.FirstOrDefault(a => a.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase));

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
            throw new InvalidOperationException("Релиз на GitHub не содержит корректного номера версии.");
        }

        string? releaseUrl = root.TryGetProperty("html_url", out JsonElement urlEl) && urlEl.ValueKind == JsonValueKind.String
            ? urlEl.GetString()
            : null;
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

                if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(dlUrl))
                {
                    assets.Add(new GitHubReleaseAsset(name, dlUrl, size, digest));
                }
            }
        }

        GitHubReleaseAsset? selected = SelectBestAsset(assets, installMode);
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
            ReleaseUrl = releaseUrl,
            ReleaseNotes = releaseNotes,
            PublishedAt = publishedAt,
            CheckedAt = checkedAtUtc ?? DateTimeOffset.UtcNow,
            Error = isNewer && selected is null
                ? $"Найдена версия v{latestVersion}, но в релизе нет совместимого файла для Windows x64."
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
            using var client = CreateClient(proxy, currentVersion);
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
                        currentVersion, mode);
                    if (info.Error == null && (!info.UpdateAvailable || info.ExpectedSha256 != null)) return info;
                }
                catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or JsonException or InvalidOperationException)
                {
                    ct.ThrowIfCancellationRequested();
                    lastError = ex;
                }
            }

            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(12));
                return await CheckReleasePageAsync(client, currentVersion, mode, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidDataException)
            {
                ct.ThrowIfCancellationRequested();
                lastError = ex;
            }
        }
        throw new InvalidOperationException("Не удалось проверить версию. Повторите попытку позже или откройте релизы на GitHub.", lastError);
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
            throw new InvalidOperationException("Нет доступного обновления для установки.");
        }

        if (ExtractSha256Hex(update.ExpectedSha256) is null)
        {
            throw new InvalidOperationException("В релизе отсутствует корректная контрольная сумма SHA-256.");
        }
        if (!IsCurrentProcessElevated())
        {
            throw new InvalidOperationException("Для защищённой установки обновления откройте CarbonVPN от имени администратора.");
        }
        string safeVersion = update.LatestVersion ?? "latest";
        string safeAssetName = Path.GetFileName(update.AssetName);
        if (string.IsNullOrWhiteSpace(safeAssetName))
        {
            throw new InvalidOperationException("Некорректное имя файла обновления.");
        }

        // A fresh directory directly under Program Files has a trusted parent.
        string workDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            $"CarbonVPN-update-{Guid.NewGuid():N}");
        var security = new DirectorySecurity();
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.SetOwner(admins);
        security.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { admins, new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }
        new DirectoryInfo(workDir).Create(security);
        try
        {
            string downloadedPath = Path.Combine(workDir, safeAssetName);

            await DownloadFileWithFallbackAsync(
                update.DownloadUrl,
                downloadedPath,
                update.CurrentVersion,
                update.TotalBytes,
                localProxyPort,
                onProgress,
                ct).ConfigureAwait(false);

            FileInfo downloadedInfo = new(downloadedPath);
            if (!downloadedInfo.Exists || downloadedInfo.Length < 1024 * 1024)
            {
                throw new InvalidOperationException("Загруженный файл обновления повреждён или имеет слишком малый размер.");
            }

            if (update.TotalBytes > 0 && downloadedInfo.Length != update.TotalBytes)
            {
                throw new InvalidOperationException(
                    $"Размер загруженного файла ({downloadedInfo.Length} Б) не совпадает с ожидаемым ({update.TotalBytes} Б).");
            }

            string actualHash = await ComputeSha256HexAsync(downloadedPath, ct).ConfigureAwait(false);
            if (!string.Equals(actualHash, ExtractSha256Hex(update.ExpectedSha256), StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Контрольная сумма SHA-256 загруженного файла не совпадает с релизом GitHub.");
            }

            string installDir = Path.GetFullPath(appBaseDir).TrimEnd('\\', '/');
            bool isInstaller = string.Equals(update.AssetKind, "installer", StringComparison.OrdinalIgnoreCase) ||
                               safeAssetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

            string helperPs1Path = Path.Combine(workDir, "apply-update.ps1");

            if (isInstaller)
            {
                string ps1 = BuildInstallerHelperScript(
                    installerPath: downloadedPath,
                    installDir: installDir,
                    parentPid: currentPid,
                    relaunchWithStartOnLaunch: coreWasRunning,
                    workDir: workDir);
                await File.WriteAllTextAsync(helperPs1Path, ps1, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct)
                    .ConfigureAwait(false);
            }
            else
            {
                string extractDir = Path.Combine(workDir, "extracted");
                Directory.CreateDirectory(extractDir);
                ZipFile.ExtractToDirectory(downloadedPath, extractDir, overwriteFiles: true);
                string payloadDir = ResolveExtractedPayloadDir(extractDir);

                foreach (string req in RequiredPortableFiles)
                {
                    if (!File.Exists(Path.Combine(payloadDir, req)))
                    {
                        throw new InvalidOperationException($"В архиве обновления отсутствует обязательный файл: {req}");
                    }
                }

                string ps1 = BuildPortableHelperScript(
                    sourceDir: payloadDir,
                    installDir: installDir,
                    parentPid: currentPid,
                    relaunchWithStartOnLaunch: coreWasRunning,
                    workDir: workDir);
                await File.WriteAllTextAsync(helperPs1Path, ps1, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true), ct)
                    .ConfigureAwait(false);
            }

            return new PreparedAppUpdate(safeVersion, isInstaller ? "installer" : "portable", helperPs1Path, workDir);
        }
        catch
        {
            Directory.Delete(workDir, recursive: true);
            throw;
        }
    }

    public static void LaunchPreparedUpdate(PreparedAppUpdate prepared)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        var powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var psi = new ProcessStartInfo(powershell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = prepared.WorkingDirectory
        };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", prepared.HelperScriptPath })
        {
            psi.ArgumentList.Add(arg);
        }
        Process? proc = Process.Start(psi);
        if (proc is null)
        {
            throw new InvalidOperationException("Не удалось запустить процесс установки обновления.");
        }
    }

    internal static string BuildInstallerHelperScript(
        string installerPath,
        string installDir,
        int parentPid,
        bool relaunchWithStartOnLaunch,
        string workDir)
    {
        string escInstaller = EscapePsSingleQuoted(installerPath);
        string escInstallDir = EscapePsSingleQuoted(installDir);
        string escWorkDir = EscapePsSingleQuoted(workDir);
        string launchArgs = relaunchWithStartOnLaunch ? "'--start-on-launch'" : "@()";

        return $$"""
            $ErrorActionPreference = 'Stop'
            $logPath = Join-Path '{{escWorkDir}}' 'CarbonVPN-SelfUpdate.log'
            $installerPath = '{{escInstaller}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $parentPid = {{parentPid}}

            function Write-Log([string]$msg) {
                $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
                Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
            }

            try {
                Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
                Write-Log "Self-update (installer) started. Waiting for PID $parentPid..."

                $deadline = (Get-Date).AddSeconds(20)
                while ((Get-Date) -lt $deadline) {
                    $p = Get-Process -Id $parentPid -ErrorAction SilentlyContinue
                    if (-not $p) { break }
                    Start-Sleep -Milliseconds 250
                }

                Start-Sleep -Milliseconds 600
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
                    if ($relaunchArgs.Count -gt 0) {
                        Start-Process -FilePath $exePath -ArgumentList $relaunchArgs -WorkingDirectory $installDir
                    } else {
                        Start-Process -FilePath $exePath -WorkingDirectory $installDir
                    }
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
        string workDir)
    {
        string escSource = EscapePsSingleQuoted(sourceDir);
        string escInstallDir = EscapePsSingleQuoted(installDir);
        string escWorkDir = EscapePsSingleQuoted(workDir);
        string launchArgs = relaunchWithStartOnLaunch ? "'--start-on-launch'" : "@()";

        return $$"""
            $ErrorActionPreference = 'Stop'
            $logPath = Join-Path '{{escWorkDir}}' 'CarbonVPN-SelfUpdate.log'
            $sourceDir = '{{escSource}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $parentPid = {{parentPid}}
            $exePath = Join-Path $installDir 'CarbonVPN.exe'
            $corePath = Join-Path $installDir 'runtime\mihomo.exe'
            $guardPath = Join-Path $installDir 'guard\CarbonVPN.Guard.exe'
            $resumeGuard = $false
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

            try {
                Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
                Write-Log "Self-update (portable) started. Waiting for PID $parentPid..."

                $deadline = (Get-Date).AddSeconds(20)
                while ((Get-Date) -lt $deadline) {
                    $p = Get-Process -Id $parentPid -ErrorAction SilentlyContinue
                    if (-not $p) { break }
                    Start-Sleep -Milliseconds 250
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
                    $requiredFiles += 'guard\CarbonVPN.Guard.exe', 'guard\CarbonVPN.Guard.dll'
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

                Write-Log "Mirroring files from $sourceDir to $installDir"
                & "$env:SystemRoot\System32\robocopy.exe" $sourceDir $installDir /MIR /R:3 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview /XF config.json subscription.dat subscription.txt |
                    ForEach-Object { if ($_ -and $_.Trim().Length -gt 0) { Write-Log $_ } }
                if ($LASTEXITCODE -ge 8) {
                    throw "Robocopy failed with code $LASTEXITCODE"
                }

                if ($resumeGuard) {
                    Invoke-GuardMaintenance '--resume'
                    $resumeGuard = $false
                }
                Write-Log "Relaunching $exePath"
                $relaunchArgs = {{launchArgs}}
                if ($relaunchArgs.Count -gt 0) {
                    Start-Process -FilePath $exePath -ArgumentList $relaunchArgs -WorkingDirectory $installDir
                } else {
                    Start-Process -FilePath $exePath -WorkingDirectory $installDir
                }
                Write-Log 'Self-update (portable) completed.'
            }
            catch {
                Write-Log "[ERROR] $($_.Exception.Message)"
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

    private const string Releases = $"https://github.com/{RepositoryOwner}/{RepositoryName}/releases";
    private readonly Func<IWebProxy?, HttpMessageHandler> _handlerFactory;

    public AppUpdateService() : this(CreateHttpHandler) { }
    internal AppUpdateService(Func<IWebProxy?, HttpMessageHandler> handlerFactory) => _handlerFactory = handlerFactory;

    private HttpClient CreateClient(IWebProxy? proxy, string version)
    {
        var client = new HttpClient(_handlerFactory(proxy)) { Timeout = Timeout.InfiniteTimeSpan };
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
            throw new InvalidDataException("Не удалось определить версию релиза GitHub.");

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
            throw new InvalidDataException("Неожиданный адрес списка файлов GitHub.");
        string html = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        string name = mode == "installer" ? $"CarbonVPN-Setup-{version}-win-x64.exe" : $"CarbonVPN-{tag}-win-x64.zip";
        var download = new Uri($"{Releases}/download/{tag}/{name}");
        // Associate the digest with its exact asset, never with the first hash in the HTML.
        var hashes = Regex.Matches(html, """<clipboard-copy\s[^>]*>""", RegexOptions.NonBacktracking)
            .Select(m => m.Value)
            .Where(el => el.Contains($" aria-label=\"Copy to clipboard digest for {name}\"", StringComparison.Ordinal))
            .Select(el => Regex.Match(el, "\\svalue=\"sha256:([a-fA-F0-9]{64})\"").Groups[1].Value)
            .ToArray();
        if (!html.Contains($"href=\"{download.AbsolutePath}\"", StringComparison.Ordinal) ||
            hashes.Length != 1 || hashes[0].Length != 64)
            throw new InvalidDataException("Не удалось подтвердить файл релиза GitHub.");

        result.AssetKind = mode;
        result.AssetName = name;
        result.DownloadUrl = download.AbsoluteUri;
        result.ExpectedSha256 = hashes[0];
        return result;
    }

    internal async Task DownloadFileWithFallbackAsync(
        string url, string destinationPath, string currentVersion, long expectedSize,
        int? localProxyPort, Action<int, long, long>? onProgress, CancellationToken ct)
    {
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
                using var client = CreateClient(proxies[attempt % proxies.Count], currentVersion);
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
                        throw new HttpRequestException("Некорректный диапазон загрузки.");
                    total = range.Length.Value;
                }
                else if (response.StatusCode == HttpStatusCode.OK)
                {
                    offset = 0; // A server ignoring Range sent the entire file.
                    if (total <= 0) total = headers.ContentLength ?? 0;
                }
                else throw new HttpRequestException("Нет файла обновления.");

                if (total > 0 && headers.ContentLength is long length && length != total - offset)
                    throw new HttpRequestException("Размер ответа не совпал с размером релиза.");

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
                    if (total > 0 && downloaded > total) throw new InvalidDataException("Файл больше заявленного размера.");
                    await output.WriteAsync(buffer.AsMemory(0, count), budget.Token).ConfigureAwait(false);
                    if (Environment.TickCount64 - lastReport >= 250 && downloaded != total)
                    {
                        lastReport = Environment.TickCount64;
                        onProgress?.Invoke(total > 0 ? (int)(downloaded * 100 / total) : 0, downloaded, total);
                    }
                }
                if (downloaded == 0 || (total > 0 && downloaded != total))
                    throw new HttpRequestException("Загрузка прервалась.");
                await output.FlushAsync(budget.Token).ConfigureAwait(false);
                onProgress?.Invoke(100, downloaded, downloaded);
                return;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or OperationCanceledException)
            {
                ct.ThrowIfCancellationRequested();
                lastError = ex;
                if (budget.IsCancellationRequested) break;
            }
        }

        throw new InvalidOperationException("Загрузка прервалась. Повторите попытку или скачайте обновление со страницы релиза.", lastError);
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
            AllowAutoRedirect = true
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
