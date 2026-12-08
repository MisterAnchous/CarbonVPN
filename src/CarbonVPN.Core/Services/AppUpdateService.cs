using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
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
    string HelperCmdPath,
    string WorkingDirectory,
    bool RequiresElevation);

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
        string installMode = DetectInstallMode(appBaseDir);
        string json = await FetchStringWithFallbackAsync(LatestReleaseApiUrl, currentVersion, localProxyPort, ct)
            .ConfigureAwait(false);
        return ParseReleaseJson(json, currentVersion, installMode);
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

        string safeVersion = SanitizePathSegment(update.LatestVersion ?? "latest");
        string safeAssetName = Path.GetFileName(update.AssetName);
        if (string.IsNullOrWhiteSpace(safeAssetName))
        {
            throw new InvalidOperationException("Некорректное имя файла обновления.");
        }

        string workDir = Path.Combine(Path.GetTempPath(), "CarbonVPN-Updates", $"{safeVersion}-{Guid.NewGuid():N}"[..Math.Min(32, safeVersion.Length + 9)]);
        Directory.CreateDirectory(workDir);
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

        if (!string.IsNullOrWhiteSpace(update.ExpectedSha256))
        {
            string actualHash = await ComputeSha256HexAsync(downloadedPath, ct).ConfigureAwait(false);
            if (!string.Equals(actualHash, update.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Контрольная сумма SHA-256 загруженного файла не совпадает с релизом GitHub.");
            }
        }

        string installDir = Path.GetFullPath(appBaseDir).TrimEnd('\\', '/');
        bool isInstaller = string.Equals(update.AssetKind, "installer", StringComparison.OrdinalIgnoreCase) ||
                           safeAssetName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase);

        string helperPs1Path = Path.Combine(workDir, "apply-update.ps1");
        string helperCmdPath = Path.Combine(workDir, "apply-update.cmd");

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

        string cmd = BuildHelperCmdWrapper(helperPs1Path);
        await File.WriteAllTextAsync(helperCmdPath, cmd, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), ct)
            .ConfigureAwait(false);

        bool requiresElevation = isInstaller || !CanWriteToDirectory(installDir);
        return new PreparedAppUpdate(
            Version: update.LatestVersion ?? safeVersion,
            AssetKind: isInstaller ? "installer" : "portable",
            HelperCmdPath: helperCmdPath,
            WorkingDirectory: workDir,
            RequiresElevation: requiresElevation);
    }

    public static void LaunchPreparedUpdate(PreparedAppUpdate prepared)
    {
        ArgumentNullException.ThrowIfNull(prepared);
        if (!File.Exists(prepared.HelperCmdPath))
        {
            throw new FileNotFoundException("Скрипт применения обновления не найден.", prepared.HelperCmdPath);
        }

        bool needsRunAs = prepared.RequiresElevation && !IsCurrentProcessElevated();
        ProcessStartInfo psi = new("cmd.exe", $"/c \"\"{prepared.HelperCmdPath}\"\"")
        {
            UseShellExecute = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = prepared.WorkingDirectory,
            Verb = needsRunAs ? "runas" : string.Empty
        };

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
            $logPath = Join-Path $env:TEMP 'CarbonVPN-SelfUpdate.log'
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
                $args = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CLOSEAPPLICATIONS', '/SP-', "/DIR=$installDir")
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
            $logPath = Join-Path $env:TEMP 'CarbonVPN-SelfUpdate.log'
            $sourceDir = '{{escSource}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $parentPid = {{parentPid}}
            $exePath = Join-Path $installDir 'CarbonVPN.exe'
            $corePath = Join-Path $installDir 'runtime\mihomo.exe'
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
                & robocopy.exe $sourceDir $installDir /MIR /R:3 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview /XF config.json subscription.dat subscription.txt |
                    ForEach-Object { if ($_ -and $_.Trim().Length -gt 0) { Write-Log $_ } }
                if ($LASTEXITCODE -ge 8) {
                    throw "Robocopy failed with code $LASTEXITCODE"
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
                Start-Sleep -Seconds 2
                try { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue } catch {}
            }
            """;
    }

    private static string BuildHelperCmdWrapper(string helperPs1Path) =>
        $"""
        @echo off
        setlocal
        chcp 65001 >nul
        "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{helperPs1Path}"
        set "RC=%ERRORLEVEL%"
        (goto) 2>nul & del /f /q "%~f0"
        exit /b %RC%
        """;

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

    private static async Task<string> FetchStringWithFallbackAsync(
        string url,
        string currentVersion,
        int? localProxyPort,
        CancellationToken ct)
    {
        List<IWebProxy?> proxies = BuildProxyAttempts(localProxyPort);
        Exception? lastEx = null;

        foreach (IWebProxy? proxy in proxies)
        {
            try
            {
                using SocketsHttpHandler handler = CreateHttpHandler(proxy);
                using HttpClient client = new(handler) { Timeout = TimeSpan.FromSeconds(15) };
                using HttpRequestMessage req = new(HttpMethod.Get, url);
                req.Headers.UserAgent.Clear();
                req.Headers.TryAddWithoutValidation("User-Agent", $"CarbonVPN/{NormalizeVersionString(currentVersion)}");
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
                req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");

                using HttpResponseMessage resp = await client.SendAsync(req, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    throw new HttpRequestException(
                        $"GitHub API вернул HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).",
                        null,
                        resp.StatusCode);
                }

                return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }
        }

        throw new InvalidOperationException(
            $"Не удалось проверить обновления на GitHub: {lastEx?.Message}",
            lastEx);
    }

    private static async Task DownloadFileWithFallbackAsync(
        string url,
        string destinationPath,
        string currentVersion,
        long expectedSize,
        int? localProxyPort,
        Action<int, long, long>? onProgress,
        CancellationToken ct)
    {
        List<IWebProxy?> proxies = BuildProxyAttempts(localProxyPort);
        Exception? lastEx = null;

        foreach (IWebProxy? proxy in proxies)
        {
            try
            {
                using SocketsHttpHandler handler = CreateHttpHandler(proxy);
                using HttpClient client = new(handler) { Timeout = TimeSpan.FromMinutes(5) };
                using HttpRequestMessage req = new(HttpMethod.Get, url);
                req.Headers.UserAgent.Clear();
                req.Headers.TryAddWithoutValidation("User-Agent", $"CarbonVPN/{NormalizeVersionString(currentVersion)}");

                using HttpResponseMessage resp = await client
                    .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct)
                    .ConfigureAwait(false);
                resp.EnsureSuccessStatusCode();

                long totalBytes = resp.Content.Headers.ContentLength ?? expectedSize;
                long downloaded = 0;
                int lastReportedPct = -1;
                DateTimeOffset lastReportAt = DateTimeOffset.MinValue;

                await using Stream netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using FileStream fileStream = new(
                    destinationPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: 81920,
                    useAsync: true);

                byte[] buffer = new byte[81920];
                int read;
                while ((read = await netStream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
                {
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), ct).ConfigureAwait(false);
                    downloaded += read;

                    int pct = totalBytes > 0
                        ? (int)Math.Clamp(downloaded * 100L / totalBytes, 0, 100)
                        : 0;
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    if (pct != lastReportedPct && (pct == 100 || now - lastReportAt >= TimeSpan.FromMilliseconds(180)))
                    {
                        lastReportedPct = pct;
                        lastReportAt = now;
                        onProgress?.Invoke(pct, downloaded, totalBytes);
                    }
                }

                await fileStream.FlushAsync(ct).ConfigureAwait(false);
                onProgress?.Invoke(100, downloaded, totalBytes > 0 ? totalBytes : downloaded);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                try { if (File.Exists(destinationPath)) File.Delete(destinationPath); } catch { }
            }
        }

        throw new InvalidOperationException(
            $"Не удалось скачать обновление с GitHub: {lastEx?.Message}",
            lastEx);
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
            string hex = trimmed["sha256:".Length..].Trim();
            return hex.Length == 64 ? hex : null;
        }

        return trimmed.Length == 64 ? trimmed : null;
    }

    private static async Task<string> ComputeSha256HexAsync(string path, CancellationToken ct)
    {
        await using FileStream fs = new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        byte[] hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static bool CanWriteToDirectory(string dir)
    {
        try
        {
            string probe = Path.Combine(dir, $".carbonvpn-write-probe-{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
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

    private static string SanitizePathSegment(string value)
    {
        StringBuilder sb = new(value.Length);
        foreach (char c in value)
        {
            if (char.IsLetterOrDigit(c) || c is '.' or '-' or '_')
            {
                sb.Append(c);
            }
        }

        return sb.Length > 0 ? sb.ToString() : "update";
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
