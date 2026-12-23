using System.IO.Compression;
using System.Security.Cryptography;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed record ZapretStatus(string State, int Preference, int Running, int Conflicts, bool Installed,
    bool Available, bool? VideoReachable, bool? VoiceReachable, int Revision, bool CanRollback, string? PendingAction = null);
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public sealed record ZapretChange(string Action, int Mode = 0, bool ConfirmDirect = false, string? Catalog = null);

internal sealed class ZapretVerificationException(Exception inner) : Exception("Component verification failed.", inner);

internal sealed class ZapretServiceException(string? code, bool installing = false) : Exception("Component command failed.")
{
    internal string State { get; } = code switch
    {
        "BUSY" => "filesBusy",
        "COMPONENT_DENIED" => "writeDenied",
        "COMPONENT_WRITE" => "writeFailed",
        "COMPONENT_CHANGED" => "filesChanged",
        "COMPONENT_RESTORE" => "restoreFailed",
        "COMPONENT_GUARD" => "guard",
        "INVALID_COMMAND" or "UNSUPPORTED_VERSION" => "serviceVersion",
        "UNAUTHORIZED" or "STOPPING" => "serviceFailed",
        "COMPONENT_STOP" => "stopFailed",
        "COMPONENT_MISSING" => "filesChanged",
        "COMPONENT_REQUEST" => "serviceVersion",
        "COMPONENT_FAILED" => "componentFailed",
        _ => installing ? "installFailed" : "failed"
    };
}

internal static class ZapretAccess
{
    internal static int Conflicts(AppConfig config, bool standalone = false)
    {
        static bool Suffix(string name, string suffix) =>
            name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) &&
            (name.Length == suffix.Length || name[name.Length - suffix.Length - 1] == '.');
        static bool Owned(string[] hosts, string domain)
        {
            foreach (var host in hosts)
                if (Suffix(domain, host) || Suffix(host, domain)) return true;
            return false;
        }
        int mask = 0;
        foreach (var t in config.Tunnels.Where(t => t.Enabled && t.RouteMode != TunnelRouteMode.Direct))
        {
            // An idle tunnel owns no traffic. An explicit block still vetoes consent.
            if (standalone && t.RouteMode != TunnelRouteMode.Block) continue;
            foreach (var raw in t.Domains)
            {
                string domain = MihomoConfigGenerator.NormalizeDomain(raw);
                if (domain.Length == 0) continue;
                if (Owned(ZapretBundle.VideoHosts, domain)) mask |= ZapretBundle.Video;
                if (Owned(ZapretBundle.VoiceHosts, domain)) mask |= ZapretBundle.Voice;
                if (mask == 3) return mask;
            }
            if (t.Processes.Concat(t.ProcessPaths.Select(CoreConfigSchema.NormalizeProcessPath))
                    .Select(CoreConfigSchema.NormalizeProcessName)
                    .Any(p => ZapretBundle.VoiceApps.Contains(p, StringComparer.OrdinalIgnoreCase)))
                mask |= ZapretBundle.Voice;
            if (mask == 3) break;
        }
        return mask;
    }

    internal static int EffectiveMode(AppConfig config, int mode, int? conflicts = null)
    {
        if (config.GuardEnabled || config.ZapretPendingAction != null || !ZapretBundle.ValidMode(mode)) return 0;
        int result = mode & ~(conflicts ?? Conflicts(config));
        if ((result & ZapretBundle.Video) == 0) result &= ~ZapretBundle.VideoProfileMask;
        return (result & 3) == 0 ? 0 : result;
    }

    internal static async Task<CoreIpcResponse> SendAsync(CoreCommand command, int mode, int index, byte[]? file,
        CancellationToken ct)
    {
        if (!CoreServiceClient.IsServiceModeAvailable()) throw new InvalidOperationException();
        var request = new CoreIpcRequest(CoreProtocol.Version, command, Component: index, FileBytes: file, ZapretMode: mode);
        if (!ZapretBundle.ValidRequest(request)) throw new InvalidDataException();
        var response = await CoreServiceClient.SendAsync(GuardProtocol.CorePipe, request,
            CoreServiceClient.VerifySystemServicePipe, ct).ConfigureAwait(false);
        if (!response.Ok || command == CoreCommand.ZapretInstall && !response.ZapretInstalled)
            throw new ZapretServiceException(response.ErrorCode, command == CoreCommand.ZapretInstall);
        if ((response.ZapretMode != 0 && (!response.ZapretInstalled || !response.OwnedByCaller ||
                !ZapretBundle.ValidMode(response.ZapretMode))) ||
            command == CoreCommand.ZapretStart && (response.ZapretMode != mode || !response.ZapretInstalled))
            throw new InvalidDataException();
        return response;
    }

    internal static async Task InstallAsync(int? mixedPort, CancellationToken ct)
    {
        // Keep the entire transfer on the client. No partial package reaches the service.
        var handler = CoreHttp.CreateHandler(mixedPort);
        handler.ConnectTimeout = TimeSpan.FromSeconds(6);
        handler.SslOptions.EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 |
            System.Security.Authentication.SslProtocols.Tls13;
        using var client = new HttpClient(handler);
        using var transfer = CancellationTokenSource.CreateLinkedTokenSource(ct);
        transfer.CancelAfter(TimeSpan.FromSeconds(50));
        byte[][] files;
        try { files = await DownloadAsync(client, transfer.Token).ConfigureAwait(false); }
        catch (InvalidDataException ex) { throw new ZapretVerificationException(ex); }
        catch (IOException ex) { throw new HttpRequestException("Component download interrupted.", ex); }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new HttpRequestException("Component download timed out.", ex);
        }

        byte[] payload = new byte[ZapretBundle.PayloadLength];
        int offset = 0;
        foreach (var file in files)
        {
            file.CopyTo(payload, offset);
            offset += file.Length;
        }
        await CommitAsync((command, token) => SendAsync(command, 0, 0,
            command == CoreCommand.ZapretInstall ? payload : null, token), ct).ConfigureAwait(false);
    }

    internal static async Task CommitAsync(Func<CoreCommand, CancellationToken, Task<CoreIpcResponse>> send, CancellationToken ct)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                var response = await send(CoreCommand.ZapretInstall, ct).ConfigureAwait(false);
                if (!response.Ok || !response.ZapretInstalled) throw new ZapretServiceException(response.ErrorCode, installing: true);
                return;
            }
            catch (ZapretServiceException ex) when (attempt == 0 && ex.State == "filesBusy")
            {
                await Task.Delay(400, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is IOException or TimeoutException or OperationCanceledException)
            {
                // A disconnected pipe can lose the acknowledgement after a successful commit.
                var status = await send(CoreCommand.ZapretStatus, ct).ConfigureAwait(false);
                if (status.Ok && status.ZapretInstalled) return;
                if (attempt != 0) throw;
            }
        }
    }

    internal static async Task<byte[][]> DownloadAsync(HttpClient client, CancellationToken ct)
    {
        try
        {
            using var primary = CancellationTokenSource.CreateLinkedTokenSource(ct);
            primary.CancelAfter(TimeSpan.FromSeconds(20));
            using var zip = await FetchAsync(client, ZapretBundle.Archive, ZapretBundle.ArchiveSize, primary.Token)
                .ConfigureAwait(false);
            if (zip.Length != ZapretBundle.ArchiveSize ||
                Convert.ToHexString(SHA256.HashData(zip.GetBuffer().AsSpan(0, (int)zip.Length))) != ZapretBundle.Digest)
                throw new InvalidDataException();
            using var package = new ZipArchive(zip, ZipArchiveMode.Read);
            var files = new byte[ZapretBundle.Files.Length][];
            for (int i = 0; i < files.Length; i++)
            {
                var name = ZapretBundle.Files[i].Name;
                var directory = name.EndsWith(".lua", StringComparison.Ordinal) ? "lua" : "binaries/windows-x86_64";
                var entry = package.GetEntry($"zapret2-v{ZapretBundle.Version}/{directory}/{name}");
                if (entry == null || entry.Length is <= 0 or > ZapretBundle.MaxFile) throw new InvalidDataException();
                await using var contents = entry.Open();
                files[i] = new byte[entry.Length];
                await contents.ReadExactlyAsync(files[i], primary.Token).ConfigureAwait(false);
                if (!ZapretBundle.Matches(i, files[i])) throw new InvalidDataException();
            }
            return files;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or IOException or InvalidDataException or OperationCanceledException)
        {
            // Release assets and raw files use different GitHub hosts. Both sources
            // must match the exact same six hashes compiled into the service.
            return await DownloadFilesAsync(client, ct).ConfigureAwait(false);
        }
    }

    internal static async Task<byte[][]> DownloadFilesAsync(HttpClient client, CancellationToken ct)
    {
        const string bundle = "zapret-win-bundle/12ca9245f2bac518ad412268e1387698f12e89d5/zapret-winws";
        var files = new byte[ZapretBundle.Files.Length][];
        for (int i = 0; i < files.Length; i++)
        {
            var name = ZapretBundle.Files[i].Name;
            var folder = name.EndsWith(".lua", StringComparison.Ordinal) ? $"zapret2/v{ZapretBundle.Version}/lua" : bundle;
            string url = $"https://raw.githubusercontent.com/bol-van/{folder}/{name}";
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    using var file = await FetchAsync(client, url, ZapretBundle.MaxFile, ct).ConfigureAwait(false);
                    files[i] = file.ToArray();
                    if (!ZapretBundle.Matches(i, files[i])) throw new InvalidDataException();
                    break;
                }
                catch (Exception ex) when (attempt == 0 && !ct.IsCancellationRequested &&
                    ex is IOException or HttpRequestException)
                {
                    await Task.Delay(350, ct).ConfigureAwait(false);
                }
            }
        }
        return files;
    }

    private static bool TrustedDownload(Uri? uri) => uri is
        { Scheme: "https", IsDefaultPort: true, UserInfo.Length: 0,
          Host: "github.com" or "release-assets.githubusercontent.com" or "objects.githubusercontent.com"
              or "github-releases.githubusercontent.com" or "raw.githubusercontent.com" };

    internal static async Task<MemoryStream> FetchAsync(HttpClient client, string url, int maxBytes, CancellationToken ct)
    {
        var uri = new Uri(url);
        for (int hop = 0; hop <= 4 && TrustedDownload(uri); hop++)
        {
            using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!TrustedDownload(response.RequestMessage?.RequestUri)) throw new InvalidDataException();
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                if (response.Headers.Location is not { } target || !Uri.TryCreate(uri, target, out var next))
                    throw new InvalidDataException();
                uri = next;
                continue;
            }

            response.EnsureSuccessStatusCode();
            return await ReadLimitedAsync(response, maxBytes, ct).ConfigureAwait(false);
        }
        throw new InvalidDataException();
    }

    private static async Task<MemoryStream> ReadLimitedAsync(HttpResponseMessage response, int maxBytes, CancellationToken ct)
    {
        var headers = response.Content.Headers;
        // ContentLength may synthesize a length from buffered content after dropping a malformed header.
        if (headers.NonValidated.TryGetValues("Content-Length", out var raw) &&
            (raw.Count != 1 || !long.TryParse(raw.First(), System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var length) || length > maxBytes))
            throw new InvalidDataException();
        var declared = headers.ContentLength;
        if (declared.HasValue && (declared < 0 || declared > maxBytes)) throw new InvalidDataException();
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var result = new MemoryStream((int)(declared ?? 0));
        var buffer = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            if (result.Length + n > maxBytes) throw new InvalidDataException();
            result.Write(buffer, 0, n);
        }
        if (declared.HasValue && declared != result.Length) throw new InvalidDataException();
        result.Position = 0;
        return result;
    }

    internal static async Task<(bool? Video, bool? Voice)> TestAsync(int mode, int? mixedPort, CancellationToken ct)
    {
        // A direct probe is only intentional in standalone mode. With an
        // active core a prior user or provider block takes precedence.
        var handler = CoreHttp.CreateHandler(mixedPort, useSystemProxy: false);
        handler.ConnectTimeout = TimeSpan.FromSeconds(3);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        return await CheckSitesAsync(mode, http, ct).ConfigureAwait(false);
    }

    internal static async Task<(bool? Video, bool? Voice)> CheckSitesAsync(int mode, HttpClient http, CancellationToken ct)
    {
        async Task<bool?> Check(int bit, string url, int status, CancellationToken token)
        {
            if ((mode & bit) == 0) return null;
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, url);
                if (bit == ZapretBundle.Video && status == 204) request.Version = System.Net.HttpVersion.Version20;
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
                return (int)response.StatusCode == status && (status != 200 || bit != ZapretBundle.Video ||
                    response.Content.Headers.ContentType?.MediaType?.StartsWith("image/", StringComparison.OrdinalIgnoreCase) == true);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or TaskCanceledException)
            { return false; }
        }
        async Task<bool?> CheckVideo()
        {
            if ((mode & ZapretBundle.Video) == 0) return null;
            // Each profile gets one shared budget, including the HTTP/1.1 fallback.
            using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ct);
            attempt.CancelAfter(TimeSpan.FromSeconds(5));
            var primary = await Check(ZapretBundle.Video, "https://www.youtube.com/generate_204", 204, attempt.Token).ConfigureAwait(false);
            if (attempt.IsCancellationRequested) { ct.ThrowIfCancellationRequested(); return false; }
            if (primary != false) return primary;
            // A filtered health endpoint alone must not undo a working selection.
            return await Check(ZapretBundle.Video, "https://www.youtube.com/favicon.ico", 200, attempt.Token).ConfigureAwait(false);
        }
        // Desktop startup checks for updates before opening the gateway.
        // Use the public Windows manifest without any installation identifier.
        var result = await Task.WhenAll(
            CheckVideo(),
            Check(ZapretBundle.Voice, "https://discord.com/api/v10/gateway", 200, ct),
            Check(ZapretBundle.Voice, "https://updates.discord.com/distributions/app/manifests/latest?channel=stable&platform=win&arch=x64", 200, ct)
        ).ConfigureAwait(false);
        return (result[0], result[1] & result[2]);
    }
}
