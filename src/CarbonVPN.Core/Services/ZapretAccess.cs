using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed record ZapretStatus(string State, int Preference, int Running, int Conflicts, bool Installed,
    bool Available, bool? VideoReachable, bool? VoiceReachable, int Revision, bool CanRollback);
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public sealed record ZapretChange(string Action, int Mode = 0, bool ConfirmDirect = false, string? Catalog = null);

internal static class ZapretAccess
{
    internal static int Conflicts(AppConfig config)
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
            foreach (var raw in t.Domains)
            {
                string domain = MihomoConfigGenerator.NormalizeDomain(raw);
                if (domain.Length == 0) continue;
                if (Owned(ZapretBundle.VideoHosts, domain)) mask |= ZapretBundle.Video;
                if (Owned(ZapretBundle.VoiceHosts, domain)) mask |= ZapretBundle.Voice;
                if (mask == 3) return mask;
            }
            if (t.Processes.Concat(t.ProcessPaths.Select(p => Path.GetFileName(p)))
                    .Any(p => ZapretBundle.VoiceApps.Contains(p, StringComparer.OrdinalIgnoreCase)))
                mask |= ZapretBundle.Voice;
            if (mask == 3) break;
        }
        return mask;
    }

    internal static int EffectiveMode(AppConfig config, int mode, int? conflicts = null)
    {
        if (config.GuardEnabled || !ZapretBundle.ValidMode(mode)) return 0;
        int result = mode & ~(conflicts ?? Conflicts(config));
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
        if (!response.Ok ||
            (response.ZapretMode != 0 && (!response.OwnedByCaller || !ZapretBundle.ValidMode(response.ZapretMode))) ||
            command == CoreCommand.ZapretStart && (response.ZapretMode != mode || !response.ZapretInstalled))
            throw new InvalidDataException();
        return response;
    }

    internal static async Task InstallAsync(CancellationToken ct)
    {
        // Download only after the user requests installation. The service never
        // reads a user path or downloads content as LocalSystem.
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(6), MaxAutomaticRedirections = 4
        }) { Timeout = TimeSpan.FromSeconds(30) };
        string path = Path.Combine(Path.GetTempPath(), "CarbonVPN-zapret-" + Guid.NewGuid().ToString("N") + ".zip");
        await using var zip = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 81920,
            FileOptions.DeleteOnClose | FileOptions.Asynchronous);
        using var response = await client.GetAsync(ZapretBundle.Archive, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        if (response.RequestMessage?.RequestUri?.Scheme != "https" ||
            response.Content.Headers.ContentLength is long length && length != ZapretBundle.ArchiveSize)
            throw new InvalidDataException();
        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            if (zip.Length + n > ZapretBundle.ArchiveSize) throw new InvalidDataException();
            await zip.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
        }
        zip.Position = 0;
        if (zip.Length != ZapretBundle.ArchiveSize ||
            Convert.ToHexString(await SHA256.HashDataAsync(zip, ct).ConfigureAwait(false)) != ZapretBundle.Digest)
            throw new InvalidDataException();
        zip.Position = 0;
        using var package = new ZipArchive(zip, ZipArchiveMode.Read);
        for (int i = 0; i < ZapretBundle.Files.Length; ++i)
        {
            var name = ZapretBundle.Files[i].Name;
            bool lua = name.EndsWith(".lua", StringComparison.Ordinal);
            var entry = package.GetEntry($"zapret2-v{ZapretBundle.Version}/" +
                (lua ? "lua/" : "binaries/windows-x86_64/") + name);
            if (entry == null || entry.Length is <= 0 or > ZapretBundle.MaxFile) throw new InvalidDataException();
            await using var contents = entry.Open();
            byte[] data = new byte[entry.Length];
            await contents.ReadExactlyAsync(data, ct).ConfigureAwait(false);
            if (lua) data = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(data).Replace("\r\n", "\n"));
            await SendAsync(CoreCommand.ZapretFile, 0, i, data, ct).ConfigureAwait(false);
        }
        if (!(await SendAsync(CoreCommand.ZapretStatus, 0, 0, null, ct).ConfigureAwait(false)).ZapretInstalled)
            throw new InvalidDataException();
    }

    internal static async Task<(bool? Video, bool? Voice)> TestAsync(int mode, CancellationToken ct)
    {
        using var http = new HttpClient(new SocketsHttpHandler
        {
            UseCookies = false, UseProxy = false, AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(3)
        }) { Timeout = TimeSpan.FromSeconds(5) };
        async Task<bool?> Check(int bit, string url, int status)
        {
            if ((mode & bit) == 0) return null;
            try
            {
                using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                return (int)response.StatusCode == status;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is HttpRequestException or TaskCanceledException)
            { return false; }
        }
        var result = await Task.WhenAll(Check(1, "https://www.youtube.com/generate_204", 204),
            Check(2, "https://discord.com/api/v10/gateway", 200)).ConfigureAwait(false);
        return (result[0], result[1]);
    }
}
