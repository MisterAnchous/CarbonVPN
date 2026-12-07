using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Core.Services;

public sealed record SubscriptionLoadResult(
    List<ServerNode> Nodes,
    SubscriptionMeta Meta);

/// <summary>
/// Loads cached Mihomo subscription YAML, refreshes remotely with Mihomo User-Agent,
/// parses userinfo/title metadata, and preserves exact scalar types during YAML parsing.
/// </summary>
public sealed partial class SubscriptionService
{
    private static readonly HashSet<string> ForceStringKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "name", "type", "server", "uuid", "password", "short-id", "public-key",
        "sni", "servername", "host", "path", "serviceName", "flow", "network",
        "cipher", "obfs", "obfs-password", "fingerprint", "client-fingerprint",
        "up", "down", "private-key", "peer-public-key", "pre-shared-key",
        "username", "token", "packet-encoding", "encryption", "mode", "id"
    };

    [GeneratedRegex(@"filename\*?=(?:UTF-8'')?""?([^"";\r\n]+)""?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContentDispositionFilenameRegex();

    private readonly string _baseDataDir;
    private readonly string _cachePath;
    private readonly string? _seedYamlPath;

    public SubscriptionService(string? baseDataDir = null, string? seedYamlPath = null)
    {
        _baseDataDir = string.IsNullOrWhiteSpace(baseDataDir)
            ? ConfigStore.ResolveDefaultDataDirectory()
            : baseDataDir;
        _cachePath = Path.Combine(_baseDataDir, "subscription_cache.yaml");
        _seedYamlPath = string.IsNullOrWhiteSpace(seedYamlPath) ? null : seedYamlPath;
    }

    public string CachePath => _cachePath;

    public SubscriptionLoadResult LoadCached(SubscriptionMeta? existingMeta = null, string? subscriptionUrl = null)
    {
        SubscriptionMeta meta = CloneMeta(existingMeta, subscriptionUrl);

        if (!File.Exists(_cachePath) &&
            !string.IsNullOrWhiteSpace(_seedYamlPath) &&
            File.Exists(_seedYamlPath))
        {
            try
            {
                string seedYaml = File.ReadAllText(_seedYamlPath, Encoding.UTF8);
                (List<ServerNode> seedNodes, string? yamlTitle, string? yamlAnnounce) = ParseSubscriptionYaml(seedYaml);
                if (seedNodes.Count > 0)
                {
                    SaveCacheAtomic(seedYaml);
                    meta.NodeCount = seedNodes.Count;
                    meta.UpdatedAt ??= File.GetLastWriteTimeUtc(_seedYamlPath);
                    if (!string.IsNullOrWhiteSpace(yamlTitle))
                    {
                        meta.Title = yamlTitle;
                    }

                    if (!string.IsNullOrWhiteSpace(yamlAnnounce))
                    {
                        meta.AnnounceText = yamlAnnounce;
                    }

                    meta.LastError = null;
                    return new SubscriptionLoadResult(seedNodes, meta);
                }
            }
            catch
            {
                // Ignore invalid external seed; cache stays clean.
            }
        }

        if (!File.Exists(_cachePath))
        {
            meta.NodeCount = 0;
            return new SubscriptionLoadResult([], meta);
        }

        string yaml = File.ReadAllText(_cachePath, Encoding.UTF8);
        (List<ServerNode> nodes, string? title, string? announce) = ParseSubscriptionYaml(yaml);
        meta.NodeCount = nodes.Count;
        meta.UpdatedAt ??= File.GetLastWriteTimeUtc(_cachePath);
        if (string.IsNullOrWhiteSpace(meta.Title) && !string.IsNullOrWhiteSpace(title))
        {
            meta.Title = title;
        }

        if (string.IsNullOrWhiteSpace(meta.AnnounceText) && !string.IsNullOrWhiteSpace(announce))
        {
            meta.AnnounceText = announce;
        }

        meta.LastError = null;
        return new SubscriptionLoadResult(nodes, meta);
    }

    public async Task<SubscriptionLoadResult> RefreshAsync(
        string subscriptionUrl,
        int? localProxyPort = null,
        SubscriptionMeta? existingMeta = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            throw new ArgumentException("Subscription URL is empty.", nameof(subscriptionUrl));
        }

        string trimmedUrl = subscriptionUrl.Trim();
        (string yaml, HttpResponseHeaders headers, HttpContentHeaders contentHeaders) =
            await FetchWithFallbackAsync(trimmedUrl, localProxyPort, ct).ConfigureAwait(false);

        (List<ServerNode> nodes, string? yamlTitle, string? yamlAnnounce) = ParseSubscriptionYaml(yaml);
        if (nodes.Count == 0)
        {
            throw new InvalidOperationException("Subscription response did not contain any valid proxy nodes.");
        }

        SaveCacheAtomic(yaml);

        SubscriptionMeta meta = CloneMeta(existingMeta, trimmedUrl);
        meta.UpdatedAt = DateTimeOffset.UtcNow;
        meta.NodeCount = nodes.Count;
        meta.LastError = null;

        ApplyHeadersToMeta(headers, contentHeaders, meta, yamlTitle, yamlAnnounce);

        return new SubscriptionLoadResult(nodes, meta);
    }

    public static (List<ServerNode> Nodes, string? Title, string? Announce) ParseSubscriptionYaml(string yaml)
    {
        if (string.IsNullOrWhiteSpace(yaml))
        {
            return ([], null, null);
        }

        using StringReader reader = new(yaml);
        YamlStream stream = new();
        stream.Load(reader);

        if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode root)
        {
            return ([], null, null);
        }

        object? rootObj = ConvertNode(root, keyHint: null);
        if (rootObj is not Dictionary<string, object?> dict)
        {
            return ([], null, null);
        }

        string? title = dict.TryGetValue("profile-title", out object? tVal) && tVal is string ts && !string.IsNullOrWhiteSpace(ts)
            ? DecodeProfileTitle(ts)
            : null;
        string? announce = dict.TryGetValue("announce", out object? aVal) && aVal is string @as && !string.IsNullOrWhiteSpace(@as)
            ? @as.Trim()
            : null;

        if (!dict.TryGetValue("proxies", out object? proxiesObj) || proxiesObj is not List<object?> rawList)
        {
            return ([], title, announce);
        }

        List<Dictionary<string, object?>> rawProxies = [];
        foreach (object? item in rawList)
        {
            if (item is Dictionary<string, object?> proxyDict)
            {
                rawProxies.Add(proxyDict);
            }
        }

        List<ServerNode> nodes = NodeCatalog.ParseNodes(rawProxies);
        return (nodes, title, announce);
    }

    public static void ParseUserInfoHeader(string headerValue, SubscriptionMeta meta)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
        {
            return;
        }

        string[] parts = headerValue.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = part[..eq].Trim().ToLowerInvariant();
            string valStr = part[(eq + 1)..].Trim();
            if (!long.TryParse(valStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out long val))
            {
                continue;
            }

            switch (key)
            {
                case "upload":
                    meta.UploadBytes = val;
                    break;
                case "download":
                    meta.DownloadBytes = val;
                    break;
                case "total":
                    meta.TotalBytes = val;
                    break;
                case "expire":
                    meta.ExpireUnix = val;
                    break;
            }
        }
    }

    public static string DecodeProfileTitle(string rawTitle)
    {
        string trimmed = rawTitle.Trim();
        if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            string b64 = trimmed["base64:".Length..].Trim();
            try
            {
                byte[] bytes = Convert.FromBase64String(b64);
                return Encoding.UTF8.GetString(bytes).Trim();
            }
            catch
            {
                return trimmed;
            }
        }

        return trimmed;
    }

    private static void ApplyHeadersToMeta(
        HttpResponseHeaders headers,
        HttpContentHeaders contentHeaders,
        SubscriptionMeta meta,
        string? yamlTitle,
        string? yamlAnnounce)
    {
        if (TryGetHeader(headers, "Subscription-Userinfo", out string? userInfo))
        {
            ParseUserInfoHeader(userInfo!, meta);
        }

        if (TryGetHeader(headers, "Profile-Title", out string? profileTitle) &&
            !string.IsNullOrWhiteSpace(profileTitle))
        {
            meta.Title = DecodeProfileTitle(profileTitle!);
        }
        else if (contentHeaders.ContentDisposition is { FileNameStar: not null } cdStar &&
                 !string.IsNullOrWhiteSpace(cdStar.FileNameStar))
        {
            meta.Title = Path.GetFileNameWithoutExtension(cdStar.FileNameStar.Trim('"'));
        }
        else if (contentHeaders.ContentDisposition is { FileName: not null } cdFile &&
                 !string.IsNullOrWhiteSpace(cdFile.FileName))
        {
            meta.Title = Path.GetFileNameWithoutExtension(cdFile.FileName.Trim('"'));
        }
        else if (TryGetHeader(headers, "Content-Disposition", out string? cdRaw) &&
                 !string.IsNullOrWhiteSpace(cdRaw))
        {
            Match m = ContentDispositionFilenameRegex().Match(cdRaw!);
            if (m.Success)
            {
                string fn = Uri.UnescapeDataString(m.Groups[1].Value.Trim());
                if (!string.IsNullOrWhiteSpace(fn))
                {
                    meta.Title = Path.GetFileNameWithoutExtension(fn);
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(yamlTitle))
        {
            meta.Title = yamlTitle;
        }

        if (TryGetHeader(headers, "Announce", out string? announceHdr) &&
            !string.IsNullOrWhiteSpace(announceHdr))
        {
            meta.AnnounceText = DecodeProfileTitle(announceHdr!);
        }
        else if (!string.IsNullOrWhiteSpace(yamlAnnounce))
        {
            meta.AnnounceText = yamlAnnounce;
        }
    }

    private static bool TryGetHeader(HttpResponseHeaders headers, string name, out string? value)
    {
        if (headers.TryGetValues(name, out IEnumerable<string>? values))
        {
            value = string.Join("; ", values);
            return true;
        }

        value = null;
        return false;
    }

    private sealed record FetchStrategy(string? LocalBindIp, int? ProxyPort);

    private static async Task<(string Body, HttpResponseHeaders Headers, HttpContentHeaders ContentHeaders)> FetchWithFallbackAsync(
        string url,
        int? localProxyPort,
        CancellationToken ct)
    {
        List<FetchStrategy> attempts = [];

        // Strategy 1: Bind directly to physical uplink IPv4(s) to bypass any foreign VPN TUN that strict CDNs/WAFs may drop.
        try
        {
            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
            foreach (AdapterCandidate ad in adapters.Where(a => a.IsUp && a.HasDefaultGateway && !string.IsNullOrWhiteSpace(a.IpAddress)))
            {
                attempts.Add(new FetchStrategy(ad.IpAddress, null));
            }
        }
        catch
        {
            // Continue with standard direct / proxy strategies.
        }

        // Strategy 2: Standard direct connection without proxy.
        attempts.Add(new FetchStrategy(null, null));

        // Strategy 3: Local proxy fallback (own CarbonVPN mixedPort or existing local mixedPort).
        if (localProxyPort is > 0 and <= 65535)
        {
            attempts.Add(new FetchStrategy(null, localProxyPort));
        }

        if (await IsLocalPortOpenAsync(16757, ct).ConfigureAwait(false))
        {
            attempts.Add(new FetchStrategy(null, 16757));
        }

        Exception? lastException = null;
        foreach (FetchStrategy strategy in attempts.Distinct())
        {
            try
            {
                using SocketsHttpHandler handler = CreateHandlerForStrategy(strategy);
                using HttpClient client = new(handler)
                {
                    Timeout = TimeSpan.FromSeconds(15)
                };
                client.DefaultRequestHeaders.UserAgent.Clear();
                client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "mihomo/1.19.34");

                using HttpResponseMessage response = await client.GetAsync(url, ct).ConfigureAwait(false);
                response.EnsureSuccessStatusCode();
                string body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                return (body, response.Headers, response.Content.Headers);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastException = ex;
            }
        }

        throw new InvalidOperationException(
            $"Failed to fetch subscription: {lastException?.Message}",
            lastException);
    }

    private static SocketsHttpHandler CreateHandlerForStrategy(FetchStrategy strategy)
    {
        SocketsHttpHandler handler = new()
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AutomaticDecompression = DecompressionMethods.All,
            UseProxy = strategy.ProxyPort.HasValue,
            Proxy = strategy.ProxyPort.HasValue
                ? new WebProxy($"http://127.0.0.1:{strategy.ProxyPort.Value}")
                : null
        };

        if (!string.IsNullOrWhiteSpace(strategy.LocalBindIp) &&
            IPAddress.TryParse(strategy.LocalBindIp, out IPAddress? bindIp) &&
            bindIp.AddressFamily == AddressFamily.InterNetwork)
        {
            handler.ConnectCallback = async (context, token) =>
            {
                IPAddress[] addrs = await Dns.GetHostAddressesAsync(
                    context.DnsEndPoint.Host,
                    AddressFamily.InterNetwork,
                    token).ConfigureAwait(false);
                if (addrs.Length == 0)
                {
                    throw new SocketException((int)SocketError.HostNotFound);
                }

                Socket socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    socket.NoDelay = true;
                    socket.Bind(new IPEndPoint(bindIp, 0));
                    await socket.ConnectAsync(addrs[0], context.DnsEndPoint.Port, token).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            };
        }

        return handler;
    }

    private static async Task<bool> IsLocalPortOpenAsync(int port, CancellationToken ct)
    {
        try
        {
            using TcpClient tcp = new();
            using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(300);
            await tcp.ConnectAsync(IPAddress.Loopback, port, cts.Token).ConfigureAwait(false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void SaveCacheAtomic(string yaml)
    {
        Directory.CreateDirectory(_baseDataDir);
        string tempPath = Path.Combine(_baseDataDir, $"subscription_cache.yaml.tmp.{Guid.NewGuid():N}");
        File.WriteAllText(tempPath, yaml, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _cachePath, overwrite: true);
    }

    private static SubscriptionMeta CloneMeta(SubscriptionMeta? existing, string? subscriptionUrl)
    {
        SubscriptionMeta meta = existing is null
            ? new SubscriptionMeta()
            : new SubscriptionMeta
            {
                MaskedSourceUrl = existing.MaskedSourceUrl,
                HasSourceUrl = existing.HasSourceUrl,
                Title = existing.Title,
                UploadBytes = existing.UploadBytes,
                DownloadBytes = existing.DownloadBytes,
                TotalBytes = existing.TotalBytes,
                ExpireUnix = existing.ExpireUnix,
                AnnounceText = existing.AnnounceText,
                UpdatedAt = existing.UpdatedAt,
                NodeCount = existing.NodeCount,
                LastError = existing.LastError
            };

        if (!string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            meta.HasSourceUrl = true;
            meta.MaskedSourceUrl = ConfigStore.MaskUrl(subscriptionUrl);
        }

        return meta;
    }

    private static object? ConvertNode(YamlNode node, string? keyHint)
    {
        switch (node)
        {
            case YamlMappingNode mapping:
            {
                Dictionary<string, object?> dict = new(StringComparer.Ordinal);
                foreach (KeyValuePair<YamlNode, YamlNode> entry in mapping.Children)
                {
                    if (entry.Key is not YamlScalarNode keyScalar)
                    {
                        continue;
                    }

                    string key = keyScalar.Value ?? string.Empty;
                    dict[key] = ConvertNode(entry.Value, key);
                }

                return dict;
            }
            case YamlSequenceNode sequence:
            {
                List<object?> list = new(sequence.Children.Count);
                foreach (YamlNode child in sequence.Children)
                {
                    list.Add(ConvertNode(child, keyHint));
                }

                return list;
            }
            case YamlScalarNode scalar:
                return ConvertScalar(scalar, keyHint);
            default:
                return null;
        }
    }

    private static object? ConvertScalar(YamlScalarNode scalar, string? keyHint)
    {
        string? raw = scalar.Value;
        if (scalar.Style != ScalarStyle.Plain)
        {
            return raw ?? string.Empty;
        }

        if (raw is null || raw == "~" || raw.Equals("null", StringComparison.OrdinalIgnoreCase) || raw.Length == 0)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(keyHint) && ForceStringKeys.Contains(keyHint))
        {
            return raw;
        }

        if (raw.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (raw.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intVal))
        {
            return intVal;
        }

        if (long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long longVal))
        {
            return longVal;
        }

        if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double dblVal) &&
            !double.IsNaN(dblVal) &&
            !double.IsInfinity(dblVal))
        {
            return dblVal;
        }

        return raw;
    }
}
