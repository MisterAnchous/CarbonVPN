using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using Microsoft.Win32;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Core.Services;

public sealed record SubscriptionLoadResult(
    List<ServerNode> Nodes,
    SubscriptionMeta Meta);

public sealed class SubscriptionDeviceLimitException : InvalidOperationException
{
    public SubscriptionMeta PartialMeta { get; }

    public SubscriptionDeviceLimitException(string message, SubscriptionMeta partialMeta)
        : base(message)
    {
        PartialMeta = partialMeta;
    }
}

/// <summary>
/// Loads cached subscription data, refreshes remotely using FlClashX/Clash/Mihomo User-Agents
/// and Windows HWID headers, parses Clash YAML as well as Base64/plain-text proxy URI lists,
/// and preserves exact scalar types during YAML parsing.
/// </summary>
public sealed partial class SubscriptionService
{
    private static readonly string[] SubscriptionUserAgents =
    [
        "FlClashX/v0.5.10 core/1.19.34 Platform/windows",
        "clash-verge/v2.2.3",
        "mihomo/1.19.34",
        "v2rayN/7.12"
    ];

    private static readonly Lazy<IReadOnlyDictionary<string, string>> DeviceIdentityHeaders = new(BuildDeviceIdentityHeaders);

    private static readonly HashSet<string> ForceStringKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "name", "type", "server", "uuid", "password", "short-id", "public-key",
        "sni", "servername", "host", "path", "serviceName", "flow", "network",
        "cipher", "obfs", "obfs-password", "fingerprint", "client-fingerprint",
        "up", "down", "private-key", "peer-public-key", "pre-shared-key",
        "username", "token", "packet-encoding", "encryption", "mode", "id",
        "ports", "mport", "grpc-service-name",
        "psk", "key", "auth", "auth-str", "obfs-param", "protocol-param",
        "port-range", "traffic-pattern", "client-metadata", "private-key-passphrase",
        "version-hint", "restls-script", "name-cert-verify", "ca", "cert",
        "x-padding-bytes", "x-padding-key", "x-padding-header", "session-key",
        "session-table", "session-length", "seq-key", "uplink-data-key",
        "uplink-chunk-size", "sc-max-each-post-bytes", "sc-min-posts-interval-ms",
        "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
        "header-protection-key", "custom-table", "path-root", "http-mask-host",
        "aead-method", "dialer-proxy", "query-server-name"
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
        CancellationToken ct = default,
        bool sendDeviceIdentity = true,
        string? regionalDnsPreset = null)
    {
        var (body, result) = await DownloadAsync(
            subscriptionUrl,
            localProxyPort,
            existingMeta,
            ct,
            sendDeviceIdentity,
            regionalDnsPreset).ConfigureAwait(false);
        SaveCacheAtomic(body);
        return result;
    }

    internal static async Task<(string Body, SubscriptionLoadResult Result)> DownloadAsync(
        string subscriptionUrl,
        int? localProxyPort,
        SubscriptionMeta? existingMeta,
        CancellationToken ct,
        bool sendDeviceIdentity = true,
        string? regionalDnsPreset = null)
    {
        if (string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            throw new ArgumentException("Subscription URL is empty.", nameof(subscriptionUrl));
        }

        string trimmedUrl = subscriptionUrl.Trim();
        (string rawBody, List<ServerNode> nodes, string? parsedTitle, string? parsedAnnounce,
            HttpResponseHeaders headers, HttpContentHeaders contentHeaders, SubscriptionMeta? yamlMeta) =
            await FetchAndParseWithFallbackAsync(trimmedUrl, localProxyPort, sendDeviceIdentity, regionalDnsPreset, ct).ConfigureAwait(false);

        SubscriptionMeta meta = CloneMeta(existingMeta, trimmedUrl);
        meta.UpdatedAt = DateTimeOffset.UtcNow;
        meta.NodeCount = nodes.Count;
        meta.LastError = null;
        meta.DeviceLimitReached = false;

        ApplyHeadersToMeta(headers, contentHeaders, meta, parsedTitle, parsedAnnounce, yamlMeta);

        return (rawBody, new SubscriptionLoadResult(nodes, meta));
    }

    public static (List<ServerNode> Nodes, string? Title, string? Announce) ParseSubscriptionYaml(string yaml)
    {
        if (string.IsNullOrWhiteSpace(yaml))
        {
            return ([], null, null);
        }

        string normalized = yaml.TrimStart('\uFEFF').Trim();
        if (string.IsNullOrEmpty(normalized))
        {
            return ([], null, null);
        }

        // 1. Standard Clash / Mihomo YAML
        (List<ServerNode> yamlNodes, string? title, string? announce) = TryParseClashYaml(normalized);
        if (yamlNodes.Count > 0)
        {
            return (yamlNodes, title, announce);
        }

        // 2. Plain-text proxy URI list (vless://, trojan://, hysteria2://, vmess://, ss://, tuic://, anytls://, wireguard://, wg://, mierus://)
        List<ServerNode> plainUriNodes = ParseProxyUriLines(normalized);
        if (plainUriNodes.Count > 0)
        {
            return (plainUriNodes, title, announce);
        }

        // 3. Base64-encoded Clash YAML or Base64-encoded proxy URI list
        if (TryDecodeBase64Text(normalized, out string decoded) && !string.IsNullOrWhiteSpace(decoded))
        {
            string decodedTrimmed = decoded.TrimStart('\uFEFF').Trim();
            (List<ServerNode> decodedYamlNodes, string? decodedTitle, string? decodedAnnounce) = TryParseClashYaml(decodedTrimmed);
            if (decodedYamlNodes.Count > 0)
            {
                return (decodedYamlNodes, decodedTitle ?? title, decodedAnnounce ?? announce);
            }

            List<ServerNode> decodedUriNodes = ParseProxyUriLines(decodedTrimmed);
            if (decodedUriNodes.Count > 0)
            {
                return (decodedUriNodes, title, announce);
            }
        }

        return ([], title, announce);
    }

    private static (List<ServerNode> Nodes, string? Title, string? Announce) TryParseClashYaml(string yaml)
    {
        if (LooksLikeHtml(yaml))
        {
            return ([], null, null);
        }

        YamlStream stream = new();
        try
        {
            using StringReader reader = new(yaml);
            stream.Load(reader);
        }
        catch
        {
            return ([], null, null);
        }

        if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode root)
        {
            return ([], null, null);
        }

        // Do not recursively expand unrelated provider sections (including YAML aliases).
        YamlNode? Section(string name) => root.Children.FirstOrDefault(e =>
            e.Key is YamlScalarNode key && string.Equals(key.Value, name, StringComparison.OrdinalIgnoreCase)).Value;
        string? title = (Section("profile-title") ?? Section("flclashx-servicename")) is YamlScalarNode { Value: string ts } && !string.IsNullOrWhiteSpace(ts)
            ? DecodeProfileTitle(ts)
            : null;
        string? announce = (Section("announce") ?? Section("flclashx-announce")) is YamlScalarNode { Value: string @as } && !string.IsNullOrWhiteSpace(@as)
            ? DecodeProfileTitle(@as)
            : null;

        if ((Section("proxies") ?? Section("proxy")) is not YamlSequenceNode rawList)
            return ([], title, announce);

        List<Dictionary<string, object?>> rawProxies = [];
        int budget = 500_000;
        foreach (var item in rawList.Children.OfType<YamlMappingNode>())
        {
            try
            {
                if (ConvertNode(item, null, ref budget) is Dictionary<string, object?> proxyDict)
                    rawProxies.Add(proxyDict);
            }
            catch (InvalidDataException) { if (budget <= 0) return ([], title, announce); }
        }

        List<ServerNode> nodes = NodeCatalog.ParseNodes(rawProxies, "YAML");
        ClashRouting.Parse(nodes, Section("proxy-groups") as YamlSequenceNode, Section("rules") as YamlSequenceNode);
        return (nodes, title, announce);
    }

    private static bool LooksLikeHtml(string text)
    {
        ReadOnlySpan<char> span = text.AsSpan().TrimStart();
        return span.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) ||
               span.StartsWith("<html", StringComparison.OrdinalIgnoreCase) ||
               span.StartsWith("<head", StringComparison.OrdinalIgnoreCase) ||
               span.StartsWith("<body", StringComparison.OrdinalIgnoreCase);
    }
    private static bool TryDecodeBase64Text(string input, out string decoded)
    {
        decoded = string.Empty;
        if (LooksLikeHtml(input))
        {
            return false;
        }

        StringBuilder sb = new(input.Length);
        foreach (char c in input)
        {
            if (!char.IsWhiteSpace(c))
            {
                sb.Append(c);
            }
        }

        string compact = sb.ToString();
        if (compact.Length < 12)
        {
            return false;
        }

        string standard = compact.Replace('-', '+').Replace('_', '/');
        int mod = standard.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            standard = standard.PadRight(standard.Length + (4 - mod), '=');
        }

        try
        {
            byte[] bytes = Convert.FromBase64String(standard);
            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static List<ServerNode> ParseProxyUriLines(string content)
    {
        List<Dictionary<string, object?>> rawProxies = [];
        string[] lines = content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string rawLine in lines)
        {
            if (rawLine.StartsWith('#') || rawLine.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            try
            {
                if (rawLine.StartsWith("mierus://", StringComparison.OrdinalIgnoreCase))
                {
                    List<Dictionary<string, object?>> mieruProxies = TryParseMieruUri(rawLine);
                    if (mieruProxies.Count > 0)
                    {
                        rawProxies.AddRange(mieruProxies);
                    }

                    continue;
                }

                Dictionary<string, object?>? parsed = TryParseProxyUri(rawLine);
                if (parsed is not null)
                {
                    rawProxies.Add(parsed);
                }
            }
            catch
            {
                // Skip malformed URI line without aborting the rest of the subscription.
            }
        }

        return rawProxies.Count > 0 ? NodeCatalog.ParseNodes(rawProxies, "URI") : [];
    }

    private static Dictionary<string, object?>? TryParseProxyUri(string line)
    {
        int schemeIdx = line.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx <= 0)
        {
            return null;
        }

        string scheme = line[..schemeIdx].Trim().ToLowerInvariant();
        return scheme switch
        {
            "vless" => TryParseVlessUri(line),
            "trojan" => TryParseTrojanUri(line),
            "hysteria2" or "hy2" => TryParseHysteria2Uri(line),
            "vmess" => TryParseVmessUri(line),
            "ss" => TryParseShadowsocksUri(line),
            "tuic" => TryParseTuicUri(line),
            "anytls" => TryParseAnyTlsUri(line),
            "wireguard" or "wg" => TryParseWireGuardUri(line),
            _ => null
        };
    }

    private static Dictionary<string, object?>? TryParseVlessUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string uuid = UnescapeUriComponentSafe(uri.UserInfo);
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(uuid) || string.IsNullOrWhiteSpace(server) || port <= 0)
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query, plusAsSpace: false);
        string name = ExtractFragmentName(uri, $"{server}:{port}");

        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "vless",
            ["server"] = server,
            ["port"] = port,
            ["uuid"] = uuid,
            ["udp"] = true
        };

        string security = GetParam(q, "security").ToLowerInvariant();
        if (security is "tls" or "reality")
        {
            proxy["tls"] = true;
        }

        string sni = GetParam(q, "sni");
        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy["servername"] = sni;
        }

        string flow = GetParam(q, "flow");
        if (!string.IsNullOrWhiteSpace(flow))
        {
            proxy["flow"] = flow;
        }

        string fp = GetParam(q, "fp");
        if (!string.IsNullOrWhiteSpace(fp))
        {
            proxy["client-fingerprint"] = fp;
        }

        string pcs = GetParam(q, "pcs");
        if (!string.IsNullOrWhiteSpace(pcs))
        {
            proxy["fingerprint"] = pcs;
        }

        if (IsTruthyParam(q, "allowInsecure") || IsTruthyParam(q, "insecure"))
        {
            proxy["skip-cert-verify"] = true;
        }

        string packetEncoding = GetParam(q, "packetEncoding");
        if (!string.IsNullOrWhiteSpace(packetEncoding))
        {
            proxy["packet-encoding"] = packetEncoding;
        }

        string encryption = GetParam(q, "encryption");
        if (!string.IsNullOrWhiteSpace(encryption) && !encryption.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            proxy["encryption"] = encryption;
        }

        ApplyAlpnParam(proxy, q);

        if (security == "reality")
        {
            Dictionary<string, object?> realityOpts = new(StringComparer.Ordinal);
            string pbk = GetParam(q, "pbk");
            if (!string.IsNullOrWhiteSpace(pbk))
            {
                realityOpts["public-key"] = pbk;
            }

            string sid = GetParam(q, "sid");
            if (!string.IsNullOrWhiteSpace(sid))
            {
                realityOpts["short-id"] = sid;
            }

            string mlkem = GetParam(q, "support-x25519mlkem768");
            if (TryParseBoolValue(mlkem, out bool mlkemEnabled))
            {
                realityOpts["support-x25519mlkem768"] = mlkemEnabled;
            }

            if (realityOpts.Count > 0)
            {
                proxy["reality-opts"] = realityOpts;
            }
        }

        ApplyTransportParams(proxy, q);
        ApplyAntiDpiUriParams(proxy, q);
        return proxy;
    }

    private static Dictionary<string, object?>? TryParseTrojanUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string password = UnescapeUriComponentSafe(uri.UserInfo);
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(server) || port <= 0)
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query, plusAsSpace: false);
        string name = ExtractFragmentName(uri, $"{server}:{port}");

        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "trojan",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true
        };

        string sni = GetParam(q, "sni");
        if (string.IsNullOrWhiteSpace(sni))
        {
            sni = GetParam(q, "peer");
        }

        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy["sni"] = sni;
        }

        string fp = GetParam(q, "fp");
        if (!string.IsNullOrWhiteSpace(fp))
        {
            proxy["client-fingerprint"] = fp;
        }

        if (IsTruthyParam(q, "allowInsecure") || IsTruthyParam(q, "insecure"))
        {
            proxy["skip-cert-verify"] = true;
        }

        ApplyAlpnParam(proxy, q);
        ApplyTransportParams(proxy, q);
        ApplyAntiDpiUriParams(proxy, q);
        return proxy;
    }

    private static Dictionary<string, object?>? TryParseHysteria2Uri(string line)
    {
        string normalizedLine = line.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase)
            ? "hysteria2://" + line["hy2://".Length..]
            : line;

        if (!Uri.TryCreate(normalizedLine, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string password = UnescapeUriComponentSafe(uri.UserInfo);
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port > 0 ? uri.Port : 443;
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(server))
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query, plusAsSpace: false);
        string name = ExtractFragmentName(uri, $"{server}:{port}");

        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "hysteria2",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true
        };

        string sni = GetParam(q, "sni");
        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy["sni"] = sni;
        }

        if (IsTruthyParam(q, "insecure") || IsTruthyParam(q, "allowInsecure"))
        {
            proxy["skip-cert-verify"] = true;
        }

        string obfs = GetParam(q, "obfs");
        if (!string.IsNullOrWhiteSpace(obfs) && !obfs.Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            proxy["obfs"] = obfs;
            string obfsPassword = GetParam(q, "obfs-password");
            if (!string.IsNullOrWhiteSpace(obfsPassword))
            {
                proxy["obfs-password"] = obfsPassword;
            }
        }

        string mport = GetParam(q, "mport");
        if (!string.IsNullOrWhiteSpace(mport))
        {
            proxy["ports"] = mport;
        }

        ApplyAlpnParam(proxy, q);
        ApplyAntiDpiUriParams(proxy, q);
        return proxy;
    }
    private static Dictionary<string, object?>? TryParseVmessUri(string line)
    {
        string payload = line["vmess://".Length..].Trim();
        if (!TryDecodeBase64Text(payload, out string jsonText))
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(jsonText);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            string server = GetJsonString(root, "add");
            int port = GetJsonInt(root, "port");
            string uuid = GetJsonString(root, "id");
            if (string.IsNullOrWhiteSpace(server) || port <= 0 || string.IsNullOrWhiteSpace(uuid))
            {
                return null;
            }

            string name = GetJsonString(root, "ps");
            if (string.IsNullOrWhiteSpace(name))
            {
                name = $"{server}:{port}";
            }

            string cipher = GetJsonString(root, "scy");
            if (string.IsNullOrWhiteSpace(cipher))
            {
                cipher = "auto";
            }

            Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
            {
                ["name"] = name.Trim(),
                ["type"] = "vmess",
                ["server"] = server.Trim(),
                ["port"] = port,
                ["uuid"] = uuid.Trim(),
                ["alterId"] = GetJsonInt(root, "aid"),
                ["cipher"] = cipher.Trim(),
                ["udp"] = true
            };

            string tls = GetJsonString(root, "tls");
            if (tls.Equals("tls", StringComparison.OrdinalIgnoreCase) || tls == "1" || tls.Equals("true", StringComparison.OrdinalIgnoreCase))
            {
                proxy["tls"] = true;
            }

            string sni = GetJsonString(root, "sni");
            if (!string.IsNullOrWhiteSpace(sni))
            {
                proxy["servername"] = sni.Trim();
            }

            string fp = GetJsonString(root, "fp");
            if (!string.IsNullOrWhiteSpace(fp))
            {
                proxy["client-fingerprint"] = fp.Trim();
            }

            string net = GetJsonString(root, "net").ToLowerInvariant();
            string host = GetJsonString(root, "host");
            string path = GetJsonString(root, "path");
            if (net == "ws")
            {
                proxy["network"] = "ws";
                Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    wsOpts["path"] = path;
                }

                if (!string.IsNullOrWhiteSpace(host))
                {
                    wsOpts["headers"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["Host"] = host };
                }

                if (wsOpts.Count > 0)
                {
                    proxy["ws-opts"] = wsOpts;
                }
            }
            else if (net == "grpc")
            {
                proxy["network"] = "grpc";
                if (!string.IsNullOrWhiteSpace(path))
                {
                    proxy["grpc-opts"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                    {
                        ["grpc-service-name"] = path
                    };
                }
            }

            return proxy;
        }
        catch
        {
            return null;
        }
    }

    private static Dictionary<string, object?>? TryParseShadowsocksUri(string line)
    {
        string body = line["ss://".Length..].Trim();
        string name = string.Empty;
        int hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            name = UnescapeUriComponentSafe(body[(hashIdx + 1)..]).Trim();
            body = body[..hashIdx];
        }

        string rawQuery = string.Empty;
        int queryIdx = body.IndexOf('?');
        if (queryIdx >= 0)
        {
            rawQuery = body[(queryIdx + 1)..];
            body = body[..queryIdx];
        }

        string method;
        string password;
        string server;
        int port;

        int atIdx = body.LastIndexOf('@');
        if (atIdx >= 0)
        {
            string userInfoPart = body[..atIdx];
            string hostPortPart = body[(atIdx + 1)..];
            if (!TrySplitHostPort(hostPortPart, out server, out port))
            {
                return null;
            }

            string decodedUserInfo = userInfoPart.Contains(':') || userInfoPart.Contains("%3A", StringComparison.OrdinalIgnoreCase)
                ? UnescapeUriComponentSafe(userInfoPart)
                : (TryDecodeBase64Text(userInfoPart, out string b64User) ? b64User : string.Empty);

            int colonIdx = decodedUserInfo.IndexOf(':');
            if (colonIdx <= 0)
            {
                return null;
            }

            method = decodedUserInfo[..colonIdx];
            password = decodedUserInfo[(colonIdx + 1)..];
        }
        else
        {
            if (!TryDecodeBase64Text(body, out string decoded))
            {
                return null;
            }

            int decAt = decoded.LastIndexOf('@');
            if (decAt <= 0)
            {
                return null;
            }

            string creds = decoded[..decAt];
            string hostPort = decoded[(decAt + 1)..];
            int colonIdx = creds.IndexOf(':');
            if (colonIdx <= 0 || !TrySplitHostPort(hostPort, out server, out port))
            {
                return null;
            }

            method = creds[..colonIdx];
            password = creds[(colonIdx + 1)..];
        }

        if (string.IsNullOrWhiteSpace(name))
        {
            name = $"{server}:{port}";
        }

        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "ss",
            ["server"] = server,
            ["port"] = port,
            ["cipher"] = method,
            ["password"] = password,
            ["udp"] = true
        };

        if (!string.IsNullOrWhiteSpace(rawQuery))
        {
            Dictionary<string, string> q = ParseQueryParams(rawQuery, plusAsSpace: false);
            if (IsTruthyParam(q, "udp-over-tcp") || IsTruthyParam(q, "uot"))
            {
                proxy["udp-over-tcp"] = true;
            }

            if (TryGetIntParam(q, "udp-over-tcp-version", out int uotVer) && uotVer is 1 or 2)
            {
                proxy["udp-over-tcp-version"] = uotVer;
            }

            string clientFp = GetFirstNonEmptyParam(q, "client-fingerprint", "fp");
            if (!string.IsNullOrWhiteSpace(clientFp))
            {
                proxy["client-fingerprint"] = clientFp;
            }

            string pluginSpec = GetParam(q, "plugin");
            if (!string.IsNullOrWhiteSpace(pluginSpec))
            {
                ApplyShadowsocksPluginParam(proxy, pluginSpec);
            }
        }

        return proxy;
    }

    private static void ApplyShadowsocksPluginParam(Dictionary<string, object?> proxy, string pluginSpec)
    {
        List<string> segments = SplitSip002PluginSegments(pluginSpec);
        if (segments.Count == 0)
        {
            return;
        }

        string rawPluginName = segments[0].Trim();
        int slashIdx = rawPluginName.LastIndexOfAny(['/', '\\']);
        if (slashIdx >= 0 && slashIdx + 1 < rawPluginName.Length)
        {
            rawPluginName = rawPluginName[(slashIdx + 1)..];
        }

        string pluginLower = rawPluginName.ToLowerInvariant();
        Dictionary<string, string> opts = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> flags = new(StringComparer.OrdinalIgnoreCase);
        List<string> bareTokens = [];

        for (int i = 1; i < segments.Count; i++)
        {
            string seg = segments[i];
            if (string.IsNullOrWhiteSpace(seg))
            {
                continue;
            }

            int eq = FindUnescapedChar(seg, '=');
            if (eq > 0)
            {
                string key = UnescapeSip002Value(seg[..eq]).Trim();
                string value = UnescapeSip002Value(seg[(eq + 1)..]).Trim();
                if (!string.IsNullOrEmpty(key))
                {
                    opts[key] = value;
                }
            }
            else
            {
                string flag = UnescapeSip002Value(seg).Trim();
                if (!string.IsNullOrEmpty(flag))
                {
                    flags.Add(flag);
                    bareTokens.Add(flag);
                }
            }
        }

        bool HasFlagOrTrue(params string[] keys)
        {
            foreach (string key in keys)
            {
                if (flags.Contains(key) || IsTruthyParam(opts, key))
                {
                    return true;
                }
            }

            return false;
        }

        if (pluginLower is "obfs" or "obfs-local" or "simple-obfs" or "obfs-client" ||
            pluginLower.Contains("obfs", StringComparison.Ordinal))
        {
            string mode = GetFirstNonEmptyParam(opts, "obfs", "mode").ToLowerInvariant();
            if (mode is not ("tls" or "http"))
            {
                mode = "http";
            }

            Dictionary<string, object?> pluginOpts = new(StringComparer.Ordinal)
            {
                ["mode"] = mode
            };

            string host = GetFirstNonEmptyParam(opts, "obfs-host", "host");
            if (!string.IsNullOrWhiteSpace(host))
            {
                pluginOpts["host"] = host;
            }

            proxy["plugin"] = "obfs";
            proxy["plugin-opts"] = pluginOpts;
        }
        else if (pluginLower is "v2ray-plugin" or "gost-plugin" ||
                 pluginLower.Contains("v2ray-plugin", StringComparison.Ordinal) ||
                 pluginLower.Contains("gost-plugin", StringComparison.Ordinal))
        {
            bool isGost = pluginLower.Contains("gost-plugin", StringComparison.Ordinal);
            string mode = GetFirstNonEmptyParam(opts, "mode", "obfs").ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(mode) || mode == "ws")
            {
                mode = "websocket";
            }

            Dictionary<string, object?> pluginOpts = new(StringComparer.Ordinal)
            {
                ["mode"] = mode
            };

            string host = GetFirstNonEmptyParam(opts, "host", "obfs-host");
            if (!string.IsNullOrWhiteSpace(host))
            {
                pluginOpts["host"] = host;
            }

            string path = GetParam(opts, "path");
            if (!string.IsNullOrWhiteSpace(path))
            {
                pluginOpts["path"] = path;
            }

            if (HasFlagOrTrue("tls"))
            {
                pluginOpts["tls"] = true;
            }

            if (opts.TryGetValue("mux", out string? muxRaw))
            {
                if (TryParseBoolValue(muxRaw, out bool muxVal))
                {
                    pluginOpts["mux"] = muxVal;
                }
            }
            else if (flags.Contains("mux"))
            {
                pluginOpts["mux"] = true;
            }

            if (HasFlagOrTrue("skip-cert-verify", "insecure", "allowInsecure"))
            {
                pluginOpts["skip-cert-verify"] = true;
            }

            string fp = GetFirstNonEmptyParam(opts, "fingerprint", "pcs");
            if (!string.IsNullOrWhiteSpace(fp))
            {
                pluginOpts["fingerprint"] = fp;
            }

            if (!isGost && HasFlagOrTrue("v2ray-http-upgrade", "httpupgrade"))
            {
                pluginOpts["v2ray-http-upgrade"] = true;
            }

            proxy["plugin"] = isGost ? "gost-plugin" : "v2ray-plugin";
            proxy["plugin-opts"] = pluginOpts;
        }
        else if (pluginLower is "shadow-tls" or "shadowtls" ||
                 pluginLower.Contains("shadow-tls", StringComparison.Ordinal))
        {
            // Some panels encode shadow-tls options as a single Base64 JSON blob after "shadow-tls;".
            if (opts.Count == 0 && bareTokens.Count == 1 && TryDecodeBase64Text(bareTokens[0], out string decodedJson))
            {
                TryMergeJsonStringsIntoDict(decodedJson, opts);
            }

            Dictionary<string, object?> pluginOpts = new(StringComparer.Ordinal);
            string host = GetFirstNonEmptyParam(opts, "host", "sni");
            if (!string.IsNullOrWhiteSpace(host))
            {
                pluginOpts["host"] = host;
            }

            string pass = GetParam(opts, "password");
            if (!string.IsNullOrWhiteSpace(pass))
            {
                pluginOpts["password"] = pass;
            }

            if (TryGetIntParam(opts, "version", out int ver) && ver is >= 1 and <= 3)
            {
                pluginOpts["version"] = ver;
            }

            string alpn = GetParam(opts, "alpn");
            if (!string.IsNullOrWhiteSpace(alpn))
            {
                List<object?> alpnList = [.. alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Cast<object?>()];
                if (alpnList.Count > 0)
                {
                    pluginOpts["alpn"] = alpnList;
                }
            }

            string certFp = GetFirstNonEmptyParam(opts, "fingerprint", "pcs");
            if (!string.IsNullOrWhiteSpace(certFp))
            {
                pluginOpts["fingerprint"] = certFp;
            }

            if (HasFlagOrTrue("skip-cert-verify", "insecure", "allowInsecure"))
            {
                pluginOpts["skip-cert-verify"] = true;
            }

            string clientFp = GetFirstNonEmptyParam(opts, "client-fingerprint", "fp");
            if (!string.IsNullOrWhiteSpace(clientFp) && !proxy.ContainsKey("client-fingerprint"))
            {
                proxy["client-fingerprint"] = clientFp;
            }

            proxy["plugin"] = "shadow-tls";
            proxy["plugin-opts"] = pluginOpts;
        }
        else if (pluginLower == "restls")
        {
            Dictionary<string, object?> pluginOpts = new(StringComparer.Ordinal);
            string host = GetFirstNonEmptyParam(opts, "host", "sni");
            if (!string.IsNullOrWhiteSpace(host))
            {
                pluginOpts["host"] = host;
            }

            string pass = GetParam(opts, "password");
            if (!string.IsNullOrWhiteSpace(pass))
            {
                pluginOpts["password"] = pass;
            }

            string versionHint = GetFirstNonEmptyParam(opts, "version-hint", "versionHint");
            if (!string.IsNullOrWhiteSpace(versionHint))
            {
                pluginOpts["version-hint"] = versionHint;
            }

            string script = GetFirstNonEmptyParam(opts, "restls-script", "restlsScript");
            if (!string.IsNullOrWhiteSpace(script))
            {
                pluginOpts["restls-script"] = script;
            }

            string certFp = GetFirstNonEmptyParam(opts, "fingerprint", "pcs");
            if (!string.IsNullOrWhiteSpace(certFp))
            {
                pluginOpts["fingerprint"] = certFp;
            }

            if (HasFlagOrTrue("skip-cert-verify", "insecure", "allowInsecure"))
            {
                pluginOpts["skip-cert-verify"] = true;
            }

            string clientFp = GetFirstNonEmptyParam(opts, "client-fingerprint", "fp");
            if (!string.IsNullOrWhiteSpace(clientFp) && !proxy.ContainsKey("client-fingerprint"))
            {
                proxy["client-fingerprint"] = clientFp;
            }

            proxy["plugin"] = "restls";
            proxy["plugin-opts"] = pluginOpts;
        }
        else if (pluginLower == "jls")
        {
            Dictionary<string, object?> pluginOpts = new(StringComparer.Ordinal);
            string host = GetFirstNonEmptyParam(opts, "host", "sni");
            if (!string.IsNullOrWhiteSpace(host))
            {
                pluginOpts["host"] = host;
            }

            string user = GetParam(opts, "username");
            if (!string.IsNullOrWhiteSpace(user))
            {
                pluginOpts["username"] = user;
            }

            string pass = GetParam(opts, "password");
            if (!string.IsNullOrWhiteSpace(pass))
            {
                pluginOpts["password"] = pass;
            }

            string alpn = GetParam(opts, "alpn");
            if (!string.IsNullOrWhiteSpace(alpn))
            {
                List<object?> alpnList = [.. alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Cast<object?>()];
                if (alpnList.Count > 0)
                {
                    pluginOpts["alpn"] = alpnList;
                }
            }

            string clientFp = GetFirstNonEmptyParam(opts, "client-fingerprint", "fp");
            if (!string.IsNullOrWhiteSpace(clientFp) && !proxy.ContainsKey("client-fingerprint"))
            {
                proxy["client-fingerprint"] = clientFp;
            }

            proxy["plugin"] = "jls";
            proxy["plugin-opts"] = pluginOpts;
        }
        else if (pluginLower == "kcptun")
        {
            Dictionary<string, object?> pluginOpts = new(StringComparer.Ordinal);
            foreach (KeyValuePair<string, string> kv in opts)
            {
                if (int.TryParse(kv.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intVal) &&
                    !kv.Key.Equals("key", StringComparison.OrdinalIgnoreCase) &&
                    !kv.Key.Equals("crypt", StringComparison.OrdinalIgnoreCase) &&
                    !kv.Key.Equals("mode", StringComparison.OrdinalIgnoreCase))
                {
                    pluginOpts[kv.Key.ToLowerInvariant()] = intVal;
                }
                else if (TryParseBoolValue(kv.Value, out bool boolVal) &&
                         kv.Key.ToLowerInvariant() is "nocomp" or "acknodelay")
                {
                    pluginOpts[kv.Key.ToLowerInvariant()] = boolVal;
                }
                else if (!string.IsNullOrWhiteSpace(kv.Value))
                {
                    pluginOpts[kv.Key.ToLowerInvariant()] = kv.Value;
                }
            }

            foreach (string flag in flags)
            {
                string f = flag.ToLowerInvariant();
                if (f is "nocomp" or "acknodelay")
                {
                    pluginOpts[f] = true;
                }
            }

            proxy["plugin"] = "kcptun";
            proxy["plugin-opts"] = pluginOpts;
        }
    }

    private static List<string> SplitSip002PluginSegments(string raw)
    {
        List<string> parts = [];
        StringBuilder current = new(raw.Length);
        bool escaped = false;
        foreach (char c in raw)
        {
            if (escaped)
            {
                current.Append('\\').Append(c);
                escaped = false;
                continue;
            }

            if (c == '\\')
            {
                escaped = true;
                continue;
            }

            if (c == ';')
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(c);
        }

        if (escaped)
        {
            current.Append('\\');
        }

        if (current.Length > 0)
        {
            parts.Add(current.ToString());
        }

        return parts;
    }

    private static int FindUnescapedChar(string input, char target)
    {
        bool escaped = false;
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (escaped)
            {
                escaped = false;
                continue;
            }

            if (c == '\\')
            {
                escaped = true;
                continue;
            }

            if (c == target)
            {
                return i;
            }
        }

        return -1;
    }

    private static string UnescapeSip002Value(string input)
    {
        if (!input.Contains('\\', StringComparison.Ordinal))
        {
            return input;
        }

        StringBuilder sb = new(input.Length);
        bool escaped = false;
        foreach (char c in input)
        {
            if (escaped)
            {
                sb.Append(c);
                escaped = false;
                continue;
            }

            if (c == '\\')
            {
                escaped = true;
                continue;
            }

            sb.Append(c);
        }

        if (escaped)
        {
            sb.Append('\\');
        }

        return sb.ToString();
    }

    private static void TryMergeJsonStringsIntoDict(string jsonText, Dictionary<string, string> target)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(jsonText);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
            {
                string value = prop.Value.ValueKind switch
                {
                    JsonValueKind.String => prop.Value.GetString() ?? string.Empty,
                    JsonValueKind.Number => prop.Value.GetRawText(),
                    JsonValueKind.True => "true",
                    JsonValueKind.False => "false",
                    JsonValueKind.Array => string.Join(',', prop.Value.EnumerateArray()
                        .Where(e => e.ValueKind == JsonValueKind.String)
                        .Select(e => e.GetString())),
                    _ => string.Empty
                };
                if (!string.IsNullOrWhiteSpace(value))
                {
                    target[prop.Name] = value.Trim();
                }
            }
        }
        catch
        {
            // Ignore malformed JSON in plugin payload.
        }
    }

    private static Dictionary<string, object?>? TryParseTuicUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string userInfo = UnescapeUriComponentSafe(uri.UserInfo);
        int colonIdx = userInfo.IndexOf(':');
        if (colonIdx <= 0)
        {
            return null;
        }

        string uuid = userInfo[..colonIdx];
        string password = userInfo[(colonIdx + 1)..];
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(server) || port <= 0)
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query, plusAsSpace: false);
        string name = ExtractFragmentName(uri, $"{server}:{port}");

        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "tuic",
            ["server"] = server,
            ["port"] = port,
            ["uuid"] = uuid,
            ["password"] = password,
            ["udp"] = true
        };

        string sni = GetParam(q, "sni");
        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy["sni"] = sni;
        }

        string cc = GetParam(q, "congestion_control");
        if (!string.IsNullOrWhiteSpace(cc))
        {
            proxy["congestion-controller"] = cc;
        }

        string relayMode = GetParam(q, "udp_relay_mode");
        if (!string.IsNullOrWhiteSpace(relayMode))
        {
            proxy["udp-relay-mode"] = relayMode;
        }

        if (IsTruthyParam(q, "allow_insecure") || IsTruthyParam(q, "insecure"))
        {
            proxy["skip-cert-verify"] = true;
        }

        ApplyAlpnParam(proxy, q);
        ApplyAntiDpiUriParams(proxy, q);
        return proxy;
    }

    private static Dictionary<string, object?>? TryParseAnyTlsUri(string line)
    {
        if (!TrySplitAuthorityUri(line, "anytls://", plusAsSpace: false, out string rawUserInfo, out string hostPort, out Dictionary<string, string> q, out string fragment))
        {
            return null;
        }

        if (!TrySplitHostPort(hostPort, out string server, out int port, defaultPort: 443))
        {
            return null;
        }

        string password;
        int colonIdx = rawUserInfo.IndexOf(':');
        if (colonIdx >= 0)
        {
            password = UnescapeUriComponentSafe(rawUserInfo[(colonIdx + 1)..]);
            if (string.IsNullOrWhiteSpace(password))
            {
                password = UnescapeUriComponentSafe(rawUserInfo[..colonIdx]);
            }
        }
        else
        {
            password = UnescapeUriComponentSafe(rawUserInfo);
        }

        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(server))
        {
            return null;
        }

        string name = string.IsNullOrWhiteSpace(fragment) ? $"{server}:{port}" : fragment;
        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "anytls",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = !q.TryGetValue("udp", out string? udpRaw) || !TryParseBoolValue(udpRaw, out bool udpVal) || udpVal
        };

        string sni = GetParam(q, "sni");
        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy["sni"] = sni;
        }

        if (IsTruthyParam(q, "insecure") || IsTruthyParam(q, "allowInsecure"))
        {
            proxy["skip-cert-verify"] = true;
        }

        string certFp = GetFirstNonEmptyParam(q, "hpkp", "pcs", "fingerprint");
        if (!string.IsNullOrWhiteSpace(certFp))
        {
            proxy["fingerprint"] = certFp;
        }

        string clientFp = GetFirstNonEmptyParam(q, "client-fingerprint", "fp");
        if (!string.IsNullOrWhiteSpace(clientFp))
        {
            proxy["client-fingerprint"] = clientFp;
        }

        if (TryGetIntParam(q, "idle-session-check-interval", out int checkInterval) ||
            TryGetIntParam(q, "idle_session_check_interval", out checkInterval))
        {
            if (checkInterval > 0)
            {
                proxy["idle-session-check-interval"] = checkInterval;
            }
        }

        if (TryGetIntParam(q, "idle-session-timeout", out int idleTimeout) ||
            TryGetIntParam(q, "idle_session_timeout", out idleTimeout))
        {
            if (idleTimeout > 0)
            {
                proxy["idle-session-timeout"] = idleTimeout;
            }
        }

        if (TryGetIntParam(q, "min-idle-session", out int minIdle) ||
            TryGetIntParam(q, "min_idle_session", out minIdle))
        {
            if (minIdle >= 0)
            {
                proxy["min-idle-session"] = minIdle;
            }
        }

        if (IsTruthyParam(q, "disable-reuse") || IsTruthyParam(q, "disable_reuse"))
        {
            proxy["disable-reuse"] = true;
        }

        ApplyAlpnParam(proxy, q);
        ApplyAntiDpiUriParams(proxy, q);
        return proxy;
    }

    private static Dictionary<string, object?>? TryParseWireGuardUri(string line)
    {
        string prefix = line.StartsWith("wireguard://", StringComparison.OrdinalIgnoreCase)
            ? "wireguard://"
            : line.StartsWith("wg://", StringComparison.OrdinalIgnoreCase)
                ? "wg://"
                : string.Empty;
        if (prefix.Length == 0)
        {
            return null;
        }

        if (!TrySplitAuthorityUri(line, prefix, plusAsSpace: false, out string rawUserInfo, out string hostPort, out Dictionary<string, string> q, out string fragment))
        {
            return null;
        }

        if (!TrySplitHostPort(hostPort, out string server, out int port))
        {
            return null;
        }

        string rawPrivateKey = !string.IsNullOrWhiteSpace(rawUserInfo)
            ? UnescapeUriComponentSafe(rawUserInfo)
            : GetFirstNonEmptyParam(q, "privatekey", "private-key", "private_key", "secretkey");
        string rawPublicKey = GetFirstNonEmptyParam(q, "publickey", "public-key", "public_key", "peerpublickey", "peer-public-key", "pbk");

        if (!TryNormalizeWireGuardKey(rawPrivateKey, out string privateKey) ||
            !TryNormalizeWireGuardKey(rawPublicKey, out string publicKey))
        {
            return null;
        }

        string? ipv4 = null;
        string? ipv6 = null;
        string addressParam = GetFirstNonEmptyParam(q, "address", "addresses", "ip", "local-address", "local_address");
        if (!string.IsNullOrWhiteSpace(addressParam))
        {
            foreach (string entry in addressParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string ipOnly = entry.Split('/')[0].Trim();
                if (!IPAddress.TryParse(ipOnly, out IPAddress? parsedIp))
                {
                    continue;
                }

                if (parsedIp.AddressFamily == AddressFamily.InterNetwork && ipv4 is null)
                {
                    ipv4 = entry;
                }
                else if (parsedIp.AddressFamily == AddressFamily.InterNetworkV6 && ipv6 is null)
                {
                    ipv6 = entry;
                }
            }
        }

        string explicitIpv6 = GetParam(q, "ipv6");
        if (ipv6 is null && !string.IsNullOrWhiteSpace(explicitIpv6))
        {
            string ipOnly = explicitIpv6.Split('/')[0].Trim();
            if (IPAddress.TryParse(ipOnly, out IPAddress? parsedIp6) && parsedIp6.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ipv6 = explicitIpv6;
            }
        }

        if (ipv4 is null && ipv6 is null)
        {
            return null;
        }

        string name = string.IsNullOrWhiteSpace(fragment) ? $"{server}:{port}" : fragment;
        Dictionary<string, object?> proxy = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "wireguard",
            ["server"] = server,
            ["port"] = port,
            ["private-key"] = privateKey,
            ["public-key"] = publicKey,
            ["udp"] = true
        };

        if (!string.IsNullOrWhiteSpace(ipv4))
        {
            proxy["ip"] = ipv4;
        }

        if (!string.IsNullOrWhiteSpace(ipv6))
        {
            proxy["ipv6"] = ipv6;
        }

        string rawPsk = GetFirstNonEmptyParam(q, "presharedkey", "pre-shared-key", "pre_shared_key", "psk");
        if (!string.IsNullOrWhiteSpace(rawPsk) && TryNormalizeWireGuardKey(rawPsk, out string psk))
        {
            proxy["pre-shared-key"] = psk;
        }

        string reservedRaw = GetParam(q, "reserved");
        if (!string.IsNullOrWhiteSpace(reservedRaw) && TryParseWireGuardReserved(reservedRaw, out List<object?> reservedBytes))
        {
            proxy["reserved"] = reservedBytes;
        }

        if (TryGetIntParam(q, "mtu", out int mtu) && mtu is >= 576 and <= 65535)
        {
            proxy["mtu"] = mtu;
        }

        if ((TryGetIntParam(q, "keepalive", out int keepalive) ||
             TryGetIntParam(q, "persistent-keepalive", out keepalive) ||
             TryGetIntParam(q, "persistent_keepalive", out keepalive)) &&
            keepalive > 0)
        {
            proxy["persistent-keepalive"] = keepalive;
        }

        string dnsParam = GetParam(q, "dns");
        if (!string.IsNullOrWhiteSpace(dnsParam))
        {
            List<object?> dnsList = [.. dnsParam.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Cast<object?>()];
            if (dnsList.Count > 0)
            {
                proxy["dns"] = dnsList;
            }
        }

        if (IsTruthyParam(q, "remote-dns-resolve") || IsTruthyParam(q, "remote_dns_resolve"))
        {
            proxy["remote-dns-resolve"] = true;
        }

        Dictionary<string, object?> awgOpts = ParseAmneziaWgParams(q);
        if (awgOpts.Count > 0)
        {
            proxy["amnezia-wg-option"] = awgOpts;
        }

        return proxy;
    }

    private static List<Dictionary<string, object?>> TryParseMieruUri(string line)
    {
        List<Dictionary<string, object?>> result = [];
        if (!TrySplitAuthorityUriRaw(line, "mierus://", out string rawUserInfo, out string hostPort, out string rawQuery, out string fragment))
        {
            return result;
        }

        string trimmedHostPort = hostPort.Trim().TrimEnd('/');
        string server;
        if (trimmedHostPort.StartsWith('['))
        {
            int closing = trimmedHostPort.IndexOf(']');
            server = closing > 1 ? trimmedHostPort[1..closing] : string.Empty;
        }
        else
        {
            int lastColon = trimmedHostPort.LastIndexOf(':');
            if (lastColon > 0 &&
                trimmedHostPort.IndexOf(':') == lastColon &&
                int.TryParse(trimmedHostPort[(lastColon + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out _))
            {
                server = trimmedHostPort[..lastColon];
            }
            else
            {
                server = trimmedHostPort;
            }
        }

        int colonIdx = rawUserInfo.IndexOf(':');
        if (string.IsNullOrWhiteSpace(server) || colonIdx <= 0)
        {
            return result;
        }

        string username = UnescapeUriComponentSafe(rawUserInfo[..colonIdx]);
        string password = UnescapeUriComponentSafe(rawUserInfo[(colonIdx + 1)..]);
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            return result;
        }

        List<string> ports = [];
        List<string> protocols = [];
        Dictionary<string, string> singleParams = new(StringComparer.OrdinalIgnoreCase);

        foreach (string pair in rawQuery.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string k = UnescapeUriComponentSafe(pair[..eq]);
            string v = UnescapeUriComponentSafe(pair[(eq + 1)..]);
            if (k.Equals("port", StringComparison.OrdinalIgnoreCase))
            {
                ports.Add(v.Trim());
            }
            else if (k.Equals("protocol", StringComparison.OrdinalIgnoreCase))
            {
                protocols.Add(v.Trim().ToUpperInvariant());
            }
            else
            {
                singleParams[k] = v.Trim();
            }
        }

        if (ports.Count == 0 || ports.Count != protocols.Count)
        {
            return result;
        }

        string baseName = !string.IsNullOrWhiteSpace(fragment)
            ? fragment
            : GetParam(singleParams, "profile");
        if (string.IsNullOrWhiteSpace(baseName))
        {
            baseName = server;
        }

        string multiplexing = GetParam(singleParams, "multiplexing");
        string handshakeMode = GetParam(singleParams, "handshake-mode");
        string trafficPattern = GetParam(singleParams, "traffic-pattern");

        for (int i = 0; i < ports.Count; i++)
        {
            string portSpec = ports[i];
            string transport = protocols[i];
            if (transport is not ("TCP" or "UDP"))
            {
                continue;
            }

            Dictionary<string, object?> mieru = new(StringComparer.Ordinal)
            {
                ["name"] = ports.Count == 1 && !string.IsNullOrWhiteSpace(fragment)
                    ? fragment
                    : $"{baseName}:{portSpec}/{transport}",
                ["type"] = "mieru",
                ["server"] = server,
                ["transport"] = transport,
                ["udp"] = true,
                ["username"] = username,
                ["password"] = password
            };

            if (portSpec.Contains('-', StringComparison.Ordinal))
            {
                mieru["port-range"] = portSpec;
            }
            else if (int.TryParse(portSpec, NumberStyles.Integer, CultureInfo.InvariantCulture, out int portNum) &&
                     portNum is >= 1 and <= 65535)
            {
                mieru["port"] = portNum;
            }
            else
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(multiplexing))
            {
                mieru["multiplexing"] = multiplexing;
            }

            if (!string.IsNullOrWhiteSpace(handshakeMode))
            {
                mieru["handshake-mode"] = handshakeMode;
            }

            if (!string.IsNullOrWhiteSpace(trafficPattern))
            {
                mieru["traffic-pattern"] = trafficPattern;
            }

            result.Add(mieru);
        }

        return result;
    }

    private static bool TryNormalizeWireGuardKey(string raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string candidate = raw.Trim()
            .Replace(' ', '+')
            .Replace('-', '+')
            .Replace('_', '/');
        int mod = candidate.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            candidate = candidate.PadRight(candidate.Length + (4 - mod), '=');
        }

        try
        {
            byte[] decoded = Convert.FromBase64String(candidate);
            if (decoded.Length != 32)
            {
                return false;
            }

            normalized = Convert.ToBase64String(decoded);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryParseWireGuardReserved(string raw, out List<object?> bytes)
    {
        bytes = [];
        string trimmed = raw.Trim();
        if (trimmed.Contains(',', StringComparison.Ordinal))
        {
            string[] parts = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length != 3)
            {
                return false;
            }

            foreach (string part in parts)
            {
                if (!byte.TryParse(part, NumberStyles.Integer, CultureInfo.InvariantCulture, out byte b))
                {
                    bytes.Clear();
                    return false;
                }

                bytes.Add((int)b);
            }

            return true;
        }

        string b64 = trimmed.Replace(' ', '+').Replace('-', '+').Replace('_', '/');
        int mod = b64.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            b64 = b64.PadRight(b64.Length + (4 - mod), '=');
        }

        try
        {
            byte[] decoded = Convert.FromBase64String(b64);
            if (decoded.Length != 3)
            {
                return false;
            }

            bytes.Add((int)decoded[0]);
            bytes.Add((int)decoded[1]);
            bytes.Add((int)decoded[2]);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static Dictionary<string, object?> ParseAmneziaWgParams(Dictionary<string, string> q)
    {
        Dictionary<string, object?> awg = new(StringComparer.Ordinal);
        foreach (string intKey in new[] { "jc", "jmin", "jmax", "s1", "s2", "s3", "s4" })
        {
            if (TryGetIntParam(q, intKey, out int val) && val >= 0)
            {
                awg[intKey] = val;
            }
        }

        foreach (string strKey in new[] { "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5" })
        {
            string val = GetParam(q, strKey);
            if (!string.IsNullOrWhiteSpace(val))
            {
                awg[strKey] = val;
            }
        }

        return awg;
    }

    private static void ApplyTransportParams(Dictionary<string, object?> proxy, Dictionary<string, string> q)
    {
        string net = GetParam(q, "type").ToLowerInvariant();
        string headerType = GetParam(q, "headerType").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(net) || net == "raw")
        {
            return;
        }

        if (net == "tcp")
        {
            if (headerType == "http")
            {
                proxy["network"] = "http";
                Dictionary<string, object?> httpOpts = new(StringComparer.Ordinal);
                string path = GetParam(q, "path");
                httpOpts["path"] = new List<object?> { string.IsNullOrWhiteSpace(path) ? "/" : path };
                string method = GetParam(q, "method");
                if (!string.IsNullOrWhiteSpace(method))
                {
                    httpOpts["method"] = method;
                }

                string host = GetParam(q, "host");
                if (!string.IsNullOrWhiteSpace(host))
                {
                    httpOpts["headers"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                    {
                        ["Host"] = new List<object?> { host }
                    };
                }

                proxy["http-opts"] = httpOpts;
            }

            return;
        }

        if (net is "xhttp" or "splithttp")
        {
            proxy["network"] = "xhttp";
            Dictionary<string, object?> xhttpOpts = new(StringComparer.Ordinal);
            string path = GetParam(q, "path");
            if (!string.IsNullOrWhiteSpace(path))
            {
                xhttpOpts["path"] = path;
            }

            string host = GetParam(q, "host");
            if (!string.IsNullOrWhiteSpace(host))
            {
                xhttpOpts["host"] = host;
            }

            string mode = GetParam(q, "mode");
            if (!string.IsNullOrWhiteSpace(mode))
            {
                xhttpOpts["mode"] = mode;
            }

            string extra = GetParam(q, "extra");
            if (!string.IsNullOrWhiteSpace(extra))
            {
                ApplyXhttpExtraJson(extra, xhttpOpts);
            }

            if (xhttpOpts.Count > 0)
            {
                proxy["xhttp-opts"] = xhttpOpts;
            }

            return;
        }

        if (net is "http" or "h2")
        {
            proxy["network"] = "h2";
            Dictionary<string, object?> h2Opts = new(StringComparer.Ordinal);
            string path = GetParam(q, "path");
            h2Opts["path"] = string.IsNullOrWhiteSpace(path) ? "/" : path;
            string host = GetParam(q, "host");
            if (!string.IsNullOrWhiteSpace(host))
            {
                h2Opts["host"] = new List<object?> { host };
            }

            proxy["h2-opts"] = h2Opts;
            return;
        }

        proxy["network"] = net;
        if (net == "ws")
        {
            Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal);
            string path = GetParam(q, "path");
            if (!string.IsNullOrWhiteSpace(path))
            {
                wsOpts["path"] = path;
            }

            string host = GetParam(q, "host");
            if (!string.IsNullOrWhiteSpace(host))
            {
                wsOpts["headers"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["Host"] = host };
            }

            if (TryGetIntParam(q, "ed", out int maxEarlyData) && maxEarlyData > 0)
            {
                wsOpts["max-early-data"] = maxEarlyData;
                string earlyHeader = GetParam(q, "eh");
                wsOpts["early-data-header-name"] = string.IsNullOrWhiteSpace(earlyHeader)
                    ? "Sec-WebSocket-Protocol"
                    : earlyHeader;
            }

            if (wsOpts.Count > 0)
            {
                proxy["ws-opts"] = wsOpts;
            }
        }
        else if (net == "grpc")
        {
            string serviceName = GetParam(q, "serviceName");
            if (!string.IsNullOrWhiteSpace(serviceName))
            {
                proxy["grpc-opts"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["grpc-service-name"] = serviceName
                };
            }
        }
        else if (net == "httpupgrade")
        {
            Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal) { ["v2ray-http-upgrade"] = true };
            string path = GetParam(q, "path");
            if (!string.IsNullOrWhiteSpace(path))
            {
                wsOpts["path"] = path;
            }

            string host = GetParam(q, "host");
            if (!string.IsNullOrWhiteSpace(host))
            {
                wsOpts["headers"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["Host"] = host };
            }

            if (TryGetIntParam(q, "ed", out int edVal) && edVal > 0)
            {
                wsOpts["v2ray-http-upgrade-fast-open"] = true;
            }

            proxy["network"] = "ws";
            proxy["ws-opts"] = wsOpts;
        }
    }

    private static void ApplyXhttpExtraJson(string extraJson, Dictionary<string, object?> opts)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(extraJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            JsonElement root = doc.RootElement;

            static Dictionary<string, object?>? ReadStringMap(JsonElement obj, string propName)
            {
                if (!obj.TryGetProperty(propName, out JsonElement el) || el.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                Dictionary<string, object?> map = new(StringComparer.Ordinal);
                foreach (JsonProperty p in el.EnumerateObject())
                {
                    string val = p.Value.ValueKind == JsonValueKind.String
                        ? p.Value.GetString() ?? string.Empty
                        : p.Value.GetRawText();
                    if (!string.IsNullOrEmpty(val))
                    {
                        map[p.Name] = val;
                    }
                }

                return map.Count > 0 ? map : null;
            }

            static Dictionary<string, object?>? MapXmux(JsonElement xmuxEl)
            {
                if (xmuxEl.ValueKind != JsonValueKind.Object)
                {
                    return null;
                }

                Dictionary<string, object?> reuse = new(StringComparer.Ordinal);
                void CopyRangeOrString(string src, string dst)
                {
                    string val = GetJsonString(xmuxEl, src).Trim();
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        reuse[dst] = val;
                    }
                }

                CopyRangeOrString("maxConnections", "max-connections");
                CopyRangeOrString("maxConcurrency", "max-concurrency");
                CopyRangeOrString("cMaxReuseTimes", "c-max-reuse-times");
                CopyRangeOrString("hMaxRequestTimes", "h-max-request-times");
                CopyRangeOrString("hMaxReusableSecs", "h-max-reusable-secs");
                int keepAlive = GetJsonInt(xmuxEl, "hKeepAlivePeriod");
                if (keepAlive > 0)
                {
                    reuse["h-keep-alive-period"] = keepAlive;
                }

                return reuse.Count > 0 ? reuse : null;
            }

            if (ReadStringMap(root, "headers") is { } headers)
            {
                opts["headers"] = headers;
            }

            if (root.TryGetProperty("noGRPCHeader", out JsonElement noGrpc) && noGrpc.ValueKind == JsonValueKind.True)
            {
                opts["no-grpc-header"] = true;
            }

            void CopyStr(string src, string dst)
            {
                string val = GetJsonString(root, src).Trim();
                if (!string.IsNullOrWhiteSpace(val))
                {
                    opts[dst] = val;
                }
            }

            CopyStr("xPaddingBytes", "x-padding-bytes");
            if (root.TryGetProperty("xPaddingObfsMode", out JsonElement obfsMode) &&
                obfsMode.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                opts["x-padding-obfs-mode"] = obfsMode.GetBoolean();
            }

            CopyStr("xPaddingKey", "x-padding-key");
            CopyStr("xPaddingHeader", "x-padding-header");
            CopyStr("xPaddingPlacement", "x-padding-placement");
            CopyStr("xPaddingMethod", "x-padding-method");
            CopyStr("uplinkHTTPMethod", "uplink-http-method");

            string sessionPlacement = GetJsonString(root, "sessionIDPlacement").Trim();
            if (string.IsNullOrWhiteSpace(sessionPlacement))
            {
                sessionPlacement = GetJsonString(root, "sessionPlacement").Trim();
            }

            if (!string.IsNullOrWhiteSpace(sessionPlacement))
            {
                opts["session-placement"] = sessionPlacement;
            }

            string sessionKey = GetJsonString(root, "sessionIDKey").Trim();
            if (string.IsNullOrWhiteSpace(sessionKey))
            {
                sessionKey = GetJsonString(root, "sessionKey").Trim();
            }

            if (!string.IsNullOrWhiteSpace(sessionKey))
            {
                opts["session-key"] = sessionKey;
            }

            CopyStr("sessionIDTable", "session-table");
            CopyStr("sessionIDLength", "session-length");
            CopyStr("seqPlacement", "seq-placement");
            CopyStr("seqKey", "seq-key");
            CopyStr("uplinkDataPlacement", "uplink-data-placement");
            CopyStr("uplinkDataKey", "uplink-data-key");
            CopyStr("uplinkChunkSize", "uplink-chunk-size");
            CopyStr("scMaxEachPostBytes", "sc-max-each-post-bytes");
            CopyStr("scMinPostsIntervalMs", "sc-min-posts-interval-ms");

            if (root.TryGetProperty("xmux", out JsonElement xmuxEl) && MapXmux(xmuxEl) is { } reuse)
            {
                opts["reuse-settings"] = reuse;
            }

            if (root.TryGetProperty("downloadSettings", out JsonElement dsEl) && dsEl.ValueKind == JsonValueKind.Object)
            {
                Dictionary<string, object?> ds = new(StringComparer.Ordinal);
                string dsAddr = GetJsonString(dsEl, "address").Trim();
                if (!string.IsNullOrWhiteSpace(dsAddr))
                {
                    ds["server"] = dsAddr;
                }

                int dsPort = GetJsonInt(dsEl, "port");
                if (dsPort is > 0 and <= 65535)
                {
                    ds["port"] = dsPort;
                }

                string dsSec = GetJsonString(dsEl, "security").Trim().ToLowerInvariant();
                if (dsSec is "tls" or "reality")
                {
                    ds["tls"] = true;
                    if (dsEl.TryGetProperty("tlsSettings", out JsonElement tlsEl) && tlsEl.ValueKind == JsonValueKind.Object)
                    {
                        string sn = GetJsonString(tlsEl, "serverName").Trim();
                        if (!string.IsNullOrWhiteSpace(sn)) ds["servername"] = sn;
                        string fp = GetJsonString(tlsEl, "fingerprint").Trim();
                        if (!string.IsNullOrWhiteSpace(fp)) ds["client-fingerprint"] = fp;
                        if (tlsEl.TryGetProperty("alpn", out JsonElement alpnEl) && alpnEl.ValueKind == JsonValueKind.Array)
                        {
                            List<object?> alpnList = [.. alpnEl.EnumerateArray()
                                .Where(a => a.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(a.GetString()))
                                .Select(a => (object?)a.GetString()!.Trim())];
                            if (alpnList.Count > 0) ds["alpn"] = alpnList;
                        }

                        if (tlsEl.TryGetProperty("allowInsecure", out JsonElement insEl) && insEl.ValueKind == JsonValueKind.True)
                        {
                            ds["skip-cert-verify"] = true;
                        }
                    }

                    if (dsSec == "reality" &&
                        dsEl.TryGetProperty("realitySettings", out JsonElement realEl) &&
                        realEl.ValueKind == JsonValueKind.Object)
                    {
                        Dictionary<string, object?> rOpts = new(StringComparer.Ordinal);
                        string pk = GetJsonString(realEl, "publicKey").Trim();
                        if (!string.IsNullOrWhiteSpace(pk)) rOpts["public-key"] = pk;
                        string sid = GetJsonString(realEl, "shortId").Trim();
                        if (!string.IsNullOrWhiteSpace(sid)) rOpts["short-id"] = sid;
                        string sn = GetJsonString(realEl, "serverName").Trim();
                        if (!string.IsNullOrWhiteSpace(sn) && !ds.ContainsKey("servername")) ds["servername"] = sn;
                        string fp = GetJsonString(realEl, "fingerprint").Trim();
                        if (!string.IsNullOrWhiteSpace(fp) && !ds.ContainsKey("client-fingerprint")) ds["client-fingerprint"] = fp;
                        if (rOpts.Count > 0) ds["reality-opts"] = rOpts;
                    }
                }

                if (dsEl.TryGetProperty("xhttpSettings", out JsonElement xhEl) && xhEl.ValueKind == JsonValueKind.Object)
                {
                    string dsPath = GetJsonString(xhEl, "path").Trim();
                    if (!string.IsNullOrWhiteSpace(dsPath)) ds["path"] = dsPath;
                    string dsHost = GetJsonString(xhEl, "host").Trim();
                    if (!string.IsNullOrWhiteSpace(dsHost)) ds["host"] = dsHost;
                    if (ReadStringMap(xhEl, "headers") is { } dsHeaders) ds["headers"] = dsHeaders;
                    if (xhEl.TryGetProperty("extra", out JsonElement dsExtra) &&
                        dsExtra.ValueKind == JsonValueKind.Object &&
                        dsExtra.TryGetProperty("xmux", out JsonElement dsXmux) &&
                        MapXmux(dsXmux) is { } dsReuse)
                    {
                        ds["reuse-settings"] = dsReuse;
                    }
                }

                if (ds.Count > 0)
                {
                    opts["download-settings"] = ds;
                }
            }
        }
        catch
        {
            // Ignore malformed extra JSON; keep core xhttp-opts intact.
        }
    }

    private static void ApplyAlpnParam(Dictionary<string, object?> proxy, Dictionary<string, string> q)
    {
        string alpn = GetParam(q, "alpn");
        if (string.IsNullOrWhiteSpace(alpn))
        {
            return;
        }

        List<object?> list = [.. alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Cast<object?>()];
        if (list.Count > 0)
        {
            proxy["alpn"] = list;
        }
    }

    private static void ApplyAntiDpiUriParams(Dictionary<string, object?> proxy, Dictionary<string, string> q)
    {
        string proto = proxy.GetValueOrDefault("type")?.ToString() ?? string.Empty;

        // 1. ECH (Encrypted Client Hello)
        if (!proxy.ContainsKey("ech-opts") && AntiDpiSettings.SupportsEch(proto, proxy, out bool insidePluginOpts) && !insidePluginOpts)
        {
            string echRaw = GetParam(q, "ech");
            string echConfigParam = GetFirstNonEmptyParam(q, "ech-config", "ech_config");
            string echQueryParam = GetFirstNonEmptyParam(q, "ech-query-server-name", "ech_query_server_name", "ech-sni");

            if (!string.IsNullOrWhiteSpace(echRaw) || !string.IsNullOrWhiteSpace(echConfigParam) || !string.IsNullOrWhiteSpace(echQueryParam))
            {
                bool explicitlyDisabled = TryParseBoolValue(echRaw, out bool echFlag) && !echFlag &&
                                          string.IsNullOrWhiteSpace(echConfigParam) &&
                                          string.IsNullOrWhiteSpace(echQueryParam);
                if (!explicitlyDisabled)
                {
                    Dictionary<string, object?> echOpts = new(StringComparer.Ordinal) { ["enable"] = true };
                    if (AntiDpiSettings.TryNormalizeEchConfig(echConfigParam, out string normCfg, out _) && !string.IsNullOrEmpty(normCfg))
                    {
                        echOpts["config"] = normCfg;
                    }
                    else if (AntiDpiSettings.TryNormalizeEchQueryServerName(echQueryParam, out string normQuery, out _) && !string.IsNullOrEmpty(normQuery))
                    {
                        echOpts["query-server-name"] = normQuery;
                    }
                    else if (!string.IsNullOrWhiteSpace(echRaw) && !TryParseBoolValue(echRaw, out _))
                    {
                        // Handle both Xray/Sing-box formats: "cloudflare-ech.com", "cloudflare-ech.com+https://1.1.1.1/dns-query", or Base64 ECHConfigList.
                        string echCandidate = echRaw.Split('+', 2, StringSplitOptions.TrimEntries)[0];
                        if (AntiDpiSettings.TryNormalizeEchQueryServerName(echCandidate, out string domainQuery, out _) && !string.IsNullOrEmpty(domainQuery))
                        {
                            echOpts["query-server-name"] = domainQuery;
                        }
                        else if (AntiDpiSettings.TryNormalizeEchConfig(echRaw, out string b64Cfg, out _) && !string.IsNullOrEmpty(b64Cfg))
                        {
                            echOpts["config"] = b64Cfg;
                        }
                    }

                    proxy["ech-opts"] = echOpts;
                }
            }
        }

        // 2. TLS Fragmentation
        if (!proxy.ContainsKey("tls-fragment") && AntiDpiSettings.SupportsTlsFragment(proto, proxy))
        {
            string fragRaw = GetFirstNonEmptyParam(q, "tls-fragment", "fragment");
            string fragLenParam = GetFirstNonEmptyParam(q, "fragment-length", "fragment_length");
            string fragIntParam = GetFirstNonEmptyParam(q, "fragment-interval", "fragment_interval");
            if (!string.IsNullOrWhiteSpace(fragRaw) || !string.IsNullOrWhiteSpace(fragLenParam))
            {
                bool disabled = TryParseBoolValue(fragRaw, out bool fBool) && !fBool && string.IsNullOrWhiteSpace(fragLenParam);
                if (!disabled)
                {
                    string length = AntiDpiSettings.DefaultFragmentLength;
                    string interval = AntiDpiSettings.DefaultFragmentInterval;

                    if (!string.IsNullOrWhiteSpace(fragRaw) && !TryParseBoolValue(fragRaw, out _))
                    {
                        string[] parts = fragRaw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                        if (parts.Length >= 1 && AntiDpiSettings.TryNormalizeRange(parts[0], AntiDpiSettings.MinFragmentLength, AntiDpiSettings.MaxFragmentLength, out string parsedLen, out _))
                        {
                            length = parsedLen;
                        }

                        if (parts.Length >= 2 && AntiDpiSettings.TryNormalizeRange(parts[1], AntiDpiSettings.MinFragmentIntervalMs, AntiDpiSettings.MaxFragmentIntervalMs, out string parsedInt, out _))
                        {
                            interval = parsedInt;
                        }
                    }

                    if (AntiDpiSettings.TryNormalizeRange(fragLenParam, AntiDpiSettings.MinFragmentLength, AntiDpiSettings.MaxFragmentLength, out string explicitLen, out _))
                    {
                        length = explicitLen;
                    }

                    if (AntiDpiSettings.TryNormalizeRange(fragIntParam, AntiDpiSettings.MinFragmentIntervalMs, AntiDpiSettings.MaxFragmentIntervalMs, out string explicitInt, out _))
                    {
                        interval = explicitInt;
                    }

                    proxy["tls-fragment"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                    {
                        ["enabled"] = true,
                        ["length"] = length,
                        ["interval"] = interval
                    };
                }
            }
        }

        // 3. smux
        if (!proxy.ContainsKey("smux") && AntiDpiSettings.SupportsSmux(proto, proxy))
        {
            string smuxRaw = GetFirstNonEmptyParam(q, "smux", "mux");
            if (!string.IsNullOrWhiteSpace(smuxRaw))
            {
                bool isFalse = TryParseBoolValue(smuxRaw, out bool sBool) && !sBool;
                if (!isFalse)
                {
                    string smuxProto = AntiDpiSettings.IsValidSmuxProtocol(smuxRaw)
                        ? AntiDpiSettings.NormalizeSmuxProtocol(smuxRaw)
                        : AntiDpiSettings.SmuxProtocolH2Mux;
                    Dictionary<string, object?> smux = new(StringComparer.Ordinal)
                    {
                        ["enabled"] = true,
                        ["protocol"] = smuxProto,
                        ["max-connections"] = AntiDpiSettings.DefaultSmuxMaxConnections,
                        ["min-streams"] = 4,
                        ["padding"] = true
                    };
                    if (IsTruthyParam(q, "smux-only-tcp") || IsTruthyParam(q, "only-tcp"))
                    {
                        smux["only-tcp"] = true;
                    }

                    proxy["smux"] = smux;
                }
            }
        }
    }
    private static Dictionary<string, string> ParseQueryParams(string query, bool plusAsSpace = true)
    {
        Dictionary<string, string> result = new(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(query))
        {
            return result;
        }

        string trimmed = query.StartsWith('?') ? query[1..] : query;
        foreach (string pair in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string rawKey = plusAsSpace ? pair[..eq].Replace('+', ' ') : pair[..eq];
            string rawVal = plusAsSpace ? pair[(eq + 1)..].Replace('+', ' ') : pair[(eq + 1)..];
            string k = UnescapeUriComponentSafe(rawKey);
            string v = UnescapeUriComponentSafe(rawVal);
            result[k] = v;
        }

        return result;
    }

    private static string UnescapeUriComponentSafe(string raw)
    {
        try
        {
            return Uri.UnescapeDataString(raw);
        }
        catch
        {
            return raw;
        }
    }

    private static bool TrySplitAuthorityUri(
        string line,
        string schemePrefix,
        bool plusAsSpace,
        out string rawUserInfo,
        out string hostPort,
        out Dictionary<string, string> query,
        out string fragment)
    {
        query = new(StringComparer.OrdinalIgnoreCase);
        if (!TrySplitAuthorityUriRaw(line, schemePrefix, out rawUserInfo, out hostPort, out string rawQuery, out fragment))
        {
            return false;
        }

        query = ParseQueryParams(rawQuery, plusAsSpace);
        return true;
    }

    private static bool TrySplitAuthorityUriRaw(
        string line,
        string schemePrefix,
        out string rawUserInfo,
        out string hostPort,
        out string rawQuery,
        out string fragment)
    {
        rawUserInfo = string.Empty;
        hostPort = string.Empty;
        rawQuery = string.Empty;
        fragment = string.Empty;

        if (!line.StartsWith(schemePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string rest = line[schemePrefix.Length..].Trim();
        int hashIdx = rest.IndexOf('#');
        if (hashIdx >= 0)
        {
            fragment = UnescapeUriComponentSafe(rest[(hashIdx + 1)..]).Trim();
            rest = rest[..hashIdx];
        }

        int queryIdx = rest.IndexOf('?');
        if (queryIdx >= 0)
        {
            rawQuery = rest[(queryIdx + 1)..];
            rest = rest[..queryIdx];
        }

        int atIdx = rest.LastIndexOf('@');
        if (atIdx >= 0)
        {
            rawUserInfo = rest[..atIdx];
            string afterAt = rest[(atIdx + 1)..];
            int slashIdx = afterAt.IndexOf('/');
            hostPort = slashIdx >= 0 ? afterAt[..slashIdx] : afterAt;
        }
        else
        {
            int slashIdx = rest.IndexOf('/');
            hostPort = slashIdx >= 0 ? rest[..slashIdx] : rest;
        }

        return !string.IsNullOrWhiteSpace(hostPort);
    }

    private static string GetParam(Dictionary<string, string> q, string key) =>
        q.TryGetValue(key, out string? value) ? value.Trim() : string.Empty;

    private static string GetFirstNonEmptyParam(Dictionary<string, string> q, params string[] keys)
    {
        foreach (string key in keys)
        {
            string val = GetParam(q, key);
            if (!string.IsNullOrWhiteSpace(val))
            {
                return val;
            }
        }

        return string.Empty;
    }

    private static bool TryGetIntParam(Dictionary<string, string> q, string key, out int value)
    {
        value = 0;
        string raw = GetParam(q, key);
        return !string.IsNullOrWhiteSpace(raw) &&
               int.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static bool TryParseBoolValue(string raw, out bool value)
    {
        string trimmed = raw.Trim();
        if (trimmed == "1" || trimmed.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            value = true;
            return true;
        }

        if (trimmed == "0" || trimmed.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            value = false;
            return true;
        }

        value = false;
        return false;
    }

    private static bool IsTruthyParam(Dictionary<string, string> q, string key)
    {
        string val = GetParam(q, key);
        return val == "1" || val.Equals("true", StringComparison.OrdinalIgnoreCase);
    }

    private static string ExtractFragmentName(Uri uri, string fallback)
    {
        if (string.IsNullOrWhiteSpace(uri.Fragment) || uri.Fragment == "#")
        {
            return fallback;
        }

        string raw = uri.Fragment.StartsWith('#') ? uri.Fragment[1..] : uri.Fragment;
        string unescaped = UnescapeUriComponentSafe(raw).Trim();
        return string.IsNullOrWhiteSpace(unescaped) ? fallback : unescaped;
    }

    private static bool TrySplitHostPort(string hostPort, out string host, out int port, int defaultPort = 0)
    {
        host = string.Empty;
        port = 0;
        string trimmed = hostPort.Trim().TrimEnd('/');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return false;
        }

        if (trimmed.StartsWith('['))
        {
            int closingBracket = trimmed.IndexOf(']');
            if (closingBracket <= 1)
            {
                return false;
            }

            host = trimmed[1..closingBracket];
            string remainder = trimmed[(closingBracket + 1)..];
            if (string.IsNullOrEmpty(remainder))
            {
                if (defaultPort is > 0 and <= 65535)
                {
                    port = defaultPort;
                    return !string.IsNullOrWhiteSpace(host);
                }

                return false;
            }

            if (remainder[0] != ':' ||
                !int.TryParse(remainder[1..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) ||
                port is <= 0 or > 65535)
            {
                return false;
            }

            return !string.IsNullOrWhiteSpace(host);
        }

        int lastColon = trimmed.LastIndexOf(':');
        if (lastColon <= 0)
        {
            if (defaultPort is > 0 and <= 65535 && !trimmed.Contains(':', StringComparison.Ordinal))
            {
                host = trimmed;
                port = defaultPort;
                return !string.IsNullOrWhiteSpace(host);
            }

            return false;
        }

        if (lastColon == trimmed.Length - 1)
        {
            return false;
        }

        if (!int.TryParse(trimmed[(lastColon + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out port) ||
            port is <= 0 or > 65535)
        {
            return false;
        }

        host = trimmed[..lastColon].Trim('[', ']');
        return !string.IsNullOrWhiteSpace(host);
    }

    private static string GetJsonString(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out JsonElement val))
        {
            return string.Empty;
        }

        return val.ValueKind switch
        {
            JsonValueKind.String => val.GetString() ?? string.Empty,
            JsonValueKind.Number => val.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => string.Empty
        };
    }

    private static int GetJsonInt(JsonElement obj, string prop)
    {
        if (!obj.TryGetProperty(prop, out JsonElement val))
        {
            return 0;
        }

        if (val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out int num))
        {
            return num;
        }

        if (val.ValueKind == JsonValueKind.String &&
            int.TryParse(val.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
        {
            return parsed;
        }

        return 0;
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
                case "device_limit":
                case "devicelimit":
                case "hwid_limit":
                case "hwidlimit":
                case "max_devices":
                case "devices_limit":
                case "limit_devices":
                    if (val is > 0 and <= 1000)
                    {
                        meta.DeviceLimit = (int)val;
                    }
                    break;
                case "devices":
                case "active_devices":
                case "hwid_count":
                case "device_count":
                case "used_devices":
                    if (val is >= 0 and <= 1000)
                    {
                        meta.ActiveDevices = (int)val;
                    }
                    break;
            }
        }
    }

    public static string? SanitizeExternalUrl(string? raw, bool allowTelegram = false)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string candidate = DecodeProfileTitle(raw).Trim();
        if (candidate.Length is 0 or > 2048 || candidate.Any(char.IsControl))
        {
            return null;
        }

        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string scheme = uri.Scheme.ToLowerInvariant();
        bool allowedScheme = scheme is "https" or "http" || (allowTelegram && scheme == "tg");
        if (!allowedScheme || !string.IsNullOrEmpty(uri.UserInfo))
        {
            return null;
        }

        if (scheme == "tg")
        {
            if (string.IsNullOrWhiteSpace(uri.Host) || candidate.Any(char.IsWhiteSpace))
            {
                return null;
            }

            string path = uri.AbsolutePath is "/" or "" ? string.Empty : uri.AbsolutePath;
            return $"tg://{uri.Host}{path}{uri.Query}";
        }

        if (scheme is "http" or "https")
        {
            if (string.IsNullOrWhiteSpace(uri.Host) ||
                uri.IsLoopback ||
                uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
        }

        return uri.AbsoluteUri;
    }

    public static string? SanitizeRenewLabel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string decoded = DecodeProfileTitle(raw).Trim();
        if (decoded.Length == 0 ||
            decoded.Any(char.IsControl) ||
            decoded.Contains("://", StringComparison.Ordinal))
        {
            return null;
        }

        return decoded.Length > 32 ? decoded[..32].Trim() : decoded;
    }

    public static void ApplyResponseHeaders(
        IEnumerable<KeyValuePair<string, IEnumerable<string>>> rawHeaders,
        SubscriptionMeta meta,
        string? yamlTitle = null,
        string? yamlAnnounce = null,
        string? contentDispositionFileName = null,
        SubscriptionMeta? yamlMeta = null)
    {
        Dictionary<string, string> map = new(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, IEnumerable<string>> kv in rawHeaders)
        {
            string joined = string.Join("; ", kv.Value).Trim();
            if (!string.IsNullOrEmpty(joined))
            {
                map[kv.Key] = joined;
            }
        }

        string? FirstHeader(params string[] names)
        {
            foreach (string name in names)
            {
                if (map.TryGetValue(name, out string? v) && !string.IsNullOrWhiteSpace(v))
                {
                    return v.Trim();
                }
            }

            return null;
        }

        if (FirstHeader("Subscription-Userinfo", "flclashx-userinfo") is { } userInfo)
        {
            ParseUserInfoHeader(userInfo, meta);
        }

        if (FirstHeader("Profile-Title", "flclashx-servicename", "flclashx-title", "flclashx-profile-title", "flclashx-name") is { } profileTitle)
        {
            string decoded = DecodeProfileTitle(profileTitle);
            if (!string.IsNullOrWhiteSpace(decoded))
            {
                meta.Title = decoded;
            }
        }
        else if (!string.IsNullOrWhiteSpace(contentDispositionFileName))
        {
            meta.Title = Path.GetFileNameWithoutExtension(contentDispositionFileName.Trim('"'));
        }
        else if (FirstHeader("Content-Disposition") is { } cdRaw)
        {
            Match m = ContentDispositionFilenameRegex().Match(cdRaw);
            if (m.Success)
            {
                string fn = UnescapeUriComponentSafe(m.Groups[1].Value.Trim());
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

        if (FirstHeader("Announce", "flclashx-announce", "flclashx-announcement", "flclashx-message", "flclashx-notice") is { } announceHdr)
        {
            meta.AnnounceText = DecodeProfileTitle(announceHdr);
        }
        else if (!string.IsNullOrWhiteSpace(yamlAnnounce))
        {
            meta.AnnounceText = yamlAnnounce;
        }

        string? webPageRaw = FirstHeader(
            "flclashx-renew-url", "flclashx-refill-url", "flclashx-buy-url",
            "flclashx-payment-url", "flclashx-billing-url", "flclashx-web-page-url",
            "flclashx-webpage", "flclashx-url",
            "profile-web-page-url", "renew-url", "refill-url", "web-page-url", "payment-url");
        if (SanitizeExternalUrl(webPageRaw, allowTelegram: false) is { } sanitizedWebUrl)
        {
            meta.ProviderWebPageUrl = sanitizedWebUrl;
        }
        else if (SanitizeExternalUrl(yamlMeta?.ProviderWebPageUrl, allowTelegram: false) is { } yamlWebUrl)
        {
            meta.ProviderWebPageUrl = yamlWebUrl;
        }

        string? renewLabelRaw = FirstHeader(
            "flclashx-renew-title", "flclashx-renew-label", "flclashx-button-text", "flclashx-refill-title");
        if (SanitizeRenewLabel(renewLabelRaw) is { } cleanRenewLabel)
        {
            meta.RenewLabel = cleanRenewLabel;
        }

        string? supportRaw = FirstHeader("flclashx-support-url", "flclashx-support", "support-url");
        if (SanitizeExternalUrl(supportRaw, allowTelegram: true) is { } sanitizedSupport)
        {
            meta.SupportUrl = sanitizedSupport;
        }
        else if (SanitizeExternalUrl(yamlMeta?.SupportUrl, allowTelegram: true) is { } yamlSupport)
        {
            meta.SupportUrl = yamlSupport;
        }

        // Device limits & active count
        if (FirstHeader("flclashx-devices", "x-devices", "flclashx-hwids") is { } devicesSpec)
        {
            ApplyDeviceSpecHeader(devicesSpec, meta);
        }

        string[] deviceLimitHeaders =
        [
            "flclashx-device-limit", "flclashx-hwid-limit", "flclashx-max-devices", "flclashx-devices-limit",
            "hwid-device-limit", "x-device-limit", "device-limit", "max-devices", "x-hwid-limit"
        ];
        bool limitSetFromHeader = false;
        foreach (string headerName in deviceLimitHeaders)
        {
            string? limitHeader = FirstHeader(headerName);
            if (limitHeader is null)
            {
                continue;
            }

            if (!limitSetFromHeader &&
                int.TryParse(limitHeader, NumberStyles.Integer, CultureInfo.InvariantCulture, out int limitVal) &&
                limitVal is > 0 and <= 1000)
            {
                meta.DeviceLimit = limitVal;
                limitSetFromHeader = true;
            }
            else if (limitHeader.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                     limitHeader.Equals("exceeded", StringComparison.OrdinalIgnoreCase) ||
                     limitHeader.Equals("reached", StringComparison.OrdinalIgnoreCase))
            {
                meta.DeviceLimitReached = true;
            }
        }
        if (!limitSetFromHeader && yamlMeta?.DeviceLimit is > 0)
        {
            meta.DeviceLimit = yamlMeta.DeviceLimit;
        }

        string? activeHeader = FirstHeader(
            "flclashx-devices-used", "flclashx-active-devices", "flclashx-device-count", "flclashx-hwid-count",
            "x-devices-used", "x-active-devices", "x-hwid-count", "device-count");
        if (activeHeader is not null &&
            int.TryParse(activeHeader, NumberStyles.Integer, CultureInfo.InvariantCulture, out int activeVal) &&
            activeVal is >= 0 and <= 1000)
        {
            meta.ActiveDevices = activeVal;
        }
        else if (yamlMeta?.ActiveDevices is >= 0)
        {
            meta.ActiveDevices = yamlMeta.ActiveDevices;
        }

        string? limitReachedHeader = FirstHeader(
            "flclashx-hwid-limit-reached", "flclashx-device-limit-exceeded",
            "x-hwid-limit-reached", "x-device-limit-exceeded");
        if (limitReachedHeader is not null &&
            (limitReachedHeader == "1" ||
             limitReachedHeader.Equals("true", StringComparison.OrdinalIgnoreCase) ||
             limitReachedHeader.Equals("yes", StringComparison.OrdinalIgnoreCase)))
        {
            meta.DeviceLimitReached = true;
        }

        if (meta.DeviceLimit is > 0 && meta.ActiveDevices is > 0 && meta.ActiveDevices > meta.DeviceLimit)
        {
            meta.DeviceLimitReached = true;
        }

        string? updateIntervalRaw = FirstHeader("Profile-Update-Interval", "flclashx-update-interval");
        if (updateIntervalRaw is not null &&
            int.TryParse(updateIntervalRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intervalHours) &&
            intervalHours >= 1)
        {
            meta.SuggestedUpdateIntervalHours = SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(intervalHours);
        }

        string? refillRaw = FirstHeader("flclashx-refill-date", "refill-date");
        if (TryParseRefillUnix(refillRaw, out long refillUnix))
        {
            meta.RefillUnix = refillUnix;
        }
    }

    private static void ApplyDeviceSpecHeader(string raw, SubscriptionMeta meta)
    {
        string trimmed = raw.Trim();
        int slash = trimmed.IndexOf('/');
        if (slash > 0 && slash < trimmed.Length - 1)
        {
            if (int.TryParse(trimmed[..slash].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int used) &&
                int.TryParse(trimmed[(slash + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int limit) &&
                used is >= 0 and <= 1000 &&
                limit is > 0 and <= 1000)
            {
                meta.ActiveDevices = used;
                meta.DeviceLimit = limit;
            }

            return;
        }

        if (int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int single) &&
            single is >= 0 and <= 1000)
        {
            meta.ActiveDevices = single;
            return;
        }

        if (trimmed.Contains(',', StringComparison.Ordinal))
        {
            int count = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length;
            if (count is > 0 and <= 1000)
            {
                meta.ActiveDevices = count;
            }
        }
    }

    private static bool TryParseRefillUnix(string? raw, out long unixSeconds)
    {
        unixSeconds = 0;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long num) && num > 0)
        {
            unixSeconds = num > 10_000_000_000L ? num / 1000L : num;
            return true;
        }

        if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset dto))
        {
            long unix = dto.ToUnixTimeSeconds();
            if (unix > 0)
            {
                unixSeconds = unix;
                return true;
            }
        }

        return false;
    }

    private static SubscriptionMeta? TryExtractYamlMeta(string yaml)
    {
        if (string.IsNullOrWhiteSpace(yaml) || LooksLikeHtml(yaml))
        {
            return null;
        }

        string normalized = yaml.TrimStart('\uFEFF').Trim();
        YamlStream stream = new();
        try
        {
            using StringReader reader = new(normalized);
            stream.Load(reader);
        }
        catch
        {
            return null;
        }

        if (stream.Documents.Count == 0 || stream.Documents[0].RootNode is not YamlMappingNode root)
        {
            return null;
        }

        string? Scalar(params string[] keys)
        {
            foreach (string key in keys)
            {
                YamlNode? node = root.Children.FirstOrDefault(e =>
                    e.Key is YamlScalarNode ks && string.Equals(ks.Value, key, StringComparison.OrdinalIgnoreCase)).Value;
                if (node is YamlScalarNode { Value: string s } && !string.IsNullOrWhiteSpace(s))
                {
                    return s.Trim();
                }
            }

            return null;
        }

        SubscriptionMeta extra = new();
        bool any = false;

        if (SanitizeExternalUrl(Scalar("profile-web-page-url", "renew-url", "refill-url", "web-page-url"), allowTelegram: false) is { } webUrl)
        {
            extra.ProviderWebPageUrl = webUrl;
            any = true;
        }

        if (SanitizeExternalUrl(Scalar("support-url", "flclashx-support-url"), allowTelegram: true) is { } supportUrl)
        {
            extra.SupportUrl = supportUrl;
            any = true;
        }

        if (Scalar("device-limit", "hwid-device-limit", "hwid-limit", "flclashx-device-limit") is { } limitRaw &&
            int.TryParse(limitRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int limitVal) &&
            limitVal is > 0 and <= 1000)
        {
            extra.DeviceLimit = limitVal;
            any = true;
        }

        if (Scalar("active-devices", "devices-used", "flclashx-devices-used") is { } activeRaw &&
            int.TryParse(activeRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int activeVal) &&
            activeVal is >= 0 and <= 1000)
        {
            extra.ActiveDevices = activeVal;
            any = true;
        }

        return any ? extra : null;
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static string DecodeProfileTitle(string rawTitle)
    {
        if (string.IsNullOrWhiteSpace(rawTitle))
        {
            return string.Empty;
        }

        string trimmed = rawTitle.Trim();
        if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            string rawPayload = trimmed["base64:".Length..];
            StringBuilder compact = new(rawPayload.Length);
            foreach (char c in rawPayload)
            {
                if (!char.IsWhiteSpace(c))
                {
                    compact.Append(c switch
                    {
                        '-' => '+',
                        '_' => '/',
                        _ => c
                    });
                }
            }

            if (compact.Length == 0 || compact.Length % 4 == 1)
            {
                return trimmed;
            }

            int mod = compact.Length % 4;
            if (mod > 0)
            {
                compact.Append('=', 4 - mod);
            }

            try
            {
                byte[] bytes = Convert.FromBase64String(compact.ToString());
                string decoded = StrictUtf8.GetString(bytes).Trim();
                return decoded.Length > 0 ? decoded : trimmed;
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
        string? yamlAnnounce,
        SubscriptionMeta? yamlMeta = null)
    {
        string? cdFileName = contentHeaders.ContentDisposition?.FileNameStar;
        if (string.IsNullOrWhiteSpace(cdFileName))
        {
            cdFileName = contentHeaders.ContentDisposition?.FileName;
        }

        ApplyResponseHeaders(headers, meta, yamlTitle, yamlAnnounce, cdFileName, yamlMeta);
    }

    internal static bool IsDeviceLimitErrorResponse(HttpResponseMessage response, string? shortBody)
    {
        if (response.StatusCode is not (HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Conflict or HttpStatusCode.TooManyRequests))
        {
            return false;
        }

        foreach (string header in new[]
        {
            "flclashx-hwid-limit-reached", "flclashx-device-limit-exceeded",
            "x-hwid-limit-reached", "x-device-limit-exceeded"
        })
        {
            if (TryGetHeader(response.Headers, header, out string? v) && !string.IsNullOrWhiteSpace(v))
            {
                string norm = v.Trim();
                if (norm.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("1", StringComparison.Ordinal) ||
                    norm.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("exceeded", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("reached", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        // Capacity/hybrid headers like x-hwid-limit: 3 or flclashx-device-limit: 5 report the plan's
        // device quota even on unrelated 403/404/429 responses; only explicit status words mean exceeded.
        foreach (string header in new[]
        {
            "x-hwid-limit", "flclashx-hwid-limit",
            "x-device-limit", "flclashx-device-limit", "hwid-device-limit"
        })
        {
            if (TryGetHeader(response.Headers, header, out string? v) && !string.IsNullOrWhiteSpace(v))
            {
                string norm = v.Trim();
                if (norm.Equals("true", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("exceeded", StringComparison.OrdinalIgnoreCase) ||
                    norm.Equals("reached", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(shortBody))
        {
            string lower = shortBody.ToLowerInvariant();
            if (lower.Contains("hwid", StringComparison.Ordinal) &&
                (lower.Contains("limit", StringComparison.Ordinal) || lower.Contains("лимит", StringComparison.Ordinal)))
            {
                return true;
            }

            if (lower.Contains("device limit", StringComparison.Ordinal) ||
                lower.Contains("devices limit", StringComparison.Ordinal) ||
                lower.Contains("лимит устройств", StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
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

    private static IReadOnlyDictionary<string, string> BuildDeviceIdentityHeaders()
    {
        Dictionary<string, string> headers = new(StringComparer.OrdinalIgnoreCase);

        try
        {
            string? machineGuid = null;
            string? osVersion = Environment.OSVersion.Version.ToString();
            string? deviceModel = Environment.MachineName;

            if (OperatingSystem.IsWindows())
            {
                try
                {
                    using RegistryKey? cryptoKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                    machineGuid = cryptoKey?.GetValue("MachineGuid")?.ToString();
                }
                catch
                {
                    // Fallback below if registry is unavailable.
                }

                try
                {
                    using RegistryKey? verKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                    string? displayVer = verKey?.GetValue("DisplayVersion")?.ToString();
                    string? productName = verKey?.GetValue("ProductName")?.ToString();
                    if (!string.IsNullOrWhiteSpace(displayVer))
                    {
                        osVersion = displayVer.Trim();
                    }

                    if (!string.IsNullOrWhiteSpace(productName))
                    {
                        deviceModel = productName.Trim();
                    }
                }
                catch
                {
                    // Keep Environment fallbacks.
                }
            }

            string hwidSource = !string.IsNullOrWhiteSpace(machineGuid)
                ? machineGuid.Trim()
                : $"{Environment.MachineName}-{Environment.UserName}";

            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(hwidSource));
            string compactHwid = Convert.ToHexString(hash).ToLowerInvariant()[..16];

            headers["x-hwid"] = compactHwid;
            headers["x-device-os"] = "Windows";
            if (!string.IsNullOrWhiteSpace(osVersion))
            {
                headers["x-ver-os"] = osVersion;
            }

            if (!string.IsNullOrWhiteSpace(deviceModel))
            {
                headers["x-device-model"] = deviceModel;
            }
        }
        catch
        {
            // Never fail subscription refresh because of device header detection.
        }

        return headers;
    }

    private sealed record FetchStrategy(string? LocalBindIp, int? ProxyPort);
    private static async Task<(string Body, List<ServerNode> Nodes, string? Title, string? Announce, HttpResponseHeaders Headers, HttpContentHeaders ContentHeaders, SubscriptionMeta? YamlMeta)>
        FetchAndParseWithFallbackAsync(
            string url,
            int? localProxyPort,
            bool sendDeviceIdentity,
            string? regionalDnsPreset,
            CancellationToken ct)
    {
        List<FetchStrategy> attempts = [];
        bool loopback = Uri.TryCreate(url, UriKind.Absolute, out var sourceUri) && sourceUri.IsLoopback;

        // Strategy 1: Bind directly to physical uplink IPv4(s) to bypass any foreign VPN TUN that strict CDNs/WAFs may drop.
        try
        {
            List<AdapterCandidate> adapters = loopback ? [] : await HotspotNetworkAdvisor.ProbeAdaptersAsync(regionalDnsPreset, ct).ConfigureAwait(false);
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

        // Strategy 3: Local proxy fallback (own CarbonVPN mixedPort when core is running).
        if (!loopback && localProxyPort is > 0 and <= 65535)
        {
            attempts.Add(new FetchStrategy(null, localProxyPort));
        }

        Exception? lastException = null;
        bool receivedAnyHttp200 = false;
        bool receivedHtmlOnly = false;

        foreach (FetchStrategy strategy in attempts.Distinct())
        {
            using SocketsHttpHandler handler = CreateHandlerForStrategy(strategy);
            using HttpClient client = new(handler)
            {
                Timeout = TimeSpan.FromSeconds(15),
                MaxResponseContentBufferSize = 16 * 1024 * 1024
            };

            bool transportFailed = false;
            foreach (string userAgent in SubscriptionUserAgents)
            {
                try
                {
                    using HttpRequestMessage request = new(HttpMethod.Get, url);
                    request.Headers.TryAddWithoutValidation("User-Agent", userAgent);
                    if (sendDeviceIdentity)
                    {
                        foreach (KeyValuePair<string, string> kv in DeviceIdentityHeaders.Value)
                        {
                            request.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                        }
                    }

                    using HttpResponseMessage response = await client.SendAsync(request, ct).ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
                        string? errSnippet = null;
                        try
                        {
                            string rawErr = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                            errSnippet = rawErr.Length > 512 ? rawErr[..512] : rawErr;
                        }
                        catch
                        {
                            // Ignore body read failure on HTTP error.
                        }

                        if (IsDeviceLimitErrorResponse(response, errSnippet))
                        {
                            SubscriptionMeta partial = new() { DeviceLimitReached = true };
                            ApplyHeadersToMeta(response.Headers, response.Content.Headers, partial, null, null);
                            partial.DeviceLimitReached = true;
                            string limitMsg = partial.DeviceLimit is > 0
                                ? AppLocalization.F("sub.deviceLimitWithMax", partial.DeviceLimit)
                                : AppLocalization.T("sub.deviceLimitGeneric");
                            throw new SubscriptionDeviceLimitException(limitMsg, partial);
                        }

                        lastException = new HttpRequestException(
                            $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})",
                            null,
                            response.StatusCode);

                        // Some panels reject specific User-Agents with 400/403/406; try next UA before switching network strategy.
                        if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Forbidden or HttpStatusCode.NotAcceptable)
                        {
                            continue;
                        }

                        transportFailed = true;
                        break;
                    }

                    receivedAnyHttp200 = true;
                    string body = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    (List<ServerNode> nodes, string? title, string? announce) = ParseSubscriptionYaml(body);
                    if (nodes.Count > 0)
                    {
                        SubscriptionMeta? yamlMeta = TryExtractYamlMeta(body);
                        return (body, nodes, title, announce, response.Headers, response.Content.Headers, yamlMeta);
                    }

                    if (LooksLikeHtml(body))
                    {
                        receivedHtmlOnly = true;
                    }
                }
                catch (SubscriptionDeviceLimitException)
                {
                    throw;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    lastException = ex;
                    transportFailed = true;
                    break;
                }
            }

            // If we reached the server with HTTP 200 across all User-Agents and none returned nodes,
            // no need to keep trying other network interfaces for the same URL.
            if (receivedAnyHttp200 && !transportFailed)
            {
                break;
            }
        }

        if (receivedAnyHttp200)
        {
            string hint = receivedHtmlOnly
                ? "Subscription response did not contain any valid proxy nodes (server returned an HTML page)."
                : "Subscription response did not contain any valid proxy nodes.";
            throw new InvalidOperationException(hint);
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
                LastError = existing.LastError,
                ProviderWebPageUrl = existing.ProviderWebPageUrl,
                SupportUrl = existing.SupportUrl,
                RenewLabel = existing.RenewLabel,
                DeviceLimit = existing.DeviceLimit,
                ActiveDevices = existing.ActiveDevices,
                DeviceLimitReached = existing.DeviceLimitReached,
                SuggestedUpdateIntervalHours = existing.SuggestedUpdateIntervalHours,
                RefillUnix = existing.RefillUnix
            };

        if (!string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            meta.HasSourceUrl = true;
            meta.MaskedSourceUrl = ConfigStore.MaskUrl(subscriptionUrl);
        }

        return meta;
    }

    private static object? ConvertNode(YamlNode node, string? keyHint, ref int budget, int depth = 0)
    {
        if (--budget < 0 || depth > 32) throw new InvalidDataException();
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
                    dict[key] = ConvertNode(entry.Value, key, ref budget, depth + 1);
                }

                return dict;
            }
            case YamlSequenceNode sequence:
            {
                List<object?> list = [];
                foreach (YamlNode child in sequence.Children)
                {
                    list.Add(ConvertNode(child, keyHint, ref budget, depth + 1));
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
