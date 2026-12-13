using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;
using Microsoft.Win32;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Core.Services;

public sealed record SubscriptionLoadResult(
    List<ServerNode> Nodes,
    SubscriptionMeta Meta);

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
        "ports", "mport", "grpc-service-name"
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
        var (body, result) = await DownloadAsync(subscriptionUrl, localProxyPort, existingMeta, ct).ConfigureAwait(false);
        SaveCacheAtomic(body);
        return result;
    }

    internal static async Task<(string Body, SubscriptionLoadResult Result)> DownloadAsync(
        string subscriptionUrl, int? localProxyPort, SubscriptionMeta? existingMeta, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            throw new ArgumentException("Subscription URL is empty.", nameof(subscriptionUrl));
        }

        string trimmedUrl = subscriptionUrl.Trim();
        (string rawBody, List<ServerNode> nodes, string? parsedTitle, string? parsedAnnounce,
            HttpResponseHeaders headers, HttpContentHeaders contentHeaders) =
            await FetchAndParseWithFallbackAsync(trimmedUrl, localProxyPort, ct).ConfigureAwait(false);

        SubscriptionMeta meta = CloneMeta(existingMeta, trimmedUrl);
        meta.UpdatedAt = DateTimeOffset.UtcNow;
        meta.NodeCount = nodes.Count;
        meta.LastError = null;

        ApplyHeadersToMeta(headers, contentHeaders, meta, parsedTitle, parsedAnnounce);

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

        // 2. Plain-text proxy URI list (vless://, trojan://, hysteria2://, vmess://, ss://, tuic://)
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

        object? rootObj = ConvertNode(root, keyHint: null);
        if (rootObj is not Dictionary<string, object?> dict)
        {
            return ([], null, null);
        }

        string? title = TryGetDictValueIgnoreCase(dict, "profile-title", out object? tVal) && tVal is string ts && !string.IsNullOrWhiteSpace(ts)
            ? DecodeProfileTitle(ts)
            : null;
        string? announce = TryGetDictValueIgnoreCase(dict, "announce", out object? aVal) && aVal is string @as && !string.IsNullOrWhiteSpace(@as)
            ? @as.Trim()
            : null;

        if (!TryGetDictValueIgnoreCase(dict, "proxies", out object? proxiesObj) &&
            !TryGetDictValueIgnoreCase(dict, "proxy", out proxiesObj))
        {
            return ([], title, announce);
        }

        if (proxiesObj is not List<object?> rawList)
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

        List<ServerNode> nodes = NodeCatalog.ParseNodes(rawProxies, "YAML");
        return (nodes, title, announce);
    }

    private static bool TryGetDictValueIgnoreCase(Dictionary<string, object?> dict, string key, out object? value)
    {
        if (dict.TryGetValue(key, out value))
        {
            return true;
        }

        foreach (KeyValuePair<string, object?> kv in dict)
        {
            if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase))
            {
                value = kv.Value;
                return true;
            }
        }

        value = null;
        return false;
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

            Dictionary<string, object?>? parsed = TryParseProxyUri(rawLine);
            if (parsed is not null)
            {
                rawProxies.Add(parsed);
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
            _ => null
        };
    }

    private static Dictionary<string, object?>? TryParseVlessUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string uuid = Uri.UnescapeDataString(uri.UserInfo);
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(uuid) || string.IsNullOrWhiteSpace(server) || port <= 0)
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query);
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

            if (realityOpts.Count > 0)
            {
                proxy["reality-opts"] = realityOpts;
            }
        }

        ApplyTransportParams(proxy, q);
        return proxy;
    }

    private static Dictionary<string, object?>? TryParseTrojanUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string password = Uri.UnescapeDataString(uri.UserInfo);
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port;
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(server) || port <= 0)
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query);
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

        string password = Uri.UnescapeDataString(uri.UserInfo);
        string server = uri.Host.Trim('[', ']');
        int port = uri.Port > 0 ? uri.Port : 443;
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(server))
        {
            return null;
        }

        Dictionary<string, string> q = ParseQueryParams(uri.Query);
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
            name = Uri.UnescapeDataString(body[(hashIdx + 1)..]).Trim();
            body = body[..hashIdx];
        }

        int queryIdx = body.IndexOf('?');
        if (queryIdx >= 0)
        {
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

            string decodedUserInfo = userInfoPart.Contains(':')
                ? Uri.UnescapeDataString(userInfoPart)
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

        return new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "ss",
            ["server"] = server,
            ["port"] = port,
            ["cipher"] = method,
            ["password"] = password,
            ["udp"] = true
        };
    }

    private static Dictionary<string, object?>? TryParseTuicUri(string line)
    {
        if (!Uri.TryCreate(line, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string userInfo = Uri.UnescapeDataString(uri.UserInfo);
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

        Dictionary<string, string> q = ParseQueryParams(uri.Query);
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
        return proxy;
    }

    private static void ApplyTransportParams(Dictionary<string, object?> proxy, Dictionary<string, string> q)
    {
        string net = GetParam(q, "type").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(net) || net == "tcp" || net == "raw")
        {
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

            proxy["network"] = "ws";
            proxy["ws-opts"] = wsOpts;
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
    private static Dictionary<string, string> ParseQueryParams(string query)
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

            string k = Uri.UnescapeDataString(pair[..eq].Replace('+', ' '));
            string v = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
            result[k] = v;
        }

        return result;
    }

    private static string GetParam(Dictionary<string, string> q, string key) =>
        q.TryGetValue(key, out string? value) ? value.Trim() : string.Empty;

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
        string unescaped = Uri.UnescapeDataString(raw).Trim();
        return string.IsNullOrWhiteSpace(unescaped) ? fallback : unescaped;
    }

    private static bool TrySplitHostPort(string hostPort, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        string trimmed = hostPort.Trim().TrimEnd('/');
        int lastColon = trimmed.LastIndexOf(':');
        if (lastColon <= 0 || lastColon == trimmed.Length - 1)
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
    private static async Task<(string Body, List<ServerNode> Nodes, string? Title, string? Announce, HttpResponseHeaders Headers, HttpContentHeaders ContentHeaders)>
        FetchAndParseWithFallbackAsync(
            string url,
            int? localProxyPort,
            CancellationToken ct)
    {
        List<FetchStrategy> attempts = [];
        bool loopback = Uri.TryCreate(url, UriKind.Absolute, out var sourceUri) && sourceUri.IsLoopback;

        // Strategy 1: Bind directly to physical uplink IPv4(s) to bypass any foreign VPN TUN that strict CDNs/WAFs may drop.
        try
        {
            List<AdapterCandidate> adapters = loopback ? [] : await HotspotNetworkAdvisor.ProbeAdaptersAsync(ct).ConfigureAwait(false);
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
        if (!loopback && localProxyPort is > 0 and <= 65535)
        {
            attempts.Add(new FetchStrategy(null, localProxyPort));
        }

        if (!loopback && await IsLocalPortOpenAsync(16757, ct).ConfigureAwait(false))
        {
            attempts.Add(new FetchStrategy(null, 16757));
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
                    foreach (KeyValuePair<string, string> kv in DeviceIdentityHeaders.Value)
                    {
                        request.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
                    }

                    using HttpResponseMessage response = await client.SendAsync(request, ct).ConfigureAwait(false);
                    if (!response.IsSuccessStatusCode)
                    {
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
                        return (body, nodes, title, announce, response.Headers, response.Content.Headers);
                    }

                    if (LooksLikeHtml(body))
                    {
                        receivedHtmlOnly = true;
                    }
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
