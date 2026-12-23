using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Parses plain-text and Base64-decoded proxy URI lists (vless, vmess, trojan, ss, hy2/hysteria2,
/// tuic, anytls, wireguard/wg, mierus) into normalized <see cref="ServerNode"/> instances while
/// isolating malformed or unsupported lines into the validation report.
/// </summary>
internal sealed class UriListSubscriptionParser : ISubscriptionFormatParser
{
    public string FormatId => "uri-list";

    public bool CanParse(DetectedSubscriptionFormat detected) =>
        detected.Kind is SubscriptionFormatKind.UriList or SubscriptionFormatKind.Base64UriList or SubscriptionFormatKind.SingleUri;

    public NormalizedSubscription? Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits)
    {
        string content = detected.EffectiveText;
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        DocumentSubscriptionMeta docMeta = new();
        SubscriptionValidationReport report = new() { Format = detected.FormatId };
        List<Dictionary<string, object?>> rawProxies = [];
        JsonDocumentOptions jsonOptions = new() { MaxDepth = limits.MaxStructureDepth };

        string[] lines = content.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string rawLine in lines)
        {
            if (rawLine.StartsWith('#') || rawLine.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            if (HappRoutingParser.IsControlCommand(rawLine))
            {
                // Ignore app control commands such as happ://routing/off safely.
                continue;
            }

            if (HappRoutingParser.IsOpenRoutingLink(rawLine))
            {
                docMeta.InlineRoutingHeader ??= rawLine;
                continue;
            }

            int schemeIdx = rawLine.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx <= 0)
            {
                // Ignore non-URI prose lines only when mixed with nothing? Count as invalid line if it looks like broken entry.
                if (rawLine.Contains('@', StringComparison.Ordinal) || rawLine.Contains(':', StringComparison.Ordinal))
                {
                    report.RecordInvalidNode();
                }
                continue;
            }

            string scheme = rawLine[..schemeIdx].Trim().ToLowerInvariant();
            try
            {
                if (scheme == "mierus")
                {
                    List<Dictionary<string, object?>> mieruProxies = TryParseMieruUri(rawLine, limits.MaxNodeCount - rawProxies.Count);
                    if (mieruProxies.Count > 0)
                    {
                        rawProxies.AddRange(mieruProxies);
                    }
                    else
                    {
                        report.RecordInvalidNode();
                    }

                    continue;
                }

                if (!IsSupportedProxyScheme(scheme))
                {
                    report.RecordUnsupportedProtocol(scheme);
                    continue;
                }

                Dictionary<string, object?>? parsed = TryParseProxyUri(scheme, rawLine, limits, jsonOptions);
                if (parsed is not null)
                {
                    rawProxies.Add(parsed);
                }
                else
                {
                    report.RecordInvalidNode();
                }
            }
            catch
            {
                // Skip malformed URI line without aborting the rest of the subscription.
                report.RecordInvalidNode();
            }
        }

        List<ServerNode> nodes = rawProxies.Count > 0
            ? NodeCatalog.ParseNodes(rawProxies, "URI", heuristics: null, report: report, maxNodes: limits.MaxNodeCount)
            : [];
        nodes.RemoveAll(node =>
        {
            if (ProtocolCapabilities.Inspect(node).Incompatibility is not { } error) return false;
            report.RecordIncompatibleNode(node.Name, node.Protocol, error);
            return true;
        });
        report.ImportedNodes = nodes.Count;
        return new NormalizedSubscription(nodes, null, docMeta, detected, report);
    }

    private static bool IsSupportedProxyScheme(string scheme) => scheme is
        "vless" or "trojan" or "hysteria2" or "hy2" or "vmess" or "ss" or "tuic" or "anytls" or "wireguard" or "wg";

    private static Dictionary<string, object?>? TryParseProxyUri(
        string scheme,
        string line,
        SubscriptionImportLimits limits,
        JsonDocumentOptions jsonOptions) => scheme switch
    {
        "vless" => TryParseVlessUri(line, jsonOptions),
        "trojan" => TryParseTrojanUri(line, jsonOptions),
        "hysteria2" or "hy2" => TryParseHysteria2Uri(line),
        "vmess" => TryParseVmessUri(line, limits, jsonOptions),
        "ss" => TryParseShadowsocksUri(line, limits, jsonOptions),
        "tuic" => TryParseTuicUri(line),
        "anytls" => TryParseAnyTlsUri(line),
        "wireguard" or "wg" => TryParseWireGuardUri(line),
        _ => null
    };

    private static Dictionary<string, object?>? TryParseVlessUri(string line, JsonDocumentOptions jsonOptions)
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
            if (!JsonSubscriptionHelpers.IsValidRealityPublicKey(GetParam(q, "pbk"), out string pbk) ||
                !JsonSubscriptionHelpers.IsValidRealityShortId(GetParam(q, "sid"), out string sid))
                return null;
            realityOpts["public-key"] = pbk;
            if (sid.Length > 0) realityOpts["short-id"] = sid;

            string mlkem = GetParam(q, "support-x25519mlkem768");
            if (TryParseBoolValue(mlkem, out bool mlkemEnabled))
            {
                realityOpts["support-x25519mlkem768"] = mlkemEnabled;
            }

            proxy["reality-opts"] = realityOpts;
        }

        if (!ProtocolCapabilities.IsTransportSupported((string)proxy["type"]!, GetParam(q, "type"))) return null;
        ApplyTransportParams(proxy, q, jsonOptions);
        ApplyAntiDpiUriParams(proxy, q);
        return proxy;
    }

    private static Dictionary<string, object?>? TryParseTrojanUri(string line, JsonDocumentOptions jsonOptions)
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
        if (!ProtocolCapabilities.IsTransportSupported((string)proxy["type"]!, GetParam(q, "type"))) return null;
        ApplyTransportParams(proxy, q, jsonOptions);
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

    private static Dictionary<string, object?>? TryParseVmessUri(
        string line,
        SubscriptionImportLimits limits,
        JsonDocumentOptions jsonOptions)
    {
        string payload = line["vmess://".Length..].Trim();
        int fragment = payload.IndexOf('#');
        string label = fragment < 0 ? "" : UnescapeUriComponentSafe(payload[(fragment + 1)..]).Trim();
        if (fragment >= 0) payload = payload[..fragment];
        int vmessMaxBytes = Math.Min(limits.MaxBase64DecodedBytes, 256 * 1024);
        if (!FormatDetector.TryDecodeBase64Text(payload, vmessMaxBytes, out string jsonText))
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(jsonText, jsonOptions);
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
            if (string.IsNullOrWhiteSpace(name)) name = label;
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
            if (net is not ("" or "tcp" or "raw" or "ws" or "grpc")) return null;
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

    private static Dictionary<string, object?>? TryParseShadowsocksUri(
        string line,
        SubscriptionImportLimits limits,
        JsonDocumentOptions jsonOptions)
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

        int maxInlineBase64 = Math.Min(limits.MaxBase64DecodedBytes, 64 * 1024);
        int atIdx = body.LastIndexOf('@');
        if (atIdx >= 0)
        {
            string userInfoPart = body[..atIdx];
            string hostPortPart = body[(atIdx + 1)..];
            if (!TrySplitHostPort(hostPortPart, out server, out port))
            {
                return null;
            }

            string userInfo = UnescapeUriComponentSafe(userInfoPart);
            string decodedUserInfo = userInfo.Contains(':') ? userInfo :
                (FormatDetector.TryDecodeBase64Text(userInfo, maxInlineBase64, out string b64User) ? b64User : string.Empty);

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
            if (!FormatDetector.TryDecodeBase64Text(body, maxInlineBase64, out string decoded))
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
                ApplyShadowsocksPluginParam(proxy, pluginSpec, maxInlineBase64, jsonOptions);
                if (!proxy.ContainsKey("plugin")) return null;
            }
        }

        return proxy;
    }

    private static void ApplyShadowsocksPluginParam(
        Dictionary<string, object?> proxy,
        string pluginSpec,
        int maxInlineBase64,
        JsonDocumentOptions jsonOptions)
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

        if (pluginLower is "obfs" or "obfs-local" or "simple-obfs" or "obfs-client")
        {
            string mode = GetFirstNonEmptyParam(opts, "obfs", "mode").ToLowerInvariant();
            if (mode.Length == 0) mode = "http";
            if (mode is not ("tls" or "http")) return;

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
        else if (pluginLower is "v2ray-plugin" or "gost-plugin")
        {
            bool isGost = pluginLower == "gost-plugin";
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
        else if (pluginLower is "shadow-tls" or "shadowtls")
        {
            if (opts.Count == 0 && bareTokens.Count == 1 &&
                FormatDetector.TryDecodeBase64Text(bareTokens[0], maxInlineBase64, out string decodedJson))
            {
                TryMergeJsonStringsIntoDict(decodedJson, opts, jsonOptions);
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

            int? parsedVersion = TryGetIntParam(opts, "version", out int ver) && ver is >= 1 and <= 3 ? ver : null;
            if (string.IsNullOrWhiteSpace(host) || (parsedVersion != 1 && string.IsNullOrWhiteSpace(pass)))
            {
                return;
            }
            if (parsedVersion is int validVer)
            {
                pluginOpts["version"] = validVer;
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
            if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(pass))
            {
                return;
            }
            pluginOpts["password"] = pass;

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
            if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(pass))
            {
                return;
            }
            pluginOpts["password"] = pass;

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

    private static void TryMergeJsonStringsIntoDict(string jsonText, Dictionary<string, string> target, JsonDocumentOptions jsonOptions)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(jsonText, jsonOptions);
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
        if (!string.IsNullOrWhiteSpace(rawPsk))
        {
            if (!TryNormalizeWireGuardKey(rawPsk, out string psk)) return null;
            proxy["pre-shared-key"] = psk;
        }

        string reservedRaw = GetParam(q, "reserved");
        if (!string.IsNullOrWhiteSpace(reservedRaw))
        {
            if (!TryParseWireGuardReserved(reservedRaw, out List<object?> reservedBytes)) return null;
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

    private static List<Dictionary<string, object?>> TryParseMieruUri(string line, int remaining)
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
                if (ports.Count >= remaining || v.Length > 128) return result;
                ports.Add(v.Trim());
            }
            else if (k.Equals("protocol", StringComparison.OrdinalIgnoreCase))
            {
                if (protocols.Count >= remaining || v.Length > 8) return result;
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

        if (baseName.Length > 256) return result;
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

    internal static bool TryParseWireGuardReserved(string raw, out List<object?> bytes)
    {
        bytes = [];
        string trimmed = raw.Trim();
        if (trimmed.Contains(',', StringComparison.Ordinal))
        {
            string[] parts = trimmed.Split(',', StringSplitOptions.TrimEntries);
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

    private static void ApplyTransportParams(Dictionary<string, object?> proxy, Dictionary<string, string> q, JsonDocumentOptions jsonOptions)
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
                ApplyXhttpExtraJson(extra, xhttpOpts, jsonOptions);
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

    private static void ApplyXhttpExtraJson(string extraJson, Dictionary<string, object?> opts, JsonDocumentOptions jsonOptions)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(extraJson, jsonOptions);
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
                    if (dsSec == "tls") ds["skip-cert-verify"] = false;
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
}
