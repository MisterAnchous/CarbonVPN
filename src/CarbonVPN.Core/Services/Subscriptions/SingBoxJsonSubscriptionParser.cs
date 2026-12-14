using System.Globalization;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;
using static CarbonVPN.Core.Services.JsonSubscriptionHelpers;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Local sing-box JSON converter supporting standard configs (<c>outbounds</c> and 1.11+ <c>endpoints</c>),
/// arrays of configs/outbounds, and standalone outbound objects. Enforces 3-tier compatibility classification
/// (Compatible / PartiallyCompatible / Incompatible), preserves detour chains and static selector/urltest groups
/// only when semantics are intact, never silently drops critical security/auth/TLS/REALITY/transport fields,
/// and never executes client inbounds, route rules, DNS, or experimental settings.
/// </summary>
internal sealed class SingBoxJsonSubscriptionParser : ISubscriptionFormatParser
{
    private static readonly HashSet<string> IgnoredClientTopLevelKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "inbounds", "route", "dns", "log", "experimental", "ntp", "services", "certificate"
    };

    private static readonly HashSet<string> UtilityOutboundTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "direct", "block", "dns"
    };

    public string FormatId => "singbox-json";

    public bool CanParse(DetectedSubscriptionFormat detected) =>
        detected.Kind is SubscriptionFormatKind.SingBoxJson or SubscriptionFormatKind.Base64SingBoxJson;

    public NormalizedSubscription? Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits) =>
        Parse(detected, limits, includePartial: false);

    public NormalizedSubscription? Parse(
        DetectedSubscriptionFormat detected,
        SubscriptionImportLimits limits,
        bool includePartial)
    {
        string text = detected.EffectiveText;
        if (string.IsNullOrWhiteSpace(text) || FormatDetector.LooksLikeHtml(text))
        {
            return null;
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(text, CreateBoundedJsonOptions(limits));
        }
        catch
        {
            return null;
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            DocumentSubscriptionMeta docMeta = new();
            SubscriptionValidationReport report = new() { Format = detected.FormatId };
            List<JsonProxyCandidate> candidates = [];
            List<StaticProxyGroupInput> staticGroups = [];
            HashSet<string> usedNames = new(StringComparer.Ordinal);

            if (root.ValueKind == JsonValueKind.Object)
            {
                if (TryGetProp(root, "outbounds", out _) || TryGetProp(root, "endpoints", out _) || TryGetProp(root, "outbound", out _))
                {
                    ProcessConfigObject(root, candidates, staticGroups, usedNames, report, limits);
                }
                else if (TryGetProp(root, "type", out _))
                {
                    ProcessOutboundAndEndpointLists([root], [], candidates, staticGroups, usedNames, report, limits);
                }
                else
                {
                    return null;
                }
            }
            else if (root.ValueKind == JsonValueKind.Array)
            {
                List<JsonElement> standaloneOutbounds = [];
                int configCount = 0;
                foreach (JsonElement item in root.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        report.RecordIncompatibleNode("item", "unknown", "invalid_json_entry");
                        continue;
                    }

                    if (TryGetProp(item, "outbounds", out _) || TryGetProp(item, "endpoints", out _) || TryGetProp(item, "outbound", out _))
                    {
                        configCount++;
                        if (configCount > limits.MaxNodeCount)
                        {
                            report.RecordTruncatedNode();
                            continue;
                        }
                        ProcessConfigObject(item, candidates, staticGroups, usedNames, report, limits);
                    }
                    else if (TryGetProp(item, "type", out _))
                    {
                        standaloneOutbounds.Add(item);
                    }
                    else
                    {
                        report.RecordIncompatibleNode("item", "unknown", "invalid_json_entry");
                    }
                }

                if (standaloneOutbounds.Count > 0)
                {
                    ProcessOutboundAndEndpointLists(standaloneOutbounds, [], candidates, staticGroups, usedNames, report, limits);
                }
            }
            else
            {
                return null;
            }

            return FinalizeCandidates(
                candidates,
                staticGroups,
                sourceFormat: "SINGBOX-JSON",
                detected,
                docMeta,
                report,
                limits,
                includePartial);
        }
    }

    private static void ProcessConfigObject(
        JsonElement configObj,
        List<JsonProxyCandidate> candidates,
        List<StaticProxyGroupInput> staticGroups,
        HashSet<string> usedNames,
        SubscriptionValidationReport report,
        SubscriptionImportLimits limits)
    {
        foreach (JsonProperty prop in configObj.EnumerateObject())
        {
            if (IgnoredClientTopLevelKeys.Contains(prop.Name) && HasNonEmptyValue(prop.Value))
            {
                report.RecordIgnoredClientSections();
            }
        }

        List<JsonElement> outbounds = [];
        List<JsonElement> endpoints = [];

        if (TryGetProp(configObj, "outbounds", out JsonElement obArray) && obArray.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement ob in obArray.EnumerateArray())
            {
                if (ob.ValueKind == JsonValueKind.Object) outbounds.Add(ob);
                else report.RecordIncompatibleNode("outbound", "unknown", "invalid_json_entry");
            }
        }
        else if (TryGetProp(configObj, "outbound", out JsonElement singleOb) && singleOb.ValueKind == JsonValueKind.Object)
        {
            outbounds.Add(singleOb);
        }

        if (TryGetProp(configObj, "endpoints", out JsonElement epArray) && epArray.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement ep in epArray.EnumerateArray())
            {
                if (ep.ValueKind == JsonValueKind.Object) endpoints.Add(ep);
                else report.RecordIncompatibleNode("endpoint", "unknown", "invalid_json_entry");
            }
        }

        if (outbounds.Count > 0 || endpoints.Count > 0)
        {
            ProcessOutboundAndEndpointLists(outbounds, endpoints, candidates, staticGroups, usedNames, report, limits);
        }
    }

    private static void ProcessOutboundAndEndpointLists(
        List<JsonElement> outbounds,
        List<JsonElement> endpoints,
        List<JsonProxyCandidate> candidates,
        List<StaticProxyGroupInput> staticGroups,
        HashSet<string> usedNames,
        SubscriptionValidationReport report,
        SubscriptionImportLimits limits)
    {
        List<JsonElement> combined = [.. outbounds, .. endpoints];
        Dictionary<string, int> tagCounts = new(StringComparer.Ordinal);
        HashSet<string> directTags = new(StringComparer.Ordinal);
        HashSet<string> blockTags = new(StringComparer.Ordinal);
        HashSet<string> dnsTags = new(StringComparer.Ordinal);

        foreach (JsonElement elem in combined)
        {
            string type = (GetString(elem, "type") ?? string.Empty).Trim().ToLowerInvariant();
            string tag = (GetString(elem, "tag") ?? string.Empty).Trim();
            if (!string.IsNullOrEmpty(tag))
            {
                tagCounts[tag] = tagCounts.GetValueOrDefault(tag) + 1;
            }
            if (type == "direct" && !string.IsNullOrEmpty(tag)) directTags.Add(tag);
            else if (type == "block" && !string.IsNullOrEmpty(tag)) blockTags.Add(tag);
            else if (type == "dns" && !string.IsNullOrEmpty(tag)) dnsTags.Add(tag);
        }

        Dictionary<string, string> localTagToTargetName = new(StringComparer.Ordinal);
        List<(JsonProxyCandidate Candidate, string? RawDetour)> scopeCandidates = [];
        List<(string Tag, string ClashType, List<string> RawMembers)> rawGroups = [];

        foreach (JsonElement elem in combined)
        {
            string type = (GetString(elem, "type") ?? string.Empty).Trim().ToLowerInvariant();
            string tag = (GetString(elem, "tag") ?? string.Empty).Trim();

            if (UtilityOutboundTypes.Contains(type))
            {
                continue;
            }

            if (type is "selector" or "urltest")
            {
                List<string> members = GetStringList(elem, "outbounds");
                if (string.IsNullOrWhiteSpace(tag) || members.Count == 0)
                {
                    report.RecordInvalidGroups(1);
                    continue;
                }

                string groupName = MakeUniqueName(tag, $"group-{rawGroups.Count + 1}", usedNames);
                localTagToTargetName[tag] = groupName;
                rawGroups.Add((groupName, type == "selector" ? "select" : "url-test", members));
                continue;
            }

            if (candidates.Count + scopeCandidates.Count >= limits.MaxNodeCount)
            {
                report.RecordTruncatedNode();
                continue;
            }

            if (ConvertOutbound(elem, type, tag, usedNames, report) is { } converted)
            {
                scopeCandidates.Add(converted);
                if (!string.IsNullOrEmpty(tag))
                {
                    localTagToTargetName[tag] = converted.Candidate.Name;
                }
            }
        }

        // Map raw static group members cleanly within this config scope.
        foreach (var (groupName, clashType, rawMembers) in rawGroups)
        {
            List<string> mappedMembers = [];
            bool allMembersResolved = true;
            foreach (string m in rawMembers)
            {
                if (tagCounts.TryGetValue(m, out int cnt) && cnt > 1)
                {
                    allMembersResolved = false;
                    break;
                }
                if (directTags.Contains(m) || m.Equals("DIRECT", StringComparison.OrdinalIgnoreCase))
                {
                    mappedMembers.Add("DIRECT");
                }
                else if (blockTags.Contains(m) || m.Equals("REJECT", StringComparison.OrdinalIgnoreCase))
                {
                    mappedMembers.Add("REJECT");
                }
                else if (localTagToTargetName.TryGetValue(m, out string? resolved))
                {
                    mappedMembers.Add(resolved);
                }
                else
                {
                    // Missing or incompatible member — do not silently shrink static group!
                    allMembersResolved = false;
                    break;
                }
            }

            if (allMembersResolved && mappedMembers.Count > 0)
            {
                staticGroups.Add(new StaticProxyGroupInput(groupName, clashType, mappedMembers));
            }
            else
            {
                report.RecordInvalidGroups(1);
            }
        }

        // Resolve detour targets strictly within this config scope.
        foreach (var (cand, rawDetour) in scopeCandidates)
        {
            if (string.IsNullOrWhiteSpace(rawDetour))
            {
                candidates.Add(cand);
                continue;
            }

            string detourTag = rawDetour.Trim();
            if (tagCounts.TryGetValue(detourTag, out int cnt) && cnt > 1)
            {
                report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "ambiguous_chain_target");
                continue;
            }

            if (directTags.Contains(detourTag))
            {
                // Detouring to plain direct is equivalent to no detour.
                candidates.Add(cand);
                continue;
            }

            if (blockTags.Contains(detourTag) || dnsTags.Contains(detourTag))
            {
                report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "broken_chain");
                continue;
            }

            if (localTagToTargetName.TryGetValue(detourTag, out string? targetName))
            {
                cand.DialerProxyTarget = targetName;
                candidates.Add(cand);
                continue;
            }

            report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "broken_chain");
        }
    }

    private static (JsonProxyCandidate Candidate, string? RawDetour)? ConvertOutbound(
        JsonElement ob,
        string type,
        string tag,
        HashSet<string> usedNames,
        SubscriptionValidationReport report)
    {
        string displayLabel = !string.IsNullOrWhiteSpace(tag) ? tag : type;

        if (string.IsNullOrEmpty(type))
        {
            report.RecordIncompatibleNode(displayLabel, "unknown", "missing_protocol");
            return null;
        }

        if (type is not ("vless" or "vmess" or "trojan" or "shadowsocks" or "hysteria2" or "hysteria"
            or "tuic" or "anytls" or "wireguard" or "socks" or "http" or "ssh"))
        {
            report.RecordIncompatibleNode(displayLabel, type, $"unsupported_protocol:{type}", countAsUnsupportedProtocol: true);
            return null;
        }

        List<string> diffs = [];
        Dictionary<string, object?>? proxyMap;
        string? errorCode;

        switch (type)
        {
            case "vless":
                proxyMap = ConvertVless(ob, diffs, out errorCode);
                break;
            case "vmess":
                proxyMap = ConvertVmess(ob, diffs, out errorCode);
                break;
            case "trojan":
                proxyMap = ConvertTrojan(ob, diffs, out errorCode);
                break;
            case "shadowsocks":
                proxyMap = ConvertShadowsocks(ob, diffs, out errorCode);
                break;
            case "hysteria2":
                proxyMap = ConvertHysteria2(ob, diffs, out errorCode);
                break;
            case "hysteria":
                proxyMap = ConvertHysteria(ob, diffs, out errorCode);
                break;
            case "tuic":
                proxyMap = ConvertTuic(ob, diffs, out errorCode);
                break;
            case "anytls":
                proxyMap = ConvertAnyTls(ob, diffs, out errorCode);
                break;
            case "wireguard":
                proxyMap = ConvertWireGuard(ob, diffs, out errorCode);
                break;
            case "socks":
                proxyMap = ConvertSocks(ob, diffs, out errorCode);
                break;
            case "http":
                proxyMap = ConvertHttp(ob, diffs, out errorCode);
                break;
            case "ssh":
                proxyMap = ConvertSsh(ob, diffs, out errorCode);
                break;
            default:
                proxyMap = null;
                errorCode = $"unsupported_protocol:{type}";
                break;
        }

        if (proxyMap is null)
        {
            report.RecordIncompatibleNode(displayLabel, type, errorCode ?? "invalid_settings");
            return null;
        }

        // Common sing-box dialer fields (detour, tfo, mptcp, non-critical tuning).
        string? rawDetour = GetString(ob, "detour")?.Trim();
        if (GetBool(ob, "tcp_fast_open") == true) proxyMap["tfo"] = true;
        if (GetBool(ob, "tcp_multi_path") == true) proxyMap["mptcp"] = true;

        if (HasNonEmptyProperty(ob, "domain_strategy", "domain_resolver", "bind_interface",
                "inet4_bind_address", "inet6_bind_address", "routing_mark", "reuse_addr",
                "connect_timeout", "udp_fragment", "tcp_keep_alive", "tcp_keep_alive_interval",
                "bind_address_no_port", "network_strategy", "network_type", "fallback_network_type", "fallback_delay"))
        {
            diffs.Add("ignored_dialer_tuning");
        }

        // Common sing-box `network` restriction ("tcp" or "udp").
        string? netFilter = GetString(ob, "network")?.Trim().ToLowerInvariant();
        if (netFilter == "tcp" && type is not ("hysteria2" or "hysteria" or "tuic" or "wireguard"))
        {
            proxyMap["udp"] = false;
        }
        else if (netFilter == "udp" && type is "vless" or "vmess" or "trojan" or "shadowsocks" or "socks")
        {
            diffs.Add("udp_only_network_hint");
        }
        else if (!string.IsNullOrEmpty(netFilter) && netFilter is not ("tcp" or "udp"))
        {
            report.RecordIncompatibleNode(displayLabel, type, $"unsupported_network_filter:{netFilter}");
            return null;
        }

        string fallback = $"{proxyMap["server"]}:{proxyMap["port"]}";
        string nodeName = MakeUniqueName(tag, fallback, usedNames);
        proxyMap["name"] = nodeName;

        JsonProxyCandidate cand = new()
        {
            Name = nodeName,
            OriginalProtocol = type,
            RawProxy = proxyMap
        };
        foreach (string d in diffs) cand.AddPartialDifference(d);
        return (cand, rawDetour);
    }

    private static Dictionary<string, object?>? ConvertVless(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string? uuid = GetString(ob, "uuid")?.Trim();
        if (string.IsNullOrWhiteSpace(uuid))
        {
            errorCode = "missing_credentials";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "vless",
            ["server"] = server,
            ["port"] = port,
            ["uuid"] = uuid,
            ["udp"] = true
        };

        string flow = (GetString(ob, "flow") ?? string.Empty).Trim();
        if (!string.IsNullOrEmpty(flow))
        {
            if (flow.Equals("xtls-rprx-vision", StringComparison.OrdinalIgnoreCase))
            {
                map["flow"] = "xtls-rprx-vision";
            }
            else
            {
                errorCode = "unsupported_flow";
                return null;
            }
        }

        string? packetEncoding = GetString(ob, "packet_encoding")?.Trim();
        if (!string.IsNullOrWhiteSpace(packetEncoding)) map["packet-encoding"] = packetEncoding;

        if (!TryApplySingBoxTls("vless", map, ob, requireTls: false, diffs, out errorCode)) return null;
        if (!TryApplySingBoxTransport("vless", map, ob, diffs, out errorCode)) return null;
        if (!TryApplySingBoxMultiplex(map, ob, out errorCode)) return null;

        if (map.ContainsKey("flow"))
        {
            bool hasTls = map.TryGetValue("tls", out object? t) && t is true;
            string net = map.TryGetValue("network", out object? n) ? n?.ToString() ?? "tcp" : "tcp";
            if (!hasTls || !net.Equals("tcp", StringComparison.OrdinalIgnoreCase))
            {
                errorCode = "incompatible_vision_transport";
                return null;
            }
        }

        return map;
    }

    private static Dictionary<string, object?>? ConvertVmess(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string? uuid = GetString(ob, "uuid")?.Trim();
        if (string.IsNullOrWhiteSpace(uuid))
        {
            errorCode = "missing_credentials";
            return null;
        }

        string cipher = (GetString(ob, "security") ?? "auto").Trim().ToLowerInvariant();
        if (!SupportedVmessCiphers.Contains(cipher))
        {
            errorCode = "unsupported_cipher";
            return null;
        }

        int alterId = GetInt(ob, "alter_id") ?? 0;
        if (alterId < 0)
        {
            errorCode = "invalid_credentials";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "vmess",
            ["server"] = server,
            ["port"] = port,
            ["uuid"] = uuid,
            ["alterId"] = alterId,
            ["cipher"] = cipher,
            ["udp"] = true
        };

        if (GetBool(ob, "global_padding") == true) map["global-padding"] = true;
        if (GetBool(ob, "authenticated_length") == true) map["authenticated-length"] = true;
        string? packetEncoding = GetString(ob, "packet_encoding")?.Trim();
        if (!string.IsNullOrWhiteSpace(packetEncoding)) map["packet-encoding"] = packetEncoding;

        if (!TryApplySingBoxTls("vmess", map, ob, requireTls: false, diffs, out errorCode)) return null;
        if (!TryApplySingBoxTransport("vmess", map, ob, diffs, out errorCode)) return null;
        if (!TryApplySingBoxMultiplex(map, ob, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertTrojan(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string? password = GetString(ob, "password");
        if (string.IsNullOrWhiteSpace(password))
        {
            errorCode = "missing_credentials";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "trojan",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true
        };

        if (!TryApplySingBoxTls("trojan", map, ob, requireTls: true, diffs, out errorCode)) return null;
        if (!TryApplySingBoxTransport("trojan", map, ob, diffs, out errorCode)) return null;
        if (!TryApplySingBoxMultiplex(map, ob, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertShadowsocks(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string? method = GetString(ob, "method")?.Trim().ToLowerInvariant();
        string? password = GetString(ob, "password");
        if (string.IsNullOrWhiteSpace(method) || !SupportedShadowsocksCiphers.Contains(method))
        {
            errorCode = "unsupported_cipher";
            return null;
        }
        if (string.IsNullOrWhiteSpace(password))
        {
            errorCode = "missing_credentials";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "ss",
            ["server"] = server,
            ["port"] = port,
            ["cipher"] = method,
            ["password"] = password,
            ["udp"] = true
        };

        if (TryGetProp(ob, "udp_over_tcp", out JsonElement uot))
        {
            if (uot.ValueKind == JsonValueKind.True)
            {
                map["udp-over-tcp"] = true;
            }
            else if (uot.ValueKind == JsonValueKind.Object && GetBool(uot, "enabled") == true)
            {
                map["udp-over-tcp"] = true;
                if (GetInt(uot, "version") is int ver and (1 or 2))
                {
                    map["udp-over-tcp-version"] = ver;
                }
            }
        }

        string? plugin = GetString(ob, "plugin")?.Trim().ToLowerInvariant();
        if (!string.IsNullOrEmpty(plugin))
        {
            string pluginOptsRaw = GetString(ob, "plugin_opts") ?? string.Empty;
            if (plugin is "obfs-local" or "simple-obfs" or "obfs")
            {
                map["plugin"] = "obfs";
                Dictionary<string, object?> opts = ParseSip003PluginOpts(pluginOptsRaw, isObfs: true);
                if (opts.Count > 0) map["plugin-opts"] = opts;
            }
            else if (plugin == "v2ray-plugin")
            {
                map["plugin"] = "v2ray-plugin";
                Dictionary<string, object?> opts = ParseSip003PluginOpts(pluginOptsRaw, isObfs: false);
                if (opts.Count > 0) map["plugin-opts"] = opts;
            }
            else
            {
                errorCode = $"unsupported_ss_plugin:{plugin}";
                return null;
            }
        }

        if (!TryApplySingBoxMultiplex(map, ob, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertHysteria2(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        string? server = GetString(ob, "server")?.Trim();
        int? port = GetInt(ob, "server_port");
        List<string> serverPorts = GetStringList(ob, "server_ports");

        if (string.IsNullOrWhiteSpace(server))
        {
            errorCode = "invalid_endpoint";
            return null;
        }
        if (port is not (> 0 and <= 65535) && serverPorts.Count == 0)
        {
            errorCode = "invalid_endpoint";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "hysteria2",
            ["server"] = server,
            ["udp"] = true
        };
        if (port is > 0 and <= 65535)
        {
            map["port"] = port.Value;
        }
        if (serverPorts.Count > 0)
        {
            // sing-box uses "20000:30000", mihomo uses "20000-30000"
            IEnumerable<string> normalizedPorts = serverPorts.Select(p => p.Replace(':', '-'));
            map["ports"] = string.Join(",", normalizedPorts);
            if (!map.ContainsKey("port"))
            {
                // Ensure top-level port exists if mihomo requires numeric port
                string first = normalizedPorts.First().Split('-')[0];
                if (int.TryParse(first, NumberStyles.None, CultureInfo.InvariantCulture, out int fp) && fp is >= 1 and <= 65535)
                {
                    map["port"] = fp;
                }
            }
        }

        string? password = GetString(ob, "password");
        if (!string.IsNullOrEmpty(password)) map["password"] = password;

        if (GetInt(ob, "up_mbps") is > 0 and int up) map["up"] = $"{up} Mbps";
        if (GetInt(ob, "down_mbps") is > 0 and int dn) map["down"] = $"{dn} Mbps";

        if (TryGetProp(ob, "hop_interval", out JsonElement hopElem) && TryParseDurationSeconds(hopElem, out int hopSec) && hopSec > 0)
        {
            map["hop-interval"] = hopSec;
        }

        if (TryGetProp(ob, "obfs", out JsonElement obfs) && obfs.ValueKind == JsonValueKind.Object)
        {
            string obfsType = (GetString(obfs, "type") ?? string.Empty).Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(obfsType))
            {
                if (obfsType != "salamander")
                {
                    errorCode = $"unsupported_hy2_obfs:{obfsType}";
                    return null;
                }
                string? obfsPass = GetString(obfs, "password");
                if (string.IsNullOrWhiteSpace(obfsPass))
                {
                    errorCode = "missing_credentials";
                    return null;
                }
                map["obfs"] = "salamander";
                map["obfs-password"] = obfsPass;
            }
        }

        if (!TryApplySingBoxTls("hysteria2", map, ob, requireTls: true, diffs, out errorCode)) return null;
        if (HasNonEmptyProperty(ob, "brutal_debug")) diffs.Add("ignored_transport_tuning");
        return map;
    }

    private static Dictionary<string, object?>? ConvertHysteria(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "hysteria",
            ["server"] = server,
            ["port"] = port,
            ["udp"] = true
        };

        if (GetString(ob, "up") is { Length: > 0 } upStr) map["up"] = upStr;
        else if (GetInt(ob, "up_mbps") is > 0 and int upMbps) map["up"] = $"{upMbps} Mbps";
        else map["up"] = "100 Mbps";

        if (GetString(ob, "down") is { Length: > 0 } dnStr) map["down"] = dnStr;
        else if (GetInt(ob, "down_mbps") is > 0 and int dnMbps) map["down"] = $"{dnMbps} Mbps";
        else map["down"] = "100 Mbps";

        if (GetString(ob, "auth") is { Length: > 0 } auth) map["auth"] = auth;
        if (GetString(ob, "auth_str") is { Length: > 0 } authStr) map["auth-str"] = authStr;
        if (GetString(ob, "obfs") is { Length: > 0 } obfs) map["obfs"] = obfs;
        if (GetInt(ob, "recv_window_conn") is > 0 and int rwc) map["recv-window-conn"] = rwc;
        if (GetInt(ob, "recv_window") is > 0 and int rw) map["recv-window"] = rw;
        if (GetBool(ob, "disable_mtu_discovery") == true) map["disable-mtu-discovery"] = true;

        if (!TryApplySingBoxTls("hysteria", map, ob, requireTls: true, diffs, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertTuic(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string? uuid = GetString(ob, "uuid")?.Trim();
        string? password = GetString(ob, "password");
        if (string.IsNullOrWhiteSpace(uuid))
        {
            errorCode = "missing_credentials";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "tuic",
            ["server"] = server,
            ["port"] = port,
            ["uuid"] = uuid,
            ["udp"] = true
        };
        if (!string.IsNullOrEmpty(password)) map["password"] = password;
        if (GetString(ob, "congestion_control") is { Length: > 0 } cc) map["congestion-controller"] = cc.Trim();
        if (GetString(ob, "udp_relay_mode") is { Length: > 0 } urm) map["udp-relay-mode"] = urm.Trim();
        if (GetBool(ob, "udp_over_stream") == true) map["udp-over-stream"] = true;
        if (GetBool(ob, "zero_rtt_handshake") == true) map["reduce-rtt"] = true;
        if (TryGetProp(ob, "heartbeat", out JsonElement hb) && TryParseDurationMilliseconds(hb, out int hbMs) && hbMs > 0)
        {
            map["heartbeat-interval"] = hbMs;
        }

        if (!TryApplySingBoxTls("tuic", map, ob, requireTls: true, diffs, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertAnyTls(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string? password = GetString(ob, "password");
        if (string.IsNullOrWhiteSpace(password))
        {
            errorCode = "missing_credentials";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "anytls",
            ["server"] = server,
            ["port"] = port,
            ["password"] = password,
            ["udp"] = true
        };

        if (TryGetProp(ob, "idle_session_check_interval", out JsonElement isci) && TryParseDurationSeconds(isci, out int isciSec) && isciSec > 0)
            map["idle-session-check-interval"] = isciSec;
        if (TryGetProp(ob, "idle_session_timeout", out JsonElement ist) && TryParseDurationSeconds(ist, out int istSec) && istSec > 0)
            map["idle-session-timeout"] = istSec;
        if (GetInt(ob, "min_idle_session") is >= 0 and int mis)
            map["min-idle-session"] = mis;

        if (!TryApplySingBoxTls("anytls", map, ob, requireTls: true, diffs, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertWireGuard(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!IsValidWireGuardKey(GetString(ob, "private_key"), out string privateKey))
        {
            errorCode = "invalid_wireguard_key";
            return null;
        }

        List<string> localAddrs = GetStringList(ob, "local_address", "address");
        string? ip = null;
        string? ipv6 = null;
        foreach (string addr in localAddrs)
        {
            if (TryExtractBareIp(addr, out string bare, out bool isV6))
            {
                if (isV6) ipv6 ??= bare;
                else ip ??= bare;
            }
        }
        if (ip is null && ipv6 is null)
        {
            errorCode = "missing_wireguard_address";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "wireguard",
            ["private-key"] = privateKey,
            ["udp"] = true
        };
        if (ip is not null) map["ip"] = ip;
        if (ipv6 is not null) map["ipv6"] = ipv6;

        if (TryGetProp(ob, "peers", out JsonElement peersElem) && peersElem.ValueKind == JsonValueKind.Array && peersElem.GetArrayLength() > 0)
        {
            List<object?> peersList = [];
            string? firstServer = null;
            int firstPort = 0;
            string? firstPub = null;
            string? firstPsk = null;
            List<object?>? firstReserved = null;
            int? firstKeepAlive = null;

            foreach (JsonElement p in peersElem.EnumerateArray())
            {
                if (p.ValueKind != JsonValueKind.Object) continue;
                string? ps = GetString(p, "address", "server")?.Trim();
                int? pp = GetInt(p, "port", "server_port");
                if (string.IsNullOrWhiteSpace(ps) || pp is not (> 0 and <= 65535))
                {
                    errorCode = "invalid_endpoint";
                    return null;
                }
                if (!IsValidWireGuardKey(GetString(p, "public_key"), out string pub))
                {
                    errorCode = "invalid_wireguard_key";
                    return null;
                }
                string? psk = null;
                string? rawPsk = GetString(p, "pre_shared_key");
                if (!string.IsNullOrWhiteSpace(rawPsk))
                {
                    if (!IsValidWireGuardKey(rawPsk, out string validPsk))
                    {
                        errorCode = "invalid_wireguard_key";
                        return null;
                    }
                    psk = validPsk;
                }

                List<object?>? pRes = null;
                if (TryGetProp(p, "reserved", out JsonElement pResElem) && pResElem.ValueKind is JsonValueKind.Array or JsonValueKind.String)
                {
                    if (!TryParseWireGuardReserved(pResElem, out pRes))
                    {
                        errorCode = "invalid_wireguard_reserved";
                        return null;
                    }
                }

                List<string> allowedIps = GetStringList(p, "allowed_ips");
                if (allowedIps.Count == 0) allowedIps = ["0.0.0.0/0", "::/0"];

                Dictionary<string, object?> peerObj = new(StringComparer.Ordinal)
                {
                    ["server"] = ps,
                    ["port"] = pp.Value,
                    ["public-key"] = pub,
                    ["allowed-ips"] = allowedIps
                };
                if (psk is not null) peerObj["pre-shared-key"] = psk;
                if (pRes is not null) peerObj["reserved"] = pRes;
                peersList.Add(peerObj);

                firstServer ??= ps;
                if (firstPort == 0) firstPort = pp.Value;
                firstPub ??= pub;
                firstPsk ??= psk;
                firstReserved ??= pRes;
                firstKeepAlive ??= GetInt(p, "persistent_keepalive_interval");
            }

            if (peersList.Count == 0 || firstServer is null || firstPort <= 0)
            {
                errorCode = "missing_wireguard_peers";
                return null;
            }

            map["server"] = firstServer;
            map["port"] = firstPort;
            map["public-key"] = firstPub!;
            if (firstPsk is not null) map["pre-shared-key"] = firstPsk;
            if (firstReserved is not null) map["reserved"] = firstReserved;
            if (firstKeepAlive is > 0 and <= 3600) map["persistent-keepalive"] = firstKeepAlive.Value;
            if (peersList.Count > 1) map["peers"] = peersList;
        }
        else
        {
            if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
            if (!IsValidWireGuardKey(GetString(ob, "peer_public_key", "public_key"), out string pub))
            {
                errorCode = "invalid_wireguard_key";
                return null;
            }
            map["server"] = server;
            map["port"] = port;
            map["public-key"] = pub;

            string? rawPsk = GetString(ob, "pre_shared_key");
            if (!string.IsNullOrWhiteSpace(rawPsk))
            {
                if (!IsValidWireGuardKey(rawPsk, out string validPsk))
                {
                    errorCode = "invalid_wireguard_key";
                    return null;
                }
                map["pre-shared-key"] = validPsk;
            }

            if (TryGetProp(ob, "reserved", out JsonElement resElem) && resElem.ValueKind is JsonValueKind.Array or JsonValueKind.String)
            {
                if (!TryParseWireGuardReserved(resElem, out List<object?> reserved))
                {
                    errorCode = "invalid_wireguard_reserved";
                    return null;
                }
                map["reserved"] = reserved;
            }
        }

        if (GetInt(ob, "mtu") is > 0 and <= 9000 and int mtu) map["mtu"] = mtu;
        if (GetInt(ob, "workers") is > 0 and <= 64 and int workers) map["workers"] = workers;

        if (GetBool(ob, "system_interface") == true || GetBool(ob, "system") == true ||
            GetBool(ob, "gso") == true || HasNonEmptyProperty(ob, "interface_name", "listen_port"))
        {
            diffs.Add("wg_system_interface_ignored");
        }

        return map;
    }

    private static Dictionary<string, object?>? ConvertSocks(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        string ver = (GetString(ob, "version") ?? "5").Trim();
        if (ver != "5")
        {
            errorCode = "unsupported_socks_version";
            return null;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "socks5",
            ["server"] = server,
            ["port"] = port,
            ["udp"] = true
        };
        if (GetString(ob, "username") is { Length: > 0 } u) map["username"] = u;
        if (GetString(ob, "password") is { Length: > 0 } p) map["password"] = p;
        if (HasNonEmptyProperty(ob, "udp_over_tcp")) diffs.Add("ignored_transport_tuning");
        return map;
    }

    private static Dictionary<string, object?>? ConvertHttp(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "http",
            ["server"] = server,
            ["port"] = port
        };
        if (GetString(ob, "username") is { Length: > 0 } u) map["username"] = u;
        if (GetString(ob, "password") is { Length: > 0 } p) map["password"] = p;
        Dictionary<string, object?> headers = GetStringMap(ob, "headers");
        if (headers.Count > 0) map["headers"] = headers;
        if (HasNonEmptyProperty(ob, "path")) diffs.Add("ignored_transport_tuning");
        if (!TryApplySingBoxTls("http", map, ob, requireTls: false, diffs, out errorCode)) return null;
        return map;
    }

    private static Dictionary<string, object?>? ConvertSsh(JsonElement ob, List<string> diffs, out string? errorCode)
    {
        errorCode = null;
        if (!TryReadEndpoint(ob, out string server, out int port, out errorCode)) return null;
        if (HasNonEmptyProperty(ob, "private_key_path"))
        {
            errorCode = "unsupported_local_file_reference";
            return null;
        }

        string user = GetString(ob, "user")?.Trim() ?? "root";
        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "ssh",
            ["server"] = server,
            ["port"] = port,
            ["username"] = user
        };
        if (GetString(ob, "password") is { Length: > 0 } p) map["password"] = p;
        if (GetString(ob, "private_key") is { Length: > 0 } pk) map["private-key"] = pk;
        if (GetString(ob, "private_key_passphrase") is { Length: > 0 } pass) map["private-key-passphrase"] = pass;
        List<string> hostKeys = GetStringList(ob, "host_key");
        if (hostKeys.Count > 0) map["host-key"] = hostKeys;
        List<string> hostAlgs = GetStringList(ob, "host_key_algorithms");
        if (hostAlgs.Count > 0) map["host-key-algorithms"] = hostAlgs;
        if (HasNonEmptyProperty(ob, "client_version")) diffs.Add("ignored_transport_tuning");
        return map;
    }

    private static bool TryReadEndpoint(JsonElement ob, out string server, out int port, out string? errorCode)
    {
        errorCode = null;
        server = GetString(ob, "server")?.Trim() ?? string.Empty;
        port = GetInt(ob, "server_port") ?? 0;
        if (string.IsNullOrWhiteSpace(server) || port is not (> 0 and <= 65535))
        {
            errorCode = "invalid_endpoint";
            return false;
        }
        return true;
    }

    private static bool TryApplySingBoxTls(
        string proto,
        Dictionary<string, object?> map,
        JsonElement ob,
        bool requireTls,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;
        bool hasTlsObj = TryGetProp(ob, "tls", out JsonElement tls) && tls.ValueKind == JsonValueKind.Object;
        bool enabled = hasTlsObj && GetBool(tls, "enabled") == true;

        if (!enabled)
        {
            if (requireTls)
            {
                errorCode = $"{proto}_requires_tls";
                return false;
            }
            return true;
        }

        // Reject security-critical options that cannot be preserved without weakening verification or reading local files.
        if (HasNonEmptyProperty(tls, "certificate", "certificate_path", "key", "key_path",
                "client_certificate", "client_certificate_path", "client_key", "client_key_path",
                "min_version", "max_version", "cipher_suites", "curve_preferences", "acme",
                "certificate_public_key_sha256"))
        {
            errorCode = "unsupported_tls_security_option";
            return false;
        }

        if (proto is "vless" or "vmess" or "http")
        {
            map["tls"] = true;
        }

        string sniKey = proto is "vless" or "vmess" ? "servername" : "sni";
        string? sni = GetString(tls, "server_name")?.Trim();
        if (!string.IsNullOrWhiteSpace(sni))
        {
            map[sniKey] = sni;
        }

        if (GetBool(tls, "disable_sni") == true)
        {
            if (proto == "tuic")
            {
                map["disable-sni"] = true;
            }
            else
            {
                errorCode = "unsupported_tls_security_option";
                return false;
            }
        }

        if (GetBool(tls, "insecure") == true)
        {
            map["skip-cert-verify"] = true;
        }

        List<string> alpn = GetStringList(tls, "alpn");
        if (alpn.Count > 0 && proto != "http")
        {
            map["alpn"] = alpn;
        }

        // uTLS
        if (TryGetProp(tls, "utls", out JsonElement utls) && utls.ValueKind == JsonValueKind.Object &&
            GetBool(utls, "enabled") == true)
        {
            string fp = (GetString(utls, "fingerprint") ?? "chrome").Trim();
            if (proto is "vless" or "vmess" or "trojan" or "anytls")
            {
                if (SupportedUtlsFingerprints.Contains(fp))
                {
                    map["client-fingerprint"] = fp.ToLowerInvariant();
                }
                else
                {
                    diffs.Add("utls_fingerprint_fallback");
                    map["client-fingerprint"] = "chrome";
                }
            }
            else
            {
                diffs.Add("ignored_utls_for_protocol");
            }
        }

        // REALITY
        if (TryGetProp(tls, "reality", out JsonElement reality) && reality.ValueKind == JsonValueKind.Object &&
            GetBool(reality, "enabled") == true)
        {
            if (proto is not ("vless" or "vmess" or "trojan"))
            {
                errorCode = "incompatible_security_for_protocol";
                return false;
            }
            if (!IsValidRealityPublicKey(GetString(reality, "public_key"), out string pub))
            {
                errorCode = "missing_reality_public_key";
                return false;
            }
            if (!IsValidRealityShortId(GetString(reality, "short_id"), out string sid))
            {
                errorCode = "invalid_reality_short_id";
                return false;
            }

            Dictionary<string, object?> realityOpts = new(StringComparer.Ordinal) { ["public-key"] = pub };
            if (!string.IsNullOrEmpty(sid)) realityOpts["short-id"] = sid;
            map["reality-opts"] = realityOpts;
            if (!map.ContainsKey("client-fingerprint"))
            {
                map["client-fingerprint"] = "chrome";
            }
        }

        // ECH
        if (TryGetProp(tls, "ech", out JsonElement ech) && ech.ValueKind == JsonValueKind.Object &&
            GetBool(ech, "enabled") == true)
        {
            if (HasNonEmptyProperty(ech, "config_path", "key", "key_path"))
            {
                errorCode = "unsupported_tls_security_option";
                return false;
            }
            if (proto == "http")
            {
                errorCode = "incompatible_security_for_protocol";
                return false;
            }
            Dictionary<string, object?> echOpts = new(StringComparer.Ordinal) { ["enable"] = true };
            List<string> echConfigLines = GetStringList(ech, "config");
            if (echConfigLines.Count > 0)
            {
                echOpts["config"] = string.Join("\n", echConfigLines);
            }
            string? qsn = GetString(ech, "query_server_name")?.Trim();
            if (!string.IsNullOrWhiteSpace(qsn))
            {
                echOpts["query-server-name"] = qsn;
            }
            map["ech-opts"] = echOpts;
            if (HasNonEmptyProperty(ech, "pq_signature_schemes_enabled", "dynamic_record_sizing_disabled"))
            {
                diffs.Add("ignored_tls_tuning");
            }
        }

        // sing-box 1.12 TLS fragmentation
        if (GetBool(tls, "fragment") == true || GetBool(tls, "record_fragment") == true)
        {
            if (proto is "vless" or "vmess" or "trojan" or "anytls")
            {
                map["tls-fragment"] = new Dictionary<string, object?>(StringComparer.Ordinal) { ["enabled"] = true };
                if (HasNonEmptyProperty(tls, "fragment_fallback_delay") || GetBool(tls, "record_fragment") == true)
                {
                    diffs.Add("singbox_tls_fragment_normalized");
                }
            }
            else
            {
                diffs.Add("ignored_tls_tuning");
            }
        }

        return true;
    }

    private static bool TryApplySingBoxTransport(
        string proto,
        Dictionary<string, object?> map,
        JsonElement ob,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;
        if (!TryGetProp(ob, "transport", out JsonElement tr) || tr.ValueKind != JsonValueKind.Object)
        {
            return true;
        }

        string trType = (GetString(tr, "type") ?? string.Empty).Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(trType)) return true;

        switch (trType)
        {
            case "ws":
            {
                map["network"] = "ws";
                Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal);
                string? path = GetString(tr, "path");
                if (!string.IsNullOrEmpty(path)) wsOpts["path"] = path;
                Dictionary<string, object?> headers = GetStringMap(tr, "headers");
                if (headers.Count > 0) wsOpts["headers"] = headers;
                if (GetInt(tr, "max_early_data") is > 0 and int med) wsOpts["max-early-data"] = med;
                if (GetString(tr, "early_data_header_name") is { Length: > 0 } edh) wsOpts["early-data-header-name"] = edh;
                if (wsOpts.Count > 0) map["ws-opts"] = wsOpts;
                return true;
            }

            case "httpupgrade":
            {
                map["network"] = "ws";
                Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal)
                {
                    ["v2ray-http-upgrade"] = true
                };
                if (GetString(tr, "path") is { Length: > 0 } path) wsOpts["path"] = path;
                Dictionary<string, object?> headers = GetStringMap(tr, "headers");
                string? host = GetString(tr, "host")?.Trim();
                if (!string.IsNullOrWhiteSpace(host) && !headers.Keys.Any(k => k.Equals("Host", StringComparison.OrdinalIgnoreCase)))
                {
                    headers["Host"] = host;
                }
                if (headers.Count > 0) wsOpts["headers"] = headers;
                map["ws-opts"] = wsOpts;
                return true;
            }

            case "grpc":
            {
                map["network"] = "grpc";
                Dictionary<string, object?> grpcOpts = new(StringComparer.Ordinal);
                if (GetString(tr, "service_name") is { Length: > 0 } sn) grpcOpts["grpc-service-name"] = sn.Trim();
                if (TryGetProp(tr, "idle_timeout", out JsonElement it) && TryParseDurationSeconds(it, out int itSec) && itSec > 0)
                {
                    grpcOpts["ping-interval"] = itSec;
                }
                if (HasNonEmptyProperty(tr, "ping_timeout", "permit_without_stream"))
                {
                    diffs.Add("ignored_transport_tuning");
                }
                if (grpcOpts.Count > 0) map["grpc-opts"] = grpcOpts;
                return true;
            }

            case "http":
            {
                if (proto is not ("vless" or "vmess"))
                {
                    errorCode = "incompatible_transport:http";
                    return false;
                }

                bool hasTls = map.TryGetValue("tls", out object? t) && t is true;
                List<string> hosts = GetStringList(tr, "host");
                string? path = GetString(tr, "path");
                string? method = GetString(tr, "method")?.Trim();
                Dictionary<string, object?> headers = GetStringMap(tr, "headers");

                if (hasTls && string.IsNullOrEmpty(method) && headers.Count == 0)
                {
                    map["network"] = "h2";
                    Dictionary<string, object?> h2Opts = new(StringComparer.Ordinal);
                    if (hosts.Count > 0) h2Opts["host"] = hosts;
                    if (!string.IsNullOrEmpty(path)) h2Opts["path"] = path;
                    if (h2Opts.Count > 0) map["h2-opts"] = h2Opts;
                }
                else
                {
                    map["network"] = "http";
                    Dictionary<string, object?> httpOpts = new(StringComparer.Ordinal);
                    if (!string.IsNullOrEmpty(method)) httpOpts["method"] = method;
                    if (!string.IsNullOrEmpty(path)) httpOpts["path"] = new List<object?> { path };
                    Dictionary<string, object?> multiHeaders = new(StringComparer.Ordinal);
                    if (hosts.Count > 0) multiHeaders["Host"] = hosts;
                    foreach ((string k, object? v) in headers)
                    {
                        if (v is string sv) multiHeaders[k] = new List<object?> { sv };
                    }
                    if (multiHeaders.Count > 0) httpOpts["headers"] = multiHeaders;
                    if (httpOpts.Count > 0) map["http-opts"] = httpOpts;
                }

                if (HasNonEmptyProperty(tr, "idle_timeout", "ping_timeout"))
                {
                    diffs.Add("ignored_transport_tuning");
                }
                return true;
            }

            default:
                errorCode = $"unsupported_transport:{trType}";
                return false;
        }
    }

    private static bool TryApplySingBoxMultiplex(
        Dictionary<string, object?> map,
        JsonElement ob,
        out string? errorCode)
    {
        errorCode = null;
        if (!TryGetProp(ob, "multiplex", out JsonElement mux) || mux.ValueKind != JsonValueKind.Object ||
            GetBool(mux, "enabled") != true)
        {
            return true;
        }

        string protocol = (GetString(mux, "protocol") ?? "h2mux").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(protocol)) protocol = "h2mux";
        if (!CoreConfigSchema.AllowedSmuxProtocols.Contains(protocol))
        {
            errorCode = $"unsupported_multiplex_protocol:{protocol}";
            return false;
        }

        Dictionary<string, object?> smux = new(StringComparer.Ordinal)
        {
            ["enabled"] = true,
            ["protocol"] = protocol
        };
        if (GetInt(mux, "max_connections") is > 0 and int mc) smux["max-connections"] = mc;
        if (GetInt(mux, "min_streams") is > 0 and int mins) smux["min-streams"] = mins;
        if (GetInt(mux, "max_streams") is > 0 and int maxs) smux["max-streams"] = maxs;
        if (GetBool(mux, "padding") == true) smux["padding"] = true;

        if (TryGetProp(mux, "brutal", out JsonElement brutal) && brutal.ValueKind == JsonValueKind.Object &&
            GetBool(brutal, "enabled") == true)
        {
            Dictionary<string, object?> brutalOpts = new(StringComparer.Ordinal) { ["enabled"] = true };
            if (GetInt(brutal, "up_mbps") is > 0 and int bu) brutalOpts["up"] = bu;
            if (GetInt(brutal, "down_mbps") is > 0 and int bd) brutalOpts["down"] = bd;
            smux["brutal-opts"] = brutalOpts;
        }

        map["smux"] = smux;
        return true;
    }

    private static Dictionary<string, object?> ParseSip003PluginOpts(string rawOpts, bool isObfs)
    {
        Dictionary<string, object?> opts = new(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(rawOpts)) return opts;

        foreach (string token in rawOpts.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int eq = token.IndexOf('=');
            string k = (eq > 0 ? token[..eq] : token).Trim().ToLowerInvariant();
            string v = eq > 0 ? token[(eq + 1)..].Trim() : "true";

            if (isObfs)
            {
                if (k is "obfs" or "mode") opts["mode"] = v;
                else if (k is "obfs-host" or "host") opts["host"] = v;
            }
            else
            {
                if (k == "mode") opts["mode"] = v;
                else if (k == "host") opts["host"] = v;
                else if (k == "path") opts["path"] = v;
                else if (k == "tls") opts["tls"] = true;
                else if (k == "mux") opts["mux"] = v != "0" && !v.Equals("false", StringComparison.OrdinalIgnoreCase);
            }
        }

        return opts;
    }

    private static bool HasNonEmptyValue(JsonElement elem) => elem.ValueKind switch
    {
        JsonValueKind.Null or JsonValueKind.Undefined => false,
        JsonValueKind.Array => elem.GetArrayLength() > 0,
        JsonValueKind.Object => elem.EnumerateObject().Any(),
        JsonValueKind.String => !string.IsNullOrWhiteSpace(elem.GetString()),
        _ => true
    };
}
