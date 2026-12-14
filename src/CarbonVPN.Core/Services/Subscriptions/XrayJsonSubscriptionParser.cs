using System.Globalization;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;
using static CarbonVPN.Core.Services.JsonSubscriptionHelpers;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Local Xray JSON converter supporting single configs, arrays of configs (Remnawave/Marzban/3x-ui subJsonPath),
/// and standalone outbound objects. Enforces 3-tier compatibility classification (Compatible / PartiallyCompatible /
/// Incompatible), never silently drops critical security/auth/TLS/REALITY/chain/transport fields, and never
/// executes client inbounds, routing rules, DNS, API, or scripts.
/// </summary>
internal sealed class XrayJsonSubscriptionParser : ISubscriptionFormatParser
{
    private static readonly HashSet<string> IgnoredClientTopLevelKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "inbounds", "inbound", "routing", "dns", "log", "api", "stats", "policy",
        "reverse", "fakedns", "metrics", "observatory", "burstObservatory", "transport"
    };

    private static readonly HashSet<string> UtilityProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "freedom", "blackhole", "dns"
    };

    private sealed record FreedomTarget(
        bool HasFragment,
        string? FragmentPackets,
        string? FragmentLength,
        string? FragmentInterval,
        bool HasNoises,
        bool HasUnsupportedSettings);

    public string FormatId => "xray-json";

    public bool CanParse(DetectedSubscriptionFormat detected) =>
        detected.Kind is SubscriptionFormatKind.XrayJson or SubscriptionFormatKind.Base64XrayJson;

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
            HashSet<string> usedNames = new(StringComparer.Ordinal);

            if (root.ValueKind == JsonValueKind.Object)
            {
                if (TryGetProp(root, "outbounds", out _) || TryGetProp(root, "outbound", out _))
                {
                    string? remarks = GetString(root, "remarks");
                    if (!string.IsNullOrWhiteSpace(remarks))
                    {
                        docMeta.Title = SubscriptionMetadataExtractor.DecodeProfileTitle(remarks.Trim());
                    }
                    ProcessConfigObject(root, remarks, candidates, usedNames, report, limits);
                }
                else if (TryGetProp(root, "protocol", out _))
                {
                    ProcessOutboundList([root], remarks: null, candidates, usedNames, report, limits);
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

                    if (TryGetProp(item, "outbounds", out _) || TryGetProp(item, "outbound", out _))
                    {
                        configCount++;
                        if (configCount > limits.MaxNodeCount)
                        {
                            report.RecordTruncatedNode();
                            continue;
                        }
                        string? remarks = GetString(item, "remarks");
                        ProcessConfigObject(item, remarks, candidates, usedNames, report, limits);
                    }
                    else if (TryGetProp(item, "protocol", out _))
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
                    ProcessOutboundList(standaloneOutbounds, remarks: null, candidates, usedNames, report, limits);
                }
            }
            else
            {
                return null;
            }

            return FinalizeCandidates(
                candidates,
                staticGroups: [],
                sourceFormat: "XRAY-JSON",
                detected,
                docMeta,
                report,
                limits,
                includePartial);
        }
    }

    private static void ProcessConfigObject(
        JsonElement configObj,
        string? remarks,
        List<JsonProxyCandidate> candidates,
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
        if (TryGetProp(configObj, "outbounds", out JsonElement outboundsElem) &&
            outboundsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement ob in outboundsElem.EnumerateArray())
            {
                if (ob.ValueKind == JsonValueKind.Object)
                {
                    outbounds.Add(ob);
                }
                else
                {
                    report.RecordIncompatibleNode(remarks ?? "outbound", "unknown", "invalid_json_entry");
                }
            }
        }
        else if (TryGetProp(configObj, "outbound", out JsonElement singleOb) &&
                 singleOb.ValueKind == JsonValueKind.Object)
        {
            outbounds.Add(singleOb);
        }

        if (outbounds.Count > 0)
        {
            ProcessOutboundList(outbounds, remarks, candidates, usedNames, report, limits);
        }
    }

    private static void ProcessOutboundList(
        List<JsonElement> outbounds,
        string? remarks,
        List<JsonProxyCandidate> candidates,
        HashSet<string> usedNames,
        SubscriptionValidationReport report,
        SubscriptionImportLimits limits)
    {
        // Pass 1: inspect utility freedom outbounds (e.g. TLS fragment) and tag ambiguity within this config scope.
        Dictionary<string, FreedomTarget> freedomTargets = new(StringComparer.Ordinal);
        HashSet<string> nonProxyBlockedTags = new(StringComparer.Ordinal);
        Dictionary<string, int> tagCounts = new(StringComparer.Ordinal);
        int proxyOutboundCount = 0;

        foreach (JsonElement ob in outbounds)
        {
            string proto = (GetString(ob, "protocol") ?? string.Empty).Trim().ToLowerInvariant();
            string tag = (GetString(ob, "tag") ?? string.Empty).Trim();
            if (!string.IsNullOrEmpty(tag))
            {
                tagCounts[tag] = tagCounts.GetValueOrDefault(tag) + 1;
            }

            if (proto == "freedom")
            {
                if (!string.IsNullOrEmpty(tag))
                {
                    freedomTargets[tag] = InspectFreedomOutbound(ob);
                }
                continue;
            }

            if (proto is "blackhole" or "dns")
            {
                if (!string.IsNullOrEmpty(tag))
                {
                    nonProxyBlockedTags.Add(tag);
                }
                continue;
            }

            proxyOutboundCount++;
        }

        // Pass 2: convert proxy outbounds within this config scope, tracking tag -> local resolved node names.
        Dictionary<string, List<string>> localTagToNames = new(StringComparer.Ordinal);
        List<(JsonProxyCandidate Candidate, string? RawDialerTag)> scopeCandidates = [];
        bool usedRemarksForPrimary = false;

        foreach (JsonElement ob in outbounds)
        {
            if (candidates.Count + scopeCandidates.Count >= limits.MaxNodeCount)
            {
                report.RecordTruncatedNode();
                continue;
            }

            string proto = (GetString(ob, "protocol") ?? string.Empty).Trim().ToLowerInvariant();
            if (UtilityProtocols.Contains(proto))
            {
                continue;
            }

            string tag = (GetString(ob, "tag") ?? string.Empty).Trim();
            string? preferredName = null;
            if (!string.IsNullOrWhiteSpace(remarks))
            {
                if (proxyOutboundCount == 1)
                {
                    preferredName = remarks.Trim();
                    usedRemarksForPrimary = true;
                }
                else if (!usedRemarksForPrimary &&
                         (tag.Equals("proxy", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(tag)))
                {
                    preferredName = remarks.Trim();
                    usedRemarksForPrimary = true;
                }
                else if (!string.IsNullOrEmpty(tag))
                {
                    preferredName = $"{remarks.Trim()} · {tag}";
                }
            }
            else if (!string.IsNullOrEmpty(tag))
            {
                preferredName = tag;
            }

            List<(JsonProxyCandidate Candidate, string? RawDialerTag)> converted =
                ConvertOutbound(ob, proto, preferredName, tag, usedNames, report);

            foreach (var item in converted)
            {
                scopeCandidates.Add(item);
                if (!string.IsNullOrEmpty(tag))
                {
                    if (!localTagToNames.TryGetValue(tag, out List<string>? list))
                    {
                        list = [];
                        localTagToNames[tag] = list;
                    }
                    list.Add(item.Candidate.Name);
                }
            }
        }

        // Pass 3: resolve local dialerProxy / proxySettings.tag references strictly within this config scope.
        foreach (var (cand, rawDialer) in scopeCandidates)
        {
            if (string.IsNullOrWhiteSpace(rawDialer))
            {
                candidates.Add(cand);
                continue;
            }

            string dialerTag = rawDialer.Trim();
            if (tagCounts.TryGetValue(dialerTag, out int count) && count > 1)
            {
                report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "ambiguous_chain_target");
                continue;
            }

            if (freedomTargets.TryGetValue(dialerTag, out FreedomTarget? freedom))
            {
                if (!TryApplyFreedomDialer(cand, freedom, out string? failReason))
                {
                    report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, failReason ?? "broken_chain");
                    continue;
                }
                candidates.Add(cand);
                continue;
            }

            if (nonProxyBlockedTags.Contains(dialerTag))
            {
                report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "broken_chain");
                continue;
            }

            if (localTagToNames.TryGetValue(dialerTag, out List<string>? targets) && targets.Count == 1)
            {
                cand.DialerProxyTarget = targets[0];
                candidates.Add(cand);
                continue;
            }

            if (localTagToNames.TryGetValue(dialerTag, out List<string>? multiTargets) && multiTargets.Count > 1)
            {
                report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "ambiguous_chain_target");
                continue;
            }

            // Missing or incompatible hop: never drop dialerProxy silently!
            report.RecordIncompatibleNode(cand.Name, cand.OriginalProtocol, "broken_chain");
        }
    }

    private static FreedomTarget InspectFreedomOutbound(JsonElement ob)
    {
        bool hasFragment = false;
        string? packets = null;
        string? length = null;
        string? interval = null;
        bool hasNoises = false;
        bool hasUnsupported = false;

        if (TryGetProp(ob, "settings", out JsonElement settings) && settings.ValueKind == JsonValueKind.Object)
        {
            if (HasNonEmptyProperty(settings, "redirect") || (GetInt(settings, "userLevel") is > 0))
            {
                hasUnsupported = true;
            }
            if (TryGetProp(settings, "fragment", out JsonElement frag) && frag.ValueKind == JsonValueKind.Object)
            {
                hasFragment = true;
                packets = GetString(frag, "packets")?.Trim();
                length = GetString(frag, "length")?.Trim();
                interval = GetString(frag, "interval")?.Trim();
            }
            if (TryGetProp(settings, "noises", out JsonElement noises) && noises.ValueKind == JsonValueKind.Array && noises.GetArrayLength() > 0)
            {
                hasNoises = true;
            }
        }

        if (TryGetProp(ob, "proxySettings", out JsonElement ps) && HasNonEmptyProperty(ps, "tag"))
        {
            hasUnsupported = true;
        }

        if (TryGetProp(ob, "streamSettings", out JsonElement ss) &&
            TryGetProp(ss, "sockopt", out JsonElement sockopt) &&
            HasNonEmptyProperty(sockopt, "dialerProxy"))
        {
            hasUnsupported = true;
        }

        return new FreedomTarget(hasFragment, packets, length, interval, hasNoises, hasUnsupported);
    }

    private static bool TryApplyFreedomDialer(JsonProxyCandidate cand, FreedomTarget freedom, out string? failReason)
    {
        failReason = null;
        if (freedom.HasUnsupportedSettings)
        {
            failReason = "unsupported_chain_target";
            return false;
        }

        if (!freedom.HasFragment && !freedom.HasNoises)
        {
            // Plain freedom direct egress — no intermediate proxy hop needed.
            return true;
        }

        if (freedom.HasFragment)
        {
            string proto = cand.OriginalProtocol;
            bool hasTls = proto == "trojan" ||
                          (cand.RawProxy.TryGetValue("tls", out object? t) && t is true) ||
                          cand.RawProxy.ContainsKey("reality-opts");

            string packets = (freedom.FragmentPackets ?? "tlshello").ToLowerInvariant();
            bool isTlsHello = packets is "" or "tlshello";

            if (!hasTls || proto is "wireguard" or "shadowsocks")
            {
                failReason = "unsupported_fragment_mode";
                return false;
            }

            Dictionary<string, object?> fragMap = new(StringComparer.Ordinal) { ["enabled"] = true };
            if (!string.IsNullOrWhiteSpace(freedom.FragmentLength) &&
                CoreConfigSchema.IsValidRangeScalar(freedom.FragmentLength, 1, 16384))
            {
                fragMap["length"] = freedom.FragmentLength;
            }
            else if (!string.IsNullOrWhiteSpace(freedom.FragmentLength))
            {
                cand.AddPartialDifference("xray_fragment_range_clamped");
            }

            if (!string.IsNullOrWhiteSpace(freedom.FragmentInterval) &&
                CoreConfigSchema.IsValidRangeScalar(freedom.FragmentInterval, 0, 500))
            {
                fragMap["interval"] = freedom.FragmentInterval;
            }
            else if (!string.IsNullOrWhiteSpace(freedom.FragmentInterval))
            {
                cand.AddPartialDifference("xray_fragment_range_clamped");
            }

            cand.RawProxy["tls-fragment"] = fragMap;
            if (!isTlsHello)
            {
                cand.AddPartialDifference("xray_fragment_packets_normalized");
            }
        }

        if (freedom.HasNoises)
        {
            cand.AddPartialDifference("xray_noise_ignored");
        }

        return true;
    }

    private static List<(JsonProxyCandidate Candidate, string? RawDialerTag)> ConvertOutbound(
        JsonElement ob,
        string proto,
        string? preferredName,
        string tag,
        HashSet<string> usedNames,
        SubscriptionValidationReport report)
    {
        string displayLabel = preferredName ?? (string.IsNullOrEmpty(tag) ? proto : tag);

        if (string.IsNullOrEmpty(proto))
        {
            report.RecordIncompatibleNode(displayLabel, "unknown", "missing_protocol");
            return [];
        }

        if (proto is not ("vless" or "vmess" or "trojan" or "shadowsocks" or "socks" or "http" or "wireguard"))
        {
            report.RecordIncompatibleNode(displayLabel, proto, $"unsupported_protocol:{proto}", countAsUnsupportedProtocol: true);
            return [];
        }

        if (!TryGetProp(ob, "settings", out JsonElement settings) || settings.ValueKind != JsonValueKind.Object)
        {
            report.RecordIncompatibleNode(displayLabel, proto, "missing_settings");
            return [];
        }

        bool hasStreamSettings = TryGetProp(ob, "streamSettings", out JsonElement streamSettings) &&
                                 streamSettings.ValueKind == JsonValueKind.Object;

        // Extract dialerProxy from streamSettings.sockopt.dialerProxy or legacy proxySettings.tag.
        string? rawDialer = null;
        if (hasStreamSettings && TryGetProp(streamSettings, "sockopt", out JsonElement sockoptElem) &&
            sockoptElem.ValueKind == JsonValueKind.Object)
        {
            rawDialer = GetString(sockoptElem, "dialerProxy");
        }
        if (string.IsNullOrWhiteSpace(rawDialer) &&
            TryGetProp(ob, "proxySettings", out JsonElement proxySettings) &&
            proxySettings.ValueKind == JsonValueKind.Object)
        {
            rawDialer = GetString(proxySettings, "tag");
        }

        // Check sendThrough (outbound source IP bind hint).
        string? sendThrough = GetString(ob, "sendThrough")?.Trim();
        bool hasSendThrough = !string.IsNullOrWhiteSpace(sendThrough) &&
                              sendThrough is not ("0.0.0.0" or "::" or "0.0.0.0:0");

        // Check Xray Mux.Cool (not wire-compatible with mihomo smux).
        bool xrayMuxEnabled = TryGetProp(ob, "mux", out JsonElement muxElem) &&
                              muxElem.ValueKind == JsonValueKind.Object &&
                              GetBool(muxElem, "enabled") == true;

        if (proto == "wireguard")
        {
            if (!TryConvertXrayWireGuard(settings, hasStreamSettings ? streamSettings : default, hasStreamSettings, displayLabel, out Dictionary<string, object?>? wgProxy, out List<string> wgDiffs, out string? wgErr))
            {
                report.RecordIncompatibleNode(displayLabel, proto, wgErr ?? "invalid_wireguard");
                return [];
            }

            string fallback = $"WG-{wgProxy!["server"]}:{wgProxy["port"]}";
            string nodeName = MakeUniqueName(preferredName, fallback, usedNames);
            wgProxy["name"] = nodeName;
            JsonProxyCandidate cand = new()
            {
                Name = nodeName,
                OriginalProtocol = proto,
                RawProxy = wgProxy
            };
            foreach (string d in wgDiffs) cand.AddPartialDifference(d);
            if (hasSendThrough) cand.AddPartialDifference("ignored_send_through");
            return [(cand, rawDialer)];
        }

        if (!TryExtractXrayProtocolEntries(proto, settings, displayLabel, out List<(Dictionary<string, object?> Proxy, List<string> Diffs)> entries, out string? protoErr))
        {
            report.RecordIncompatibleNode(displayLabel, proto, protoErr ?? "invalid_settings");
            return [];
        }

        List<(JsonProxyCandidate, string?)> result = [];
        for (int i = 0; i < entries.Count; i++)
        {
            Dictionary<string, object?> proxyMap = new(entries[i].Proxy, StringComparer.Ordinal);
            List<string> diffs = [.. entries[i].Diffs];
            string fallbackName = $"{proxyMap["server"]}:{proxyMap["port"]}";
            string entryLabel = string.IsNullOrWhiteSpace(preferredName)
                ? fallbackName
                : entries.Count == 1 ? preferredName : $"{preferredName} #{i + 1}";

            if (hasStreamSettings)
            {
                if (!TryApplyXrayStreamSettings(proto, proxyMap, streamSettings, diffs, out string? streamErr))
                {
                    report.RecordIncompatibleNode(entryLabel, proto, streamErr ?? "incompatible_stream_settings");
                    continue;
                }
            }
            else if (proto == "trojan")
            {
                // Trojan in mihomo requires TLS (or REALITY). Without streamSettings, Xray trojan uses plaintext TCP.
                report.RecordIncompatibleNode(entryLabel, proto, "trojan_requires_tls");
                continue;
            }

            // Validate Vision flow compatibility with final transport and security!
            if (proto == "vless" && proxyMap.TryGetValue("flow", out object? flowObj) && flowObj is string flowStr && !string.IsNullOrEmpty(flowStr))
            {
                string net = proxyMap.TryGetValue("network", out object? netObj) ? netObj?.ToString() ?? "tcp" : "tcp";
                bool hasTls = proxyMap.TryGetValue("tls", out object? tlsObj) && tlsObj is true;
                if (!hasTls || (!net.Equals("tcp", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(net)))
                {
                    report.RecordIncompatibleNode(entryLabel, proto, "incompatible_vision_transport");
                    continue;
                }
            }

            string nodeName = MakeUniqueName(entryLabel, fallbackName, usedNames);
            proxyMap["name"] = nodeName;

            JsonProxyCandidate cand = new()
            {
                Name = nodeName,
                OriginalProtocol = proto,
                RawProxy = proxyMap
            };
            foreach (string d in diffs) cand.AddPartialDifference(d);
            if (xrayMuxEnabled) cand.AddPartialDifference("xray_mux_disabled");
            if (hasSendThrough) cand.AddPartialDifference("ignored_send_through");
            result.Add((cand, rawDialer));
        }

        return result;
    }

    private static bool TryExtractXrayProtocolEntries(
        string proto,
        JsonElement settings,
        string displayLabel,
        out List<(Dictionary<string, object?> Proxy, List<string> Diffs)> entries,
        out string? errorCode)
    {
        entries = [];
        errorCode = null;

        switch (proto)
        {
            case "vless":
            {
                if (!TryGetProp(settings, "vnext", out JsonElement vnext) || vnext.ValueKind != JsonValueKind.Array || vnext.GetArrayLength() == 0)
                {
                    errorCode = "missing_vnext";
                    return false;
                }

                foreach (JsonElement srv in vnext.EnumerateArray())
                {
                    if (srv.ValueKind != JsonValueKind.Object) continue;
                    string? server = GetString(srv, "address")?.Trim();
                    int? port = GetInt(srv, "port");
                    if (string.IsNullOrWhiteSpace(server) || port is not (> 0 and <= 65535))
                    {
                        errorCode = "invalid_endpoint";
                        return false;
                    }

                    if (!TryGetProp(srv, "users", out JsonElement users) || users.ValueKind != JsonValueKind.Array || users.GetArrayLength() == 0)
                    {
                        errorCode = "missing_credentials";
                        return false;
                    }

                    foreach (JsonElement user in users.EnumerateArray())
                    {
                        if (user.ValueKind != JsonValueKind.Object) continue;
                        if (HasNonEmptyProperty(user, "reverse"))
                        {
                            errorCode = "unsupported_vless_reverse";
                            return false;
                        }

                        string? uuid = GetString(user, "id")?.Trim();
                        if (string.IsNullOrWhiteSpace(uuid))
                        {
                            errorCode = "missing_credentials";
                            return false;
                        }

                        string encryption = (GetString(user, "encryption") ?? "none").Trim();
                        if (!IsValidVlessEncryption(encryption))
                        {
                            errorCode = "unsupported_vless_encryption";
                            return false;
                        }

                        string flow = (GetString(user, "flow") ?? string.Empty).Trim();
                        string? mappedFlow = null;
                        if (!string.IsNullOrEmpty(flow))
                        {
                            if (flow.Equals("xtls-rprx-vision", StringComparison.OrdinalIgnoreCase) ||
                                flow.Equals("xtls-rprx-vision-udp443", StringComparison.OrdinalIgnoreCase))
                            {
                                mappedFlow = "xtls-rprx-vision";
                            }
                            else
                            {
                                errorCode = "unsupported_flow";
                                return false;
                            }
                        }

                        Dictionary<string, object?> map = new(StringComparer.Ordinal)
                        {
                            ["type"] = "vless",
                            ["server"] = server,
                            ["port"] = port.Value,
                            ["uuid"] = uuid,
                            ["udp"] = true
                        };
                        if (mappedFlow is not null) map["flow"] = mappedFlow;
                        if (!encryption.Equals("none", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(encryption))
                        {
                            map["encryption"] = encryption;
                        }

                        string? packetEncoding = GetString(user, "packetEncoding")?.Trim();
                        if (!string.IsNullOrWhiteSpace(packetEncoding))
                        {
                            map["packet-encoding"] = packetEncoding;
                        }

                        entries.Add((map, []));
                    }
                }

                return entries.Count > 0 || (errorCode = "missing_credentials") == null;
            }

            case "vmess":
            {
                if (!TryGetProp(settings, "vnext", out JsonElement vnext) || vnext.ValueKind != JsonValueKind.Array || vnext.GetArrayLength() == 0)
                {
                    errorCode = "missing_vnext";
                    return false;
                }

                foreach (JsonElement srv in vnext.EnumerateArray())
                {
                    if (srv.ValueKind != JsonValueKind.Object) continue;
                    string? server = GetString(srv, "address")?.Trim();
                    int? port = GetInt(srv, "port");
                    if (string.IsNullOrWhiteSpace(server) || port is not (> 0 and <= 65535))
                    {
                        errorCode = "invalid_endpoint";
                        return false;
                    }

                    if (!TryGetProp(srv, "users", out JsonElement users) || users.ValueKind != JsonValueKind.Array || users.GetArrayLength() == 0)
                    {
                        errorCode = "missing_credentials";
                        return false;
                    }

                    foreach (JsonElement user in users.EnumerateArray())
                    {
                        if (user.ValueKind != JsonValueKind.Object) continue;
                        string? uuid = GetString(user, "id")?.Trim();
                        if (string.IsNullOrWhiteSpace(uuid))
                        {
                            errorCode = "missing_credentials";
                            return false;
                        }

                        string cipher = (GetString(user, "security") ?? "auto").Trim().ToLowerInvariant();
                        if (!SupportedVmessCiphers.Contains(cipher))
                        {
                            errorCode = "unsupported_cipher";
                            return false;
                        }

                        int alterId = GetInt(user, "alterId") ?? 0;
                        if (alterId < 0)
                        {
                            errorCode = "invalid_credentials";
                            return false;
                        }

                        Dictionary<string, object?> map = new(StringComparer.Ordinal)
                        {
                            ["type"] = "vmess",
                            ["server"] = server,
                            ["port"] = port.Value,
                            ["uuid"] = uuid,
                            ["alterId"] = alterId,
                            ["cipher"] = cipher,
                            ["udp"] = true
                        };

                        List<string> diffs = [];
                        if (HasNonEmptyProperty(user, "experiments"))
                        {
                            diffs.Add("ignored_vmess_experiments");
                        }
                        entries.Add((map, diffs));
                    }
                }

                return entries.Count > 0 || (errorCode = "missing_credentials") == null;
            }

            case "trojan":
            {
                if (!TryGetProp(settings, "servers", out JsonElement servers) || servers.ValueKind != JsonValueKind.Array || servers.GetArrayLength() == 0)
                {
                    errorCode = "missing_servers";
                    return false;
                }

                foreach (JsonElement srv in servers.EnumerateArray())
                {
                    if (srv.ValueKind != JsonValueKind.Object) continue;
                    string? server = GetString(srv, "address")?.Trim();
                    int? port = GetInt(srv, "port");
                    string? password = GetString(srv, "password");
                    if (string.IsNullOrWhiteSpace(server) || port is not (> 0 and <= 65535))
                    {
                        errorCode = "invalid_endpoint";
                        return false;
                    }
                    if (string.IsNullOrWhiteSpace(password))
                    {
                        errorCode = "missing_credentials";
                        return false;
                    }
                    if (!string.IsNullOrWhiteSpace(GetString(srv, "flow")))
                    {
                        errorCode = "unsupported_flow";
                        return false;
                    }

                    entries.Add((new Dictionary<string, object?>(StringComparer.Ordinal)
                    {
                        ["type"] = "trojan",
                        ["server"] = server,
                        ["port"] = port.Value,
                        ["password"] = password,
                        ["udp"] = true
                    }, []));
                }

                return entries.Count > 0 || (errorCode = "missing_credentials") == null;
            }

            case "shadowsocks":
            {
                if (!TryGetProp(settings, "servers", out JsonElement servers) || servers.ValueKind != JsonValueKind.Array || servers.GetArrayLength() == 0)
                {
                    errorCode = "missing_servers";
                    return false;
                }

                foreach (JsonElement srv in servers.EnumerateArray())
                {
                    if (srv.ValueKind != JsonValueKind.Object) continue;
                    string? server = GetString(srv, "address")?.Trim();
                    int? port = GetInt(srv, "port");
                    string? method = GetString(srv, "method")?.Trim().ToLowerInvariant();
                    string? password = GetString(srv, "password");
                    if (string.IsNullOrWhiteSpace(server) || port is not (> 0 and <= 65535))
                    {
                        errorCode = "invalid_endpoint";
                        return false;
                    }
                    if (string.IsNullOrWhiteSpace(method) || !SupportedShadowsocksCiphers.Contains(method))
                    {
                        errorCode = "unsupported_cipher";
                        return false;
                    }
                    if (string.IsNullOrWhiteSpace(password))
                    {
                        errorCode = "missing_credentials";
                        return false;
                    }

                    Dictionary<string, object?> map = new(StringComparer.Ordinal)
                    {
                        ["type"] = "ss",
                        ["server"] = server,
                        ["port"] = port.Value,
                        ["cipher"] = method,
                        ["password"] = password,
                        ["udp"] = true
                    };
                    if (GetBool(srv, "uot") == true)
                    {
                        map["udp-over-tcp"] = true;
                        int? uotVer = GetInt(srv, "UoTVersion");
                        if (uotVer is 1 or 2)
                        {
                            map["udp-over-tcp-version"] = uotVer.Value;
                        }
                    }

                    entries.Add((map, []));
                }

                return entries.Count > 0 || (errorCode = "missing_credentials") == null;
            }

            case "socks" or "http":
            {
                if (!TryGetProp(settings, "servers", out JsonElement servers) || servers.ValueKind != JsonValueKind.Array || servers.GetArrayLength() == 0)
                {
                    errorCode = "missing_servers";
                    return false;
                }

                foreach (JsonElement srv in servers.EnumerateArray())
                {
                    if (srv.ValueKind != JsonValueKind.Object) continue;
                    string? server = GetString(srv, "address")?.Trim();
                    int? port = GetInt(srv, "port");
                    if (string.IsNullOrWhiteSpace(server) || port is not (> 0 and <= 65535))
                    {
                        errorCode = "invalid_endpoint";
                        return false;
                    }

                    Dictionary<string, object?> map = new(StringComparer.Ordinal)
                    {
                        ["type"] = proto == "socks" ? "socks5" : "http",
                        ["server"] = server,
                        ["port"] = port.Value
                    };
                    if (proto == "socks") map["udp"] = true;

                    if (TryGetProp(srv, "users", out JsonElement users) && users.ValueKind == JsonValueKind.Array && users.GetArrayLength() > 0)
                    {
                        JsonElement firstUser = users[0];
                        if (firstUser.ValueKind == JsonValueKind.Object)
                        {
                            string? u = GetString(firstUser, "user");
                            string? p = GetString(firstUser, "pass");
                            if (!string.IsNullOrEmpty(u)) map["username"] = u;
                            if (!string.IsNullOrEmpty(p)) map["password"] = p;
                        }
                    }

                    entries.Add((map, []));
                }

                return entries.Count > 0 || (errorCode = "missing_servers") == null;
            }

            default:
                errorCode = $"unsupported_protocol:{proto}";
                return false;
        }
    }

    private static bool TryConvertXrayWireGuard(
        JsonElement settings,
        JsonElement streamSettings,
        bool hasStreamSettings,
        string displayLabel,
        out Dictionary<string, object?>? proxy,
        out List<string> diffs,
        out string? errorCode)
    {
        proxy = null;
        diffs = [];
        errorCode = null;

        if (!IsValidWireGuardKey(GetString(settings, "secretKey"), out string privateKey))
        {
            errorCode = "invalid_wireguard_key";
            return false;
        }

        List<string> addresses = GetStringList(settings, "address");
        string? ip = null;
        string? ipv6 = null;
        foreach (string addr in addresses)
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
            return false;
        }

        if (!TryGetProp(settings, "peers", out JsonElement peers) || peers.ValueKind != JsonValueKind.Array || peers.GetArrayLength() == 0)
        {
            errorCode = "missing_wireguard_peers";
            return false;
        }

        List<object?> peerList = [];
        string? firstServer = null;
        int firstPort = 0;
        string? firstPub = null;
        string? firstPsk = null;
        int? keepAlive = null;

        foreach (JsonElement p in peers.EnumerateArray())
        {
            if (p.ValueKind != JsonValueKind.Object) continue;
            string? ep = GetString(p, "endpoint")?.Trim();
            if (!TrySplitHostPort(ep, out string host, out int port))
            {
                errorCode = "invalid_endpoint";
                return false;
            }
            if (!IsValidWireGuardKey(GetString(p, "publicKey"), out string pub))
            {
                errorCode = "invalid_wireguard_key";
                return false;
            }
            string? pskRaw = GetString(p, "preSharedKey");
            string? psk = null;
            if (!string.IsNullOrWhiteSpace(pskRaw))
            {
                if (!IsValidWireGuardKey(pskRaw, out string validPsk))
                {
                    errorCode = "invalid_wireguard_key";
                    return false;
                }
                psk = validPsk;
            }

            List<string> allowedIps = GetStringList(p, "allowedIPs");
            if (allowedIps.Count == 0) allowedIps = ["0.0.0.0/0", "::/0"];

            firstServer ??= host;
            if (firstPort == 0) firstPort = port;
            firstPub ??= pub;
            firstPsk ??= psk;
            keepAlive ??= GetInt(p, "keepAlive");

            Dictionary<string, object?> peerObj = new(StringComparer.Ordinal)
            {
                ["server"] = host,
                ["port"] = port,
                ["public-key"] = pub,
                ["allowed-ips"] = allowedIps
            };
            if (psk is not null) peerObj["pre-shared-key"] = psk;
            peerList.Add(peerObj);
        }

        if (peerList.Count == 0 || firstServer is null || firstPort <= 0)
        {
            errorCode = "missing_wireguard_peers";
            return false;
        }

        Dictionary<string, object?> map = new(StringComparer.Ordinal)
        {
            ["type"] = "wireguard",
            ["server"] = firstServer,
            ["port"] = firstPort,
            ["private-key"] = privateKey,
            ["public-key"] = firstPub!,
            ["udp"] = true
        };
        if (ip is not null) map["ip"] = ip;
        if (ipv6 is not null) map["ipv6"] = ipv6;
        if (firstPsk is not null) map["pre-shared-key"] = firstPsk;
        if (peerList.Count > 1) map["peers"] = peerList;
        if (GetInt(settings, "mtu") is > 0 and <= 9000 and int mtu) map["mtu"] = mtu;
        if (GetInt(settings, "workers") is > 0 and <= 64 and int workers) map["workers"] = workers;
        if (keepAlive is > 0 and <= 3600) map["persistent-keepalive"] = keepAlive.Value;

        if (TryGetProp(settings, "reserved", out JsonElement resElem) && resElem.ValueKind is JsonValueKind.Array or JsonValueKind.String)
        {
            if (TryParseWireGuardReserved(resElem, out List<object?> reserved))
            {
                map["reserved"] = reserved;
            }
            else
            {
                errorCode = "invalid_wireguard_reserved";
                return false;
            }
        }

        if (GetBool(settings, "noKernelTun") == false || GetBool(settings, "kernelMode") == true)
        {
            diffs.Add("wg_system_interface_ignored");
        }
        if (HasNonEmptyProperty(settings, "domainStrategy"))
        {
            diffs.Add("ignored_sockopt_tuning");
        }

        if (hasStreamSettings && TryGetProp(streamSettings, "sockopt", out JsonElement sockopt) && sockopt.ValueKind == JsonValueKind.Object)
        {
            if (!TryApplyXraySockopt(map, sockopt, diffs, out errorCode))
            {
                return false;
            }
        }

        proxy = map;
        return true;
    }

    private static bool TryApplyXrayStreamSettings(
        string proto,
        Dictionary<string, object?> proxy,
        JsonElement stream,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;

        if (HasNonEmptyProperty(stream, "finalmask"))
        {
            errorCode = "unsupported_transport:finalmask";
            return false;
        }

        // 1. Security (none / tls / reality)
        string security = (GetString(stream, "security") ?? "none").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(security)) security = "none";

        if (security == "none")
        {
            if (proto == "trojan")
            {
                errorCode = "trojan_requires_tls";
                return false;
            }
        }
        else if (security == "tls")
        {
            if (proto == "shadowsocks")
            {
                errorCode = "incompatible_security_for_protocol";
                return false;
            }

            if (proto != "trojan")
            {
                proxy["tls"] = true;
            }

            if (TryGetProp(stream, "tlsSettings", out JsonElement tls) && tls.ValueKind == JsonValueKind.Object)
            {
                if (!TryApplyXrayTlsSettings(proto, proxy, tls, diffs, out errorCode))
                {
                    return false;
                }
            }
        }
        else if (security == "reality")
        {
            if (proto is not ("vless" or "vmess" or "trojan"))
            {
                errorCode = "incompatible_security_for_protocol";
                return false;
            }

            if (proto != "trojan")
            {
                proxy["tls"] = true;
            }

            if (!TryGetProp(stream, "realitySettings", out JsonElement reality) || reality.ValueKind != JsonValueKind.Object)
            {
                errorCode = "missing_reality_public_key";
                return false;
            }

            if (!TryApplyXrayRealitySettings(proto, proxy, reality, diffs, out errorCode))
            {
                return false;
            }
        }
        else
        {
            errorCode = $"unsupported_security:{security}";
            return false;
        }

        // 2. Transport network
        string network = (GetString(stream, "network") ?? "tcp").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(network) || network == "raw") network = "tcp";

        if (!TryApplyXrayTransport(proto, proxy, stream, network, diffs, out errorCode))
        {
            return false;
        }

        // 3. Sockopt
        if (TryGetProp(stream, "sockopt", out JsonElement sockopt) && sockopt.ValueKind == JsonValueKind.Object)
        {
            if (!TryApplyXraySockopt(proxy, sockopt, diffs, out errorCode))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryApplyXrayTlsSettings(
        string proto,
        Dictionary<string, object?> proxy,
        JsonElement tls,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;

        // Fail closed on critical TLS verification/mTLS constraints mihomo cannot represent without weakening security.
        if (HasNonEmptyProperty(tls, "certificates", "certificateFile", "keyFile",
                "pinnedPeerCertificatePublicKeySha256", "verifyPeerCertInNames",
                "minVersion", "maxVersion", "cipherSuites") ||
            GetBool(tls, "disableSystemRoot") == true)
        {
            errorCode = "unsupported_tls_security_option";
            return false;
        }

        string sniKey = proto is "trojan" or "http" ? "sni" : "servername";
        string? sni = GetString(tls, "serverName")?.Trim();
        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy[sniKey] = sni;
        }

        if (GetBool(tls, "allowInsecure") == true)
        {
            proxy["skip-cert-verify"] = true;
        }

        List<string> alpn = GetStringList(tls, "alpn");
        if (alpn.Count > 0 && proto is "vless" or "vmess" or "trojan")
        {
            proxy["alpn"] = alpn;
        }

        string? fp = GetString(tls, "fingerprint")?.Trim();
        if (!string.IsNullOrWhiteSpace(fp) && proto is "vless" or "vmess" or "trojan")
        {
            if (SupportedUtlsFingerprints.Contains(fp))
            {
                proxy["client-fingerprint"] = fp.ToLowerInvariant();
            }
            else
            {
                diffs.Add("utls_fingerprint_fallback");
                proxy["client-fingerprint"] = "chrome";
            }
        }

        // Leaf certificate SHA-256 pinning (single pin maps to mihomo `fingerprint`).
        List<string> pins = GetStringList(tls, "pinnedPeerCertificateChainSha256", "pinnedPeerCertSha256");
        if (pins.Count == 1)
        {
            proxy["fingerprint"] = pins[0];
        }
        else if (pins.Count > 1)
        {
            errorCode = "unsupported_tls_security_option";
            return false;
        }

        string? echConfig = GetString(tls, "echConfigList")?.Trim();
        if (!string.IsNullOrWhiteSpace(echConfig) && proto is "vless" or "vmess" or "trojan")
        {
            proxy["ech-opts"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["enable"] = true,
                ["config"] = echConfig
            };
        }

        if (HasNonEmptyProperty(tls, "echForceQuery") || GetBool(tls, "enableSessionResumption") == false)
        {
            diffs.Add("ignored_tls_tuning");
        }

        return true;
    }

    private static bool TryApplyXrayRealitySettings(
        string proto,
        Dictionary<string, object?> proxy,
        JsonElement reality,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;

        // Post-quantum ML-DSA-65 verification cannot be silently discarded!
        if (HasNonEmptyProperty(reality, "mldsa65Verify"))
        {
            errorCode = "unsupported_reality_mldsa65";
            return false;
        }

        string? rawPub = GetString(reality, "publicKey", "password");
        if (!IsValidRealityPublicKey(rawPub, out string normalizedPub))
        {
            errorCode = "missing_reality_public_key";
            return false;
        }

        string? rawSid = GetString(reality, "shortId");
        if (!IsValidRealityShortId(rawSid, out string normalizedSid))
        {
            errorCode = "invalid_reality_short_id";
            return false;
        }

        Dictionary<string, object?> realityOpts = new(StringComparer.Ordinal)
        {
            ["public-key"] = normalizedPub
        };
        if (!string.IsNullOrEmpty(normalizedSid))
        {
            realityOpts["short-id"] = normalizedSid;
        }
        proxy["reality-opts"] = realityOpts;

        string sniKey = proto == "trojan" ? "sni" : "servername";
        string? sni = GetString(reality, "serverName")?.Trim();
        if (!string.IsNullOrWhiteSpace(sni))
        {
            proxy[sniKey] = sni;
        }

        string? fp = GetString(reality, "fingerprint")?.Trim();
        if (string.IsNullOrWhiteSpace(fp))
        {
            proxy["client-fingerprint"] = "chrome";
        }
        else if (SupportedUtlsFingerprints.Contains(fp))
        {
            proxy["client-fingerprint"] = fp.ToLowerInvariant();
        }
        else
        {
            diffs.Add("utls_fingerprint_fallback");
            proxy["client-fingerprint"] = "chrome";
        }

        string? spiderX = GetString(reality, "spiderX")?.Trim();
        if (!string.IsNullOrWhiteSpace(spiderX) && spiderX != "/")
        {
            diffs.Add("ignored_reality_spiderx");
        }

        return true;
    }

    private static bool TryApplyXrayTransport(
        string proto,
        Dictionary<string, object?> proxy,
        JsonElement stream,
        string network,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;

        if (proto is "shadowsocks" or "socks" or "http")
        {
            if (network != "tcp")
            {
                errorCode = $"incompatible_transport:{network}";
                return false;
            }
            return true;
        }

        switch (network)
        {
            case "tcp":
            {
                JsonElement tcp = default;
                bool hasTcp = (TryGetProp(stream, "tcpSettings", out tcp) && tcp.ValueKind == JsonValueKind.Object) ||
                              (TryGetProp(stream, "rawSettings", out tcp) && tcp.ValueKind == JsonValueKind.Object);
                if (hasTcp && TryGetProp(tcp, "header", out JsonElement header) && header.ValueKind == JsonValueKind.Object)
                {
                    string hType = (GetString(header, "type") ?? "none").Trim().ToLowerInvariant();
                    if (hType == "http")
                    {
                        if (proto is not ("vless" or "vmess"))
                        {
                            errorCode = "incompatible_transport:http";
                            return false;
                        }
                        proxy["network"] = "http";
                        Dictionary<string, object?> httpOpts = new(StringComparer.Ordinal);
                        if (TryGetProp(header, "request", out JsonElement req) && req.ValueKind == JsonValueKind.Object)
                        {
                            string? method = GetString(req, "method")?.Trim();
                            if (!string.IsNullOrWhiteSpace(method)) httpOpts["method"] = method;
                            List<string> paths = GetStringList(req, "path");
                            if (paths.Count > 0) httpOpts["path"] = paths;
                            if (TryGetProp(req, "headers", out JsonElement hdrs) && hdrs.ValueKind == JsonValueKind.Object)
                            {
                                Dictionary<string, object?> hMap = new(StringComparer.Ordinal);
                                foreach (JsonProperty hp in hdrs.EnumerateObject())
                                {
                                    List<string> vals = GetStringList(hdrs, hp.Name);
                                    if (vals.Count > 0) hMap[hp.Name] = vals;
                                }
                                if (hMap.Count > 0) httpOpts["headers"] = hMap;
                            }
                        }
                        if (httpOpts.Count > 0) proxy["http-opts"] = httpOpts;
                    }
                    else if (hType is not ("" or "none"))
                    {
                        errorCode = $"unsupported_tcp_header:{hType}";
                        return false;
                    }
                }
                return true;
            }

            case "ws":
            {
                if (proto is not ("vless" or "vmess" or "trojan"))
                {
                    errorCode = "incompatible_transport:ws";
                    return false;
                }

                proxy["network"] = "ws";
                if (TryGetProp(stream, "wsSettings", out JsonElement ws) && ws.ValueKind == JsonValueKind.Object)
                {
                    Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal);
                    string? path = GetString(ws, "path");
                    if (!string.IsNullOrEmpty(path))
                    {
                        if (TryParseWsEarlyDataFromPath(ref path, out int ed))
                        {
                            wsOpts["max-early-data"] = ed;
                            wsOpts["early-data-header-name"] = "Sec-WebSocket-Protocol";
                        }
                        wsOpts["path"] = path;
                    }

                    Dictionary<string, object?> headers = GetStringMap(ws, "headers");
                    string? host = GetString(ws, "host")?.Trim();
                    if (!string.IsNullOrWhiteSpace(host) && !headers.Keys.Any(k => k.Equals("Host", StringComparison.OrdinalIgnoreCase)))
                    {
                        headers["Host"] = host;
                    }
                    if (headers.Count > 0) wsOpts["headers"] = headers;
                    if (wsOpts.Count > 0) proxy["ws-opts"] = wsOpts;

                    if (GetInt(ws, "heartbeatPeriod") is > 0)
                    {
                        diffs.Add("ignored_transport_tuning");
                    }
                }
                return true;
            }

            case "httpupgrade":
            {
                if (proto is not ("vless" or "vmess" or "trojan"))
                {
                    errorCode = "incompatible_transport:httpupgrade";
                    return false;
                }

                proxy["network"] = "ws";
                Dictionary<string, object?> wsOpts = new(StringComparer.Ordinal)
                {
                    ["v2ray-http-upgrade"] = true
                };
                if (TryGetProp(stream, "httpupgradeSettings", out JsonElement hu) && hu.ValueKind == JsonValueKind.Object)
                {
                    string? path = GetString(hu, "path");
                    if (!string.IsNullOrEmpty(path)) wsOpts["path"] = path;
                    Dictionary<string, object?> headers = GetStringMap(hu, "headers");
                    string? host = GetString(hu, "host")?.Trim();
                    if (!string.IsNullOrWhiteSpace(host) && !headers.Keys.Any(k => k.Equals("Host", StringComparison.OrdinalIgnoreCase)))
                    {
                        headers["Host"] = host;
                    }
                    if (headers.Count > 0) wsOpts["headers"] = headers;
                }
                proxy["ws-opts"] = wsOpts;
                return true;
            }

            case "grpc":
            {
                if (proto is not ("vless" or "vmess" or "trojan"))
                {
                    errorCode = "incompatible_transport:grpc";
                    return false;
                }

                proxy["network"] = "grpc";
                if (TryGetProp(stream, "grpcSettings", out JsonElement grpc) && grpc.ValueKind == JsonValueKind.Object)
                {
                    Dictionary<string, object?> grpcOpts = new(StringComparer.Ordinal);
                    string? serviceName = GetString(grpc, "serviceName")?.Trim();
                    if (!string.IsNullOrWhiteSpace(serviceName))
                    {
                        grpcOpts["grpc-service-name"] = serviceName;
                    }

                    string? ua = GetString(grpc, "user_agent")?.Trim();
                    if (!string.IsNullOrWhiteSpace(ua))
                    {
                        grpcOpts["grpc-user-agent"] = ua;
                    }

                    int? idleTimeout = GetInt(grpc, "idle_timeout");
                    if (idleTimeout is > 0)
                    {
                        grpcOpts["ping-interval"] = idleTimeout.Value;
                    }

                    string? authority = GetString(grpc, "authority")?.Trim();
                    if (!string.IsNullOrWhiteSpace(authority))
                    {
                        string sniKey = proto == "trojan" ? "sni" : "servername";
                        if (!proxy.ContainsKey(sniKey))
                        {
                            proxy[sniKey] = authority;
                        }
                        else if (!string.Equals(proxy[sniKey]?.ToString(), authority, StringComparison.OrdinalIgnoreCase))
                        {
                            diffs.Add("grpc_authority_merged");
                        }
                    }

                    if (HasNonEmptyProperty(grpc, "permit_without_stream", "initial_windows_size", "health_check_timeout"))
                    {
                        diffs.Add("ignored_transport_tuning");
                    }

                    if (grpcOpts.Count > 0) proxy["grpc-opts"] = grpcOpts;
                }
                return true;
            }

            case "h2" or "http":
            {
                if (proto is not ("vless" or "vmess"))
                {
                    errorCode = "incompatible_transport:h2";
                    return false;
                }

                proxy["network"] = "h2";
                if (TryGetProp(stream, "httpSettings", out JsonElement h2) && h2.ValueKind == JsonValueKind.Object)
                {
                    Dictionary<string, object?> h2Opts = new(StringComparer.Ordinal);
                    List<string> hosts = GetStringList(h2, "host");
                    if (hosts.Count > 0) h2Opts["host"] = hosts;
                    string? path = GetString(h2, "path");
                    if (!string.IsNullOrEmpty(path)) h2Opts["path"] = path;
                    if (h2Opts.Count > 0) proxy["h2-opts"] = h2Opts;

                    string? method = GetString(h2, "method")?.Trim();
                    if (!string.IsNullOrWhiteSpace(method) && !method.Equals("PUT", StringComparison.OrdinalIgnoreCase))
                    {
                        errorCode = "unsupported_h2_method";
                        return false;
                    }
                    if (HasNonEmptyProperty(h2, "headers", "read_idle_timeout", "health_check_timeout"))
                    {
                        diffs.Add("ignored_transport_tuning");
                    }
                }
                return true;
            }

            case "xhttp" or "splithttp":
            {
                if (proto != "vless")
                {
                    errorCode = "incompatible_transport:xhttp";
                    return false;
                }

                proxy["network"] = "xhttp";
                JsonElement xhttp = default;
                bool hasXhttp = (TryGetProp(stream, "xhttpSettings", out xhttp) && xhttp.ValueKind == JsonValueKind.Object) ||
                                (TryGetProp(stream, "splithttpSettings", out xhttp) && xhttp.ValueKind == JsonValueKind.Object);
                if (hasXhttp)
                {
                    if (!TryApplyXrayXhttpSettings(proxy, xhttp, diffs, out errorCode))
                    {
                        return false;
                    }
                }
                return true;
            }

            case "kcp" or "mkcp":
            {
                if (proto != "vmess")
                {
                    errorCode = "incompatible_transport:kcp";
                    return false;
                }

                proxy["network"] = "mkcp";
                if (TryGetProp(stream, "kcpSettings", out JsonElement kcp) && kcp.ValueKind == JsonValueKind.Object)
                {
                    Dictionary<string, object?> mkcpOpts = new(StringComparer.Ordinal);
                    if (GetInt(kcp, "mtu") is > 0 and int mtu) mkcpOpts["mtu"] = mtu;
                    if (GetInt(kcp, "tti") is > 0 and int tti) mkcpOpts["tti"] = tti;
                    if (GetInt(kcp, "uplinkCapacity") is >= 0 and int up) mkcpOpts["uplink-capacity"] = up;
                    if (GetInt(kcp, "downlinkCapacity") is >= 0 and int dn) mkcpOpts["downlink-capacity"] = dn;
                    if (GetBool(kcp, "congestion") is bool cong) mkcpOpts["congestion"] = cong;
                    if (GetInt(kcp, "readBufferSize") is > 0 and int rb) mkcpOpts["read-buffer"] = rb;
                    if (GetInt(kcp, "writeBufferSize") is > 0 and int wb) mkcpOpts["write-buffer"] = wb;
                    string? seed = GetString(kcp, "seed");
                    if (!string.IsNullOrEmpty(seed)) mkcpOpts["seed"] = seed;
                    if (TryGetProp(kcp, "header", out JsonElement hdr) && hdr.ValueKind == JsonValueKind.Object)
                    {
                        string? ht = GetString(hdr, "type")?.Trim();
                        if (!string.IsNullOrWhiteSpace(ht))
                        {
                            mkcpOpts["header"] = ht;
                        }
                        if (HasNonEmptyProperty(hdr, "domain"))
                        {
                            diffs.Add("ignored_transport_tuning");
                        }
                    }
                    if (mkcpOpts.Count > 0) proxy["mkcp-opts"] = mkcpOpts;
                }
                return true;
            }

            default:
                errorCode = $"unsupported_transport:{network}";
                return false;
        }
    }

    private static bool TryApplyXrayXhttpSettings(
        Dictionary<string, object?> proxy,
        JsonElement xhttp,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;
        Dictionary<string, object?> opts = new(StringComparer.Ordinal);

        string? mode = GetString(xhttp, "mode")?.Trim().ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(mode))
        {
            if (!SupportedXhttpModes.Contains(mode))
            {
                errorCode = $"unsupported_xhttp_mode:{mode}";
                return false;
            }
            opts["mode"] = mode;
        }

        string? path = GetString(xhttp, "path");
        if (!string.IsNullOrEmpty(path)) opts["path"] = path;

        string? host = GetString(xhttp, "host")?.Trim();
        if (!string.IsNullOrWhiteSpace(host)) opts["host"] = host;

        if (TryGetProp(xhttp, "extra", out JsonElement extra) && extra.ValueKind == JsonValueKind.Object)
        {
            Dictionary<string, object?> headers = GetStringMap(extra, "headers");
            if (headers.Count > 0) opts["headers"] = headers;

            if (GetBool(extra, "noGRPCHeader") == true) opts["no-grpc-header"] = true;
            if (GetString(extra, "xPaddingBytes") is { Length: > 0 } pad) opts["x-padding-bytes"] = pad;
            if (GetBool(extra, "xPaddingObfsMode") == true) opts["x-padding-obfs-mode"] = true;
            if (GetString(extra, "xPaddingKey") is { Length: > 0 } pk) opts["x-padding-key"] = pk;
            if (GetString(extra, "xPaddingHeader") is { Length: > 0 } ph) opts["x-padding-header"] = ph;
            if (GetString(extra, "xPaddingPlacement") is { Length: > 0 } pp) opts["x-padding-placement"] = pp;
            if (GetString(extra, "xPaddingMethod") is { Length: > 0 } pm) opts["x-padding-method"] = pm;
            if (GetString(extra, "uplinkHTTPMethod") is { Length: > 0 } um) opts["uplink-http-method"] = um;
            if (GetString(extra, "scMaxEachPostBytes") is { Length: > 0 } smep) opts["sc-max-each-post-bytes"] = smep;
            if (GetString(extra, "scMinPostsIntervalMs") is { Length: > 0 } smpi) opts["sc-min-posts-interval-ms"] = smpi;

            if (TryGetProp(extra, "xmux", out JsonElement xmux) && xmux.ValueKind == JsonValueKind.Object)
            {
                Dictionary<string, object?> reuse = new(StringComparer.Ordinal);
                if (GetString(xmux, "maxConcurrency") is { Length: > 0 } mc) reuse["max-concurrency"] = mc;
                if (GetString(xmux, "maxConnections") is { Length: > 0 } mn) reuse["max-connections"] = mn;
                if (GetString(xmux, "cMaxReuseTimes") is { Length: > 0 } cr) reuse["c-max-reuse-times"] = cr;
                if (GetString(xmux, "hMaxRequestTimes") is { Length: > 0 } hr) reuse["h-max-request-times"] = hr;
                if (GetString(xmux, "hMaxReusableSecs") is { Length: > 0 } hs) reuse["h-max-reusable-secs"] = hs;
                if (GetString(xmux, "hKeepAlivePeriod") is { Length: > 0 } hk) reuse["h-keep-alive-period"] = hk;
                if (reuse.Count > 0) opts["reuse-settings"] = reuse;
            }

            if (TryGetProp(extra, "downloadSettings", out JsonElement ds) && ds.ValueKind == JsonValueKind.Object)
            {
                if (string.Equals(mode, "stream-one", StringComparison.OrdinalIgnoreCase))
                {
                    errorCode = "incompatible_xhttp_download_mode";
                    return false;
                }

                string dsNet = (GetString(ds, "network") ?? "xhttp").Trim().ToLowerInvariant();
                if (dsNet is not ("xhttp" or "splithttp"))
                {
                    errorCode = "incompatible_xhttp_download_transport";
                    return false;
                }

                Dictionary<string, object?> dsMap = new(StringComparer.Ordinal);
                if (GetString(ds, "address") is { Length: > 0 } dsAddr) dsMap["server"] = dsAddr.Trim();
                if (GetInt(ds, "port") is > 0 and <= 65535 and int dsPort) dsMap["port"] = dsPort;

                string dsSec = (GetString(ds, "security") ?? "none").Trim().ToLowerInvariant();
                if (dsSec == "tls")
                {
                    dsMap["tls"] = true;
                    if (TryGetProp(ds, "tlsSettings", out JsonElement dsTls) && dsTls.ValueKind == JsonValueKind.Object)
                    {
                        if (!TryApplyXrayTlsSettings("vless", dsMap, dsTls, diffs, out errorCode))
                        {
                            return false;
                        }
                    }
                }
                else if (dsSec == "reality")
                {
                    dsMap["tls"] = true;
                    if (!TryGetProp(ds, "realitySettings", out JsonElement dsReality) || dsReality.ValueKind != JsonValueKind.Object ||
                        !TryApplyXrayRealitySettings("vless", dsMap, dsReality, diffs, out errorCode))
                    {
                        errorCode ??= "missing_reality_public_key";
                        return false;
                    }
                }

                JsonElement dsXhttp = default;
                if ((TryGetProp(ds, "xhttpSettings", out dsXhttp) && dsXhttp.ValueKind == JsonValueKind.Object) ||
                    (TryGetProp(ds, "splithttpSettings", out dsXhttp) && dsXhttp.ValueKind == JsonValueKind.Object))
                {
                    if (GetString(dsXhttp, "path") is { Length: > 0 } dp) dsMap["path"] = dp;
                    if (GetString(dsXhttp, "host") is { Length: > 0 } dh) dsMap["host"] = dh.Trim();
                }

                if (dsMap.Count > 0) opts["download-settings"] = dsMap;
            }
        }

        if (opts.Count > 0) proxy["xhttp-opts"] = opts;
        return true;
    }

    private static bool TryApplyXraySockopt(
        Dictionary<string, object?> proxy,
        JsonElement sockopt,
        List<string> diffs,
        out string? errorCode)
    {
        errorCode = null;

        string? tproxy = GetString(sockopt, "tproxy")?.Trim().ToLowerInvariant();
        if (!string.IsNullOrEmpty(tproxy) && tproxy != "off")
        {
            errorCode = "unsupported_sockopt_tproxy";
            return false;
        }

        if (GetBool(sockopt, "tcpFastOpen") == true) proxy["tfo"] = true;
        if (GetBool(sockopt, "tcpMptcp") == true) proxy["mptcp"] = true;

        if (HasNonEmptyProperty(sockopt, "mark", "interface", "domainStrategy",
                "tcpKeepAliveIdle", "tcpKeepAliveInterval", "tcpCongestion",
                "happyEyeballs", "tcpMaxSeg", "tcpWindowClamp", "customSockopt"))
        {
            diffs.Add("ignored_sockopt_tuning");
        }

        return true;
    }

    private static bool TrySplitHostPort(string? endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint)) return false;
        string s = endpoint.Trim();
        if (s.StartsWith('['))
        {
            int close = s.IndexOf("]:", StringComparison.Ordinal);
            if (close <= 1) return false;
            host = s[1..close];
            return int.TryParse(s[(close + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
                   port is >= 1 and <= 65535;
        }

        int colon = s.LastIndexOf(':');
        if (colon <= 0) return false;
        host = s[..colon].Trim();
        return !string.IsNullOrWhiteSpace(host) &&
               int.TryParse(s[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
               port is >= 1 and <= 65535;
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
