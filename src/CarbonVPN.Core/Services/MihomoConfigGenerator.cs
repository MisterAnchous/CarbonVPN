using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;
using YamlDotNet.Serialization;

namespace CarbonVPN.Core.Services;

public sealed record GeneratedMihomoConfig(
    string Yaml,
    List<string> Warnings,
    string ActiveMainNode,
    Dictionary<string, TunnelRuntimeStatus> InitialTunnelStatuses,
    int EffectiveProbePort = 0,
    string? ActiveSmartGoogleAiNode = null,
    IReadOnlyList<int>? EffectiveProbePorts = null,
    IReadOnlyDictionary<string, string>? RawTunnelTargets = null,
    string? FaceitWeb = null,
    string? FaceitFar = null,
    bool HasMoscowServers = false,
    string ChromeUdpTarget = "MAIN-VPN",
    bool AdBlockApplied = false,
    bool RuDirectApplied = false)
{
    internal RoutePlan Plan { get; init; } = new();
    internal RecoveryRoute[] RecoveryRoutes { get; init; } = [];

    private string? ResolveRawTunnelTarget(string tunnelId)
    {
        if (RawTunnelTargets is not null && RawTunnelTargets.TryGetValue(tunnelId, out string? raw))
        {
            return raw;
        }

        return InitialTunnelStatuses.TryGetValue(tunnelId, out TunnelRuntimeStatus? status)
            ? status.EffectiveTarget
            : null;
    }

    internal Dictionary<string, string> MainSelectorTargets(IEnumerable<TunnelRule> tunnels)
    {
        Dictionary<string, string> targets = new(StringComparer.Ordinal)
        {
            ["MAIN-VPN"] = ActiveMainNode,
            [MihomoConfigGenerator.ChromeUdpGroup] = ChromeUdpTarget
        };
        foreach (TunnelRule tunnel in tunnels.Where(t => t.Enabled && !t.AlwaysOn))
        {
            if (ResolveRawTunnelTarget(tunnel.Id) is { } target)
            {
                targets[$"TUNNEL_{tunnel.Id}"] = target;
            }
        }
        return targets;
    }

    internal Dictionary<string, string> AllSelectorTargets(IEnumerable<TunnelRule> tunnels)
    {
        Dictionary<string, string> targets = new(StringComparer.Ordinal)
        {
            ["MAIN-VPN"] = ActiveMainNode,
            [MihomoConfigGenerator.ChromeUdpGroup] = ChromeUdpTarget
        };
        if (!string.IsNullOrWhiteSpace(ActiveSmartGoogleAiNode))
        {
            targets[MihomoConfigGenerator.SmartGoogleAiGroupName] = ActiveSmartGoogleAiNode;
        }
        foreach (TunnelRule tunnel in tunnels.Where(t => t.Enabled))
        {
            if (ResolveRawTunnelTarget(tunnel.Id) is { } target)
            {
                targets[$"TUNNEL_{tunnel.Id}"] = target;
            }
        }
        return targets;
    }
}

/// <summary>
/// Generates production (TUN) and isolated test (no-TUN) Mihomo YAML configurations
/// using redir-host DNS, country url-test groups, per-tunnel selectors, and kill-switch rules.
/// </summary>
public static partial class MihomoConfigGenerator
{
    internal const string ChromeUdpGroup = "CHROME-UDP-443";
    internal const int SelectionToleranceMs = 40;
    internal static string ChromeTarget(bool vpnEnabled, bool compatibility) =>
        vpnEnabled && compatibility ? "REJECT" : "MAIN-VPN";

    public const int DefaultProbePort = 17891;
    public const int DefaultProbeSlotCount = 4;
    public const string ProbeSelectGroupName = "PROBE-SELECT";
    public const string ProbeListenerName = "carbonvpn-probe-http";
    public const string SmartGoogleAiGroupName = "SMART_GOOGLE_AI";
    public static string FaceitServiceProcessName => PresetCatalog.Faceit.ServiceProcessName;
    public static string FaceitDomain => PresetCatalog.Faceit.SiteDomain;
    public const string FaceitFarUdpGroupName = "FACEIT-FAR-UDP";
    public const string FaceitMoscowGroupName = "FACEIT-MOSCOW";
    public const string FaceitDirectTarget = "DIRECT";

    public static IReadOnlyList<string> FaceitMoscowWhitelistResetDomains => PresetCatalog.Faceit.ResetDomains;

    internal static bool IsFaceitDomain(string domain, FaceitPreset? preset = null)
    {
        string siteDomain = (preset ?? PresetCatalog.Faceit).SiteDomain;
        return domain.Equals(siteDomain, StringComparison.OrdinalIgnoreCase) ||
               domain.EndsWith("." + siteDomain, StringComparison.OrdinalIgnoreCase);
    }

    public static string? NormalizeFaceitMoscowServer(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        return string.Equals(trimmed, FaceitDirectTarget, StringComparison.OrdinalIgnoreCase)
            ? FaceitDirectTarget
            : trimmed;
    }

    public static string? NormalizeFaceitFarServer(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        return raw.Trim();
    }

    public static List<string> SelectFaceitFarUdpNodeNames(IEnumerable<ServerNode> nodes, FaceitPreset? preset = null)
    {
        FaceitPreset faceit = preset ?? PresetCatalog.Faceit;
        List<ServerNode> udpNodes =
        [
            .. nodes.Where(n => n.Chain == null &&
                !string.IsNullOrWhiteSpace(n.Name) &&
                faceit.FarUdpProtocolSet.Contains(n.Protocol))
        ];

        List<string> primary =
        [
            .. udpNodes
                .Where(n => faceit.FarPrimaryCountrySet.Contains(n.CountryCode))
                .Select(n => n.Name)
                .Distinct(StringComparer.Ordinal)
        ];
        if (primary.Count > 0)
        {
            return primary;
        }

        return
        [
            .. udpNodes
                .Where(n => faceit.FarFallbackCountrySet.Contains(n.CountryCode))
                .Select(n => n.Name)
                .Distinct(StringComparer.Ordinal)
        ];
    }

    public static string[] BuildFaceitMoscowWhitelistRules(string moscowTarget, string farTarget, FaceitPreset? preset = null)
    {
        FaceitPreset faceit = preset ?? PresetCatalog.Faceit;
        List<string> list = new(faceit.MoscowDirectCidrs.Count + faceit.DirectDomains.Count + 4);
        foreach (string cidr in faceit.MoscowDirectCidrs)
        {
            list.Add($"AND,((PROCESS-NAME,{faceit.ServiceProcessName}),(NETWORK,UDP),(DST-PORT,{faceit.UdpProbePort}),(IP-CIDR,{cidr},no-resolve)),DIRECT");
        }

        list.Add($"AND,((PROCESS-NAME,{faceit.ServiceProcessName}),(NETWORK,UDP),(DST-PORT,{faceit.UdpProbePort})),{farTarget}");
        list.Add($"DOMAIN-SUFFIX,{faceit.MoscowPingDomain},{moscowTarget}");
        list.Add($"DOMAIN-SUFFIX,{faceit.GlobalPingDomain},{farTarget}");
        // Keep the site and API below the more specific regional probe rules.
        list.Add($"DOMAIN-SUFFIX,{faceit.SiteDomain},{moscowTarget}");
        foreach (string directDomain in faceit.DirectDomains)
        {
            list.Add($"DOMAIN-SUFFIX,{directDomain},DIRECT");
        }

        return [.. list];
    }

    public static string GetProbeSelectGroupName(int slotIndex) =>
        slotIndex <= 0 ? ProbeSelectGroupName : $"{ProbeSelectGroupName}-{slotIndex}";

    public static string GetProbeListenerName(int slotIndex) =>
        slotIndex <= 0 ? ProbeListenerName : $"{ProbeListenerName}-{slotIndex}";

    public static bool IsProbeSelectGroup(string? groupName) =>
        !string.IsNullOrWhiteSpace(groupName) &&
        (string.Equals(groupName, ProbeSelectGroupName, StringComparison.Ordinal) ||
         groupName.StartsWith(ProbeSelectGroupName + "-", StringComparison.Ordinal));

    public static readonly string[] SmartGoogleAiProcesses =
    [
        "Antigravity.exe",
        "language_server.exe",
        "language_server_windows_x64.exe",
        "Gemini.exe",
        "GeminiAppLauncher.exe",
        "GeminiConnector.exe"
    ];

    public static readonly string[] SmartGoogleAiDomains =
    [
        "gemini.google.com",
        "aistudio.google.com",
        "notebooklm.google.com",
        "labs.google",
        "google.com",
        "google.ru",
        "ogs.google.com",
        "accounts.google.com",
        "generativelanguage.googleapis.com",
        "proactivebackend-pa.googleapis.com",
        "alkalimining-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "gemini.gstatic.com",
        "antigravity.google",
        "antigravity-pa.googleapis.com",
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "autopush-cloudcode-pa.googleapis.com",
        "oauth2.googleapis.com",
        "gstatic.com",
        "googleapis.com"
    ];

    private static readonly ISerializer YamlSerializer = new SerializerBuilder()
        .ConfigureDefaultValuesHandling(DefaultValuesHandling.Preserve)
        .WithEventEmitter(next => new SafeYamlStringEmitter(next))
        .DisableAliases()
        .Build();

    /// <summary>
    /// Forces quoting on strings that Go's yaml.v3 would otherwise coerce into integers, floats,
    /// or YAML 1.1 booleans (e.g. REALITY short-id values like "01", "0123", "12e4", "1e02").
    /// </summary>
    private sealed class SafeYamlStringEmitter(IEventEmitter nextEmitter) : YamlDotNet.Serialization.EventEmitters.ChainedEventEmitter(nextEmitter)
    {
        public override void Emit(ScalarEventInfo eventInfo, YamlDotNet.Core.IEmitter emitter)
        {
            if (eventInfo.Source.Type == typeof(string) &&
                eventInfo.Source.Value is string s &&
                eventInfo.Style == YamlDotNet.Core.ScalarStyle.Any &&
                NeedsExplicitYamlQuoting(s))
            {
                eventInfo.Style = YamlDotNet.Core.ScalarStyle.DoubleQuoted;
            }

            base.Emit(eventInfo, emitter);
        }

        private static bool NeedsExplicitYamlQuoting(string s)
        {
            if (s.Length == 0) return false;

            if (s.Equals("y", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("n", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("no", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("on", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("off", StringComparison.OrdinalIgnoreCase) ||
                s.Equals(".inf", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("+.inf", StringComparison.OrdinalIgnoreCase) ||
                s.Equals("-.inf", StringComparison.OrdinalIgnoreCase) ||
                s.Equals(".nan", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Quote strings Go's yaml.v3 would coerce into !!int or !!float (e.g. "01", "0123",
            // "12e4", "0x1a"), while leaving dotted non-numeric strings such as IPv4 ("127.0.0.1") unquoted.
            ReadOnlySpan<char> span = s.AsSpan();
            if (span[0] is '+' or '-')
            {
                span = span[1..];
                if (span.Length == 0) return false;
            }

            if (span.Length > 2 && span[0] == '0' && span[1] is 'x' or 'X')
            {
                return IsAllMatching(span[2..], c => char.IsAsciiHexDigit(c) || c == '_');
            }

            if (span.Length > 2 && span[0] == '0' && span[1] is 'o' or 'O')
            {
                return IsAllMatching(span[2..], c => c is (>= '0' and <= '7') or '_');
            }

            if (span.Length > 2 && span[0] == '0' && span[1] is 'b' or 'B')
            {
                return IsAllMatching(span[2..], c => c is '0' or '1' or '_');
            }

            int dots = 0;
            int exps = 0;
            bool hasDigit = false;
            for (int i = 0; i < span.Length; i++)
            {
                char c = span[i];
                if (char.IsAsciiDigit(c))
                {
                    hasDigit = true;
                }
                else if (c == '_')
                {
                    continue;
                }
                else if (c == '.' && exps == 0 && ++dots <= 1)
                {
                    continue;
                }
                else if (c is 'e' or 'E' && hasDigit && ++exps == 1)
                {
                    if (i + 1 < span.Length && span[i + 1] is '+' or '-')
                    {
                        i++;
                    }
                    if (i + 1 >= span.Length || !char.IsAsciiDigit(span[i + 1]))
                    {
                        return false;
                    }
                }
                else
                {
                    return false;
                }
            }

            return hasDigit;
        }

        private static bool IsAllMatching(ReadOnlySpan<char> span, Func<char, bool> predicate)
        {
            bool anyNonUnderscore = false;
            foreach (char c in span)
            {
                if (!predicate(c)) return false;
                if (c != '_') anyNonUnderscore = true;
            }
            return anyNonUnderscore;
        }
    }

    public static GeneratedMihomoConfig Generate(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes,
        bool enableTun = true,
        int? overrideMixedPort = null,
        int? overrideApiPort = null,
        string? overrideInterfaceName = null,
        bool preferredInterfaceIsUp = true,
        int? overrideProbePort = null,
        IReadOnlyList<int>? overrideProbePorts = null,
        string? overrideApiSecret = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(nodes);

        using IDisposable? langScope = AppLanguages.IsSupported(config.Language)
            ? AppLocalization.PushScope(config.Language)
            : null;

        int effectiveMixedPort = overrideMixedPort ?? config.MixedPort;
        int effectiveApiPort = overrideApiPort ?? config.ApiPort;
        string effectiveApiSecret = string.IsNullOrWhiteSpace(overrideApiSecret) ? config.ApiSecret : overrideApiSecret;
        List<int> effectiveProbePorts = ResolveEffectiveProbePorts(
            config.ProbePort,
            overrideProbePort,
            overrideProbePorts,
            effectiveMixedPort,
            effectiveApiPort);

        var builder = new ConfigBuilder(config, nodes);
        return builder.Build(enableTun, effectiveMixedPort, effectiveApiPort, effectiveApiSecret,
            effectiveProbePorts, overrideInterfaceName, preferredInterfaceIsUp);
    }

    private sealed record Resolvers(
        RegionalDnsPreset Regional, bool GuardActive, List<string> Vpn, List<string> Direct, List<string> Bootstrap);

    private static Resolvers ResolveDns(AppConfig config)
    {
        DnsPresetsCatalog dnsCatalog = PresetCatalog.Dns;
        RegionalDnsPreset regionalDns = dnsCatalog.GetRegionalPreset(config.RegionalDnsPreset);
        bool wfpGuardActive = config.GuardEnabled && !ConnectionModes.IsSystemProxy(config.ConnectionMode);
        DnsSettings.ResolveEffectiveVpnDns(config, out List<string> vpnDnsBase, out List<string> profileBootstrap);
        List<string> directDns = wfpGuardActive
            ? GuardProtocol.Resolvers.Select(ip => $"https://{ip}/dns-query#DIRECT").ToList()
            : regionalDns.DirectServers.Count > 0
                ? [.. regionalDns.DirectServers]
                : [.. dnsCatalog.DefaultDirect];
        List<string> bootstrapDns = [];
        HashSet<string> bootstrapSeen = new(StringComparer.OrdinalIgnoreCase);
        IEnumerable<string> bootstrapCandidates = wfpGuardActive
            ? profileBootstrap.Concat(dnsCatalog.DefaultBootstrap)
            : regionalDns.BootstrapServers.Concat(profileBootstrap).Concat(dnsCatalog.DefaultBootstrap);
        foreach (string ip in bootstrapCandidates)
        {
            if (!string.IsNullOrWhiteSpace(ip) && bootstrapSeen.Add(ip.Trim()))
            {
                bootstrapDns.Add(ip.Trim());
            }
        }
        return new Resolvers(regionalDns, wfpGuardActive, vpnDnsBase, directDns, bootstrapDns);
    }

    private static Dictionary<string, object?> BuildRoot(
        AppConfig config, bool enableTun, int effectiveMixedPort, int effectiveApiPort, string effectiveApiSecret,
        List<int> effectiveProbePorts, string? effectiveInterfaceName, Dictionary<string, object?> dnsConfig)
    {
        bool bindCustomInterface = !string.IsNullOrWhiteSpace(effectiveInterfaceName);

        Dictionary<string, object?> tunConfig = new(StringComparer.Ordinal)
        {
            ["enable"] = enableTun,
            ["stack"] = "mixed",
            ["device"] = "CarbonVPN-TUN",
            ["mtu"] = 1400,
            ["auto-route"] = enableTun,
            ["strict-route"] = enableTun,
            ["auto-detect-interface"] = !bindCustomInterface,
            ["dns-hijack"] = new List<string> { "any:53", "tcp://any:53" }
        };

        Dictionary<string, object?> snifferConfig = new(StringComparer.Ordinal)
        {
            ["enable"] = true,
            ["force-dns-mapping"] = true,
            ["parse-pure-ip"] = true,
            ["override-destination"] = false,
            ["sniff"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["HTTP"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["ports"] = new List<object> { 80, "8080-8880" },
                    ["override-destination"] = true
                },
                ["TLS"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["ports"] = new List<object> { 443, 8443 }
                },
                ["QUIC"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["ports"] = new List<object> { 443, 8443 }
                }
            },
            ["skip-domain"] = new List<string> { "Mijia Cloud", "+.push.apple.com" }
        };

        Dictionary<string, object?> profileConfig = new(StringComparer.Ordinal)
        {
            ["store-selected"] = false
        };
        if (config.DnsFakeIpEnabled)
        {
            profileConfig["store-fake-ip"] = false;
        }

        Dictionary<string, object?> root = new(StringComparer.Ordinal)
        {
            ["mixed-port"] = effectiveMixedPort,
            ["allow-lan"] = config.AllowLanEnabled,
            ["bind-address"] = config.AllowLanEnabled ? "*" : "127.0.0.1",
            ["mode"] = "rule",
            ["log-level"] = "info",
            ["ipv6"] = config.Ipv6Enabled,
            ["find-process-mode"] = "always",
            ["external-controller"] = $"127.0.0.1:{effectiveApiPort}",
            ["external-controller-cors"] = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["allow-origins"] = new List<string>(),
                ["allow-private-network"] = false
            },
            ["secret"] = effectiveApiSecret,
            ["unified-delay"] = true,
            ["tcp-concurrent"] = true,
            ["keep-alive-interval"] = 30,
            ["geo-auto-update"] = false,
            ["profile"] = profileConfig
        };

        if (effectiveProbePorts.Count > 0)
        {
            List<Dictionary<string, object?>> listeners = new(effectiveProbePorts.Count);
            for (int slot = 0; slot < effectiveProbePorts.Count; slot++)
            {
                listeners.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = GetProbeListenerName(slot),
                    ["type"] = "http",
                    ["port"] = effectiveProbePorts[slot],
                    ["listen"] = "127.0.0.1",
                    ["proxy"] = GetProbeSelectGroupName(slot)
                });
            }

            root["listeners"] = listeners;
        }

        if (bindCustomInterface)
        {
            root["interface-name"] = effectiveInterfaceName!;
        }

        root["sniffer"] = snifferConfig;
        root["tun"] = tunConfig;
        root["dns"] = dnsConfig;
        return root;
    }

    private static HashSet<string> ValidateProxies(List<Dictionary<string, object?>> serializedProxies)
    {
        HashSet<string> definedProxyNames = new(StringComparer.Ordinal);
        foreach (Dictionary<string, object?> proxy in serializedProxies)
        {
            if (!CoreConfigSchema.ValidateProxyObject(proxy, out string? proxyErr))
            {
                throw new InvalidOperationException(
                    CoreErrorSanitizer.SanitizeUiError(proxyErr ?? AppLocalization.T("core.host.securityValidationFailed")));
            }
            if (proxy.TryGetValue("name", out object? pname) && pname is string proxyName)
            {
                definedProxyNames.Add(proxyName);
            }
        }
        return definedProxyNames;
    }

    private static void ValidateRoutes(
        HashSet<string> definedProxyNames, List<Dictionary<string, object?>> proxyGroups,
        Dictionary<string, object> providers, List<string> expressions)
    {
        HashSet<string> definedTargets = new(definedProxyNames, StringComparer.Ordinal);
        foreach (Dictionary<string, object?> group in proxyGroups)
        {
            if (group.TryGetValue("name", out object? gn) && gn is string groupName && !string.IsNullOrWhiteSpace(groupName))
            {
                definedTargets.Add(groupName);
            }
        }

        foreach (Dictionary<string, object?> group in proxyGroups)
        {
            if (!CoreConfigSchema.ValidateProxyGroupObject(group, definedTargets, out string? groupErr))
            {
                throw new InvalidOperationException(
                    CoreErrorSanitizer.SanitizeUiError(groupErr ?? AppLocalization.T("core.host.securityValidationFailed")));
            }
        }

        HashSet<string> activeProviders = new(providers.Keys, StringComparer.Ordinal);
        foreach (string rule in expressions)
        {
            if (!CoreConfigSchema.ValidateRule(rule, definedTargets, activeProviders, out string? ruleErr))
            {
                throw new InvalidOperationException(
                    CoreErrorSanitizer.SanitizeUiError(ruleErr ?? AppLocalization.T("core.yaml.invalidRule")));
            }
        }
    }

    public static async Task ValidateWithMihomoAsync(
        string mihomoExePath,
        string yaml,
        string workDir,
        CancellationToken ct = default)
    {
        if (!File.Exists(mihomoExePath))
        {
            throw new FileNotFoundException($"Mihomo executable not found at '{mihomoExePath}'.", mihomoExePath);
        }

        Directory.CreateDirectory(workDir);

        ProcessStartInfo psi = new()
        {
            FileName = mihomoExePath,
            Arguments = $"-d \"{workDir}\" -f - -t",
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        using Process proc = new() { StartInfo = psi };
        proc.Start();

        using CancellationTokenRegistration cancelKill = ct.Register(static state =>
        {
            Process p = (Process)state!;
            try
            {
                if (!p.HasExited)
                {
                    p.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore race with process exit.
            }
        }, proc);

        try
        {
            // Drain stdout and stderr concurrently before writing stdin to prevent
            // OS pipe buffer deadlocks on large configs or verbose validation errors.
            Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync(ct);

            try
            {
                await proc.StandardInput.WriteAsync(yaml.AsMemory(), ct).ConfigureAwait(false);
                await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
            }
            catch (IOException) when (!ct.IsCancellationRequested)
            {
                // Child may exit early on syntax error before consuming all of stdin;
                // fall through to read exit code and diagnostics.
            }
            finally
            {
                try { proc.StandardInput.Close(); } catch { }
            }

            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            string stdout = await stdoutTask.ConfigureAwait(false);
            string stderr = await stderrTask.ConfigureAwait(false);

            if (proc.ExitCode != 0)
            {
                string combined = string.Join(Environment.NewLine,
                    new[] { stderr.Trim(), stdout.Trim() }.Where(s => !string.IsNullOrWhiteSpace(s)));
                string safeDetail = CoreErrorSanitizer.SanitizeCoreDiagnostic(combined, maxLength: 240);
                throw new InvalidOperationException(string.IsNullOrEmpty(safeDetail)
                    ? $"Mihomo config validation failed (exit code {proc.ExitCode})."
                    : $"Mihomo config validation failed (exit code {proc.ExitCode}): {safeDetail}");
            }
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                }
            }
            catch
            {
                // Ignore race with process exit.
            }

            throw;
        }
    }

    public static string NormalizeProcessName(string raw) =>
        CoreConfigSchema.NormalizeProcessName(raw);

    public static string NormalizeDomain(string raw) =>
        CoreConfigSchema.NormalizeDomain(raw);

    public static string NormalizeIpCidr(string raw) =>
        CoreConfigSchema.NormalizeIpCidr(raw);

    public static string SanitizeUiError(string? raw) =>
        CoreErrorSanitizer.SanitizeUiError(raw);

    private static List<string> NormalizeDistinct(IEnumerable<string> items, Func<string, string> normalizer)
    {
        List<string> result = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string item in items)
        {
            string norm = normalizer(item);
            if (!string.IsNullOrWhiteSpace(norm) && seen.Add(norm))
            {
                result.Add(norm);
            }
        }

        return result;
    }

    private static Dictionary<string, object?> BuildUrlTestGroup(string name, List<string> proxies) =>
        new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "url-test",
            ["url"] = "https://www.gstatic.com/generate_204",
            ["interval"] = 120,
            ["tolerance"] = SelectionToleranceMs,
            ["timeout"] = 3000,
            ["lazy"] = true,
            ["proxies"] = proxies
        };

    private static List<int> ResolveEffectiveProbePorts(
        int configuredProbePort,
        int? overrideProbePort,
        IReadOnlyList<int>? overrideProbePorts,
        int mixedPort,
        int apiPort)
    {
        if (overrideProbePorts is not null)
        {
            List<int> explicitPorts = [];
            HashSet<int> seen = [];
            foreach (int p in overrideProbePorts)
            {
                if (p is > 0 and <= 65535 && p != mixedPort && p != apiPort && seen.Add(p))
                {
                    explicitPorts.Add(p);
                }
            }

            return explicitPorts;
        }

        if (overrideProbePort.HasValue)
        {
            int p = overrideProbePort.Value;
            return p is > 0 and <= 65535 && p != mixedPort && p != apiPort
                ? [p]
                : [];
        }

        int basePort = configuredProbePort is > 0 and <= 65535
            ? configuredProbePort
            : DefaultProbePort;

        List<int> ports = new(DefaultProbeSlotCount);
        HashSet<int> used = [mixedPort, apiPort];
        int candidate = basePort;
        while (ports.Count < DefaultProbeSlotCount && candidate <= 65535)
        {
            if (used.Add(candidate))
            {
                ports.Add(candidate);
            }

            candidate++;
        }

        return ports;
    }

    private static string ResolveCountryGroupOrReject(
        bool hotspotLteMode,
        string lteGroupName,
        string normalGroupName,
        HashSet<string> lteGroups,
        HashSet<string> normalGroups)
    {
        if (hotspotLteMode && lteGroups.Contains(lteGroupName))
        {
            return lteGroupName;
        }

        if (normalGroups.Contains(normalGroupName))
        {
            return normalGroupName;
        }

        if (lteGroups.Contains(lteGroupName))
        {
            return lteGroupName;
        }

        return "REJECT";
    }
}
