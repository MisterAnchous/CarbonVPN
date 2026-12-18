using System.Buffers.Binary;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using CarbonVPN.Core.Localization;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace CarbonVPN.Protection;

// Shared source compiled into both CarbonVPN.Core and CarbonVPN.Guard.
// Keeps the LocalSystem service dependency-free from UI and subscription packages while using YamlDotNet's parser AST.
internal enum CoreCommand
{
    Status = 1,
    StartCore = 2,
    WriteConfig = 3,
    StopCore = 4,
    ZapretStatus = 5,
    ZapretFile = 6,
    ZapretStart = 7,
    ZapretStop = 8,
    ZapretRemove = 9
}

internal sealed record CoreIpcRequest(
    int Version,
    CoreCommand Command,
    string? Yaml = null,
    int ApiPort = 0,
    string? ApiSecret = null,
    string? Language = null,
    int Component = 0,
    byte[]? FileBytes = null,
    int ZapretMode = 0);

internal sealed record CoreIpcResponse(
    bool Ok,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    [property: JsonRequired] int ProtocolVersion = CoreProtocol.Version,
    bool CoreRunning = false,
    int CorePid = 0,
    string? ConfigPath = null,
    bool OwnedByCaller = false,
    bool WfpGuardEnabled = false,
    int? LastExitCode = null,
    string? RecentLogs = null,
    bool ZapretInstalled = false,
    int ZapretMode = 0);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(CoreIpcRequest))]
[JsonSerializable(typeof(CoreIpcResponse))]
internal sealed partial class CoreIpcJsonContext : JsonSerializerContext;

internal static class CoreProtocol
{
    // Version 2 adds component lifecycle messages and requires both peers
    // to agree on the service contract before accepting a session.
    internal const int Version = 2;
    internal const int MaxRequestBytes = 8 * 1024 * 1024;
    internal const int MaxResponseBytes = 256 * 1024;
    internal const int MinApiPort = 1024;
    internal const int MaxApiPort = 65535;
    internal const int MinSecretLength = 16;
    internal const int MaxSecretLength = 256;

    internal static JsonSerializerOptions JsonOptions => CoreIpcJsonContext.Default.Options;

    internal static Task WriteMessageAsync(Stream stream, CoreIpcRequest value, int maxBytes, CancellationToken ct) =>
        WriteMessageAsync(stream, value, CoreIpcJsonContext.Default.CoreIpcRequest, maxBytes, ct);

    internal static Task WriteMessageAsync(Stream stream, CoreIpcResponse value, int maxBytes, CancellationToken ct) =>
        WriteMessageAsync(stream, value, CoreIpcJsonContext.Default.CoreIpcResponse, maxBytes, ct);

    internal static async Task WriteMessageAsync<T>(Stream stream, T value, JsonTypeInfo<T> typeInfo, int maxBytes, CancellationToken ct)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
        if (payload.Length == 0 || payload.Length > maxBytes)
        {
            throw new InvalidDataException("IPC payload exceeds size limit.");
        }

        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
    }

    internal static Task<CoreIpcRequest> ReadRequestAsync(Stream stream, int maxBytes, CancellationToken ct) =>
        ReadMessageAsync(stream, CoreIpcJsonContext.Default.CoreIpcRequest, maxBytes, ct);

    internal static async Task<CoreIpcResponse> ReadResponseAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var response = await ReadMessageAsync(stream, CoreIpcJsonContext.Default.CoreIpcResponse, maxBytes, ct)
            .ConfigureAwait(false);
        if (response.ProtocolVersion != Version)
            throw new InvalidDataException(AppLocalization.T("core.versionMismatch"));
        return response;
    }

    internal static Task<T> ReadMessageAsync<T>(Stream stream, int maxBytes, CancellationToken ct) =>
        ReadMessageAsync(stream, ResolveTypeInfo<T>(), maxBytes, ct);

    internal static async Task<T> ReadMessageAsync<T>(Stream stream, JsonTypeInfo<T> typeInfo, int maxBytes, CancellationToken ct)
    {
        byte[] header = new byte[4];
        await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > maxBytes)
        {
            throw new InvalidDataException($"Invalid IPC frame length ({length}).");
        }

        byte[] payload = new byte[length];
        await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
        return JsonSerializer.Deserialize(payload, typeInfo)
            ?? throw new InvalidDataException("Empty IPC payload.");
    }

    private static JsonTypeInfo<T> ResolveTypeInfo<T>()
    {
        if (typeof(T) == typeof(CoreIpcRequest))
        {
            return (JsonTypeInfo<T>)(object)CoreIpcJsonContext.Default.CoreIpcRequest;
        }

        if (typeof(T) == typeof(CoreIpcResponse))
        {
            return (JsonTypeInfo<T>)(object)CoreIpcJsonContext.Default.CoreIpcResponse;
        }

        throw new NotSupportedException($"Unsupported Core IPC message type: {typeof(T).Name}");
    }

    internal static bool IsValidHelperPipeName(string? pipeName)
    {
        if (string.IsNullOrEmpty(pipeName) ||
            !pipeName.StartsWith(GuardProtocol.HelperPipePrefix, StringComparison.Ordinal))
        {
            return false;
        }

        string suffix = pipeName[GuardProtocol.HelperPipePrefix.Length..];
        if (suffix.Length != 32)
        {
            return false;
        }

        foreach (char c in suffix)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsValidApiSecret(string? secret)
    {
        if (string.IsNullOrEmpty(secret) || secret.Length < MinSecretLength || secret.Length > MaxSecretLength)
        {
            return false;
        }

        foreach (char c in secret)
        {
            if (c < 0x21 || c > 0x7E || c is '\'' or '"' or '\\')
            {
                return false;
            }
        }

        return true;
    }
}

internal static class CorePipeSecurity
{
    private static readonly SecurityIdentifier LocalSystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier BuiltinAdministratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    internal static PipeSecurity CreateLocalSystemPipeSecurity()
    {
        // The UI pins this owner. Only the SCM service runs as LocalSystem.
        PipeSecurity acl = CreateServicePipeSecurity();
        acl.SetOwner(LocalSystemSid);
        return acl;
    }

    internal static PipeSecurity CreateServicePipeSecurity(bool allowAuthenticatedUsers = true, SecurityIdentifier? specificClientSid = null)
    {
        PipeSecurity acl = new();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        acl.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AnonymousSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(
            LocalSystemSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        acl.AddAccessRule(new PipeAccessRule(
            BuiltinAdministratorsSid,
            PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions,
            AccessControlType.Allow));

        if (allowAuthenticatedUsers)
        {
            acl.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions,
                AccessControlType.Allow));
        }

        if (specificClientSid is not null)
        {
            acl.AddAccessRule(new PipeAccessRule(
                specificClientSid,
                PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions,
                AccessControlType.Allow));
        }

        return acl;
    }

    internal static DirectorySecurity CreateProtectedCoreDirectorySecurity()
    {
        DirectorySecurity sec = new();
        sec.SetOwner(BuiltinAdministratorsSid);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.AddAccessRule(new FileSystemAccessRule(
            LocalSystemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(
            BuiltinAdministratorsSid,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        return sec;
    }

    internal static bool IsProtectedDirectorySecurityTrusted(DirectorySecurity sec, out string? reason)
    {
        reason = null;
        SecurityIdentifier? owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || (!owner.Equals(LocalSystemSid) && !owner.Equals(BuiltinAdministratorsSid)))
        {
            reason = $"untrusted owner: {owner?.Value ?? "<null>"}";
            return false;
        }

        if (!sec.AreAccessRulesProtected)
        {
            reason = "DACL inheritance is enabled";
            return false;
        }

        AuthorizationRuleCollection rules = sec.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            typeof(SecurityIdentifier));
        if (rules.Count == 0)
        {
            reason = "empty DACL";
            return false;
        }

        foreach (AuthorizationRule rule in rules)
        {
            if (rule is not FileSystemAccessRule fsRule ||
                fsRule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            SecurityIdentifier? sid = fsRule.IdentityReference as SecurityIdentifier;
            if (sid is null || (!sid.Equals(LocalSystemSid) && !sid.Equals(BuiltinAdministratorsSid)))
            {
                reason = $"untrusted ACE for {sid?.Value ?? fsRule.IdentityReference.Value}";
                return false;
            }
        }

        return true;
    }

    internal static void EnsureProtectedDirectory(string directoryPath, bool enforceSystemAcl = true)
    {
        string fullPath = Path.GetFullPath(directoryPath);
        string programData = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData))
            .TrimEnd(Path.DirectorySeparatorChar);

        if (enforceSystemAcl)
        {
            string carbonRoot = Path.Combine(programData, "CarbonVPN");
            AssertNoReparsePointIfExists(programData);
            EnsureSingleProtectedDir(carbonRoot);

            if (!fullPath.Equals(carbonRoot, StringComparison.OrdinalIgnoreCase))
            {
                string relative = Path.GetRelativePath(carbonRoot, fullPath);
                if (relative.StartsWith("..", StringComparison.Ordinal) || Path.IsPathRooted(relative))
                {
                    throw new UnauthorizedAccessException("Core work directory must reside under ProgramData\\CarbonVPN.");
                }

                string cursor = carbonRoot;
                foreach (string segment in relative.Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
                {
                    cursor = Path.Combine(cursor, segment);
                    EnsureSingleProtectedDir(cursor);
                }
            }
        }
        else
        {
            Directory.CreateDirectory(fullPath);
            AssertNoReparsePointIfExists(fullPath);
        }
    }

    private static void EnsureSingleProtectedDir(string path)
    {
        AssertNoReparsePointIfExists(path);
        DirectorySecurity sec = CreateProtectedCoreDirectorySecurity();

        if (File.Exists(path))
        {
            throw new UnauthorizedAccessException($"Unexpected file at protected directory path: {path}");
        }

        if (!Directory.Exists(path))
        {
            // Create atomically with Admins/SYSTEM-only SECURITY_ATTRIBUTES so no ACL TOCTOU window exists.
            FileSystemAclExtensions.CreateDirectory(sec, path);
            AssertDirectoryTrusted(path);
            return;
        }

        DirectoryInfo existing = new(path);
        AssertNoReparsePointIfExists(path);
        if (IsProtectedDirectorySecurityTrusted(existing.GetAccessControl(), out string? untrustedReason))
        {
            existing.SetAccessControl(sec);
            return;
        }

        // Defeat directory squatting: never trust a pre-created directory owned by or writable by
        // unprivileged users, because SetAccessControl does not revoke rights on already-open handles.
        // Move the squatted entry aside (fails closed if a handle blocks rename) and atomically create a fresh inode.
        string quarantinePath = $"{path}.squatted.{Guid.NewGuid():N}";
        try
        {
            Directory.Move(path, quarantinePath);
        }
        catch (Exception ex)
        {
            throw new UnauthorizedAccessException(
                $"Protected directory appears squatted ({untrustedReason}) and could not be replaced: {path}",
                ex);
        }

        try
        {
            FileSystemAclExtensions.CreateDirectory(sec, path);
            AssertDirectoryTrusted(path);
        }
        finally
        {
            try
            {
                if (Directory.Exists(quarantinePath))
                {
                    Directory.Delete(quarantinePath, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup of quarantined untrusted directory.
            }
        }
    }

    private static void AssertDirectoryTrusted(string path)
    {
        AssertNoReparsePointIfExists(path);
        DirectorySecurity actual = new DirectoryInfo(path).GetAccessControl();
        if (!IsProtectedDirectorySecurityTrusted(actual, out string? reason))
        {
            throw new UnauthorizedAccessException($"Protected directory failed ACL verification ({reason}): {path}");
        }
    }

    private static void AssertNoReparsePointIfExists(string path)
    {
        if ((Directory.Exists(path) || File.Exists(path)) &&
            (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new UnauthorizedAccessException($"Reparse point is not allowed: {path}");
        }
    }
}

/// <summary>
/// Fail-closed YAML AST validator for Mihomo configs sent over Core IPC to the LocalSystem service.
/// Parses the full YAML grammar via YamlDotNet's event parser and enforces strict schema allowlists,
/// rejecting flow-syntax smuggling, quoted-key bypasses, duplicate keys, anchors/aliases, and unsafe directives.
/// </summary>
internal static class CoreYamlValidator
{
    private const int MaxAstDepth = 16;
    private const int MaxAstNodes = 250_000;

    private static readonly HashSet<string> AllowedTopLevelKeys = new(StringComparer.Ordinal)
    {
        "mixed-port",
        "allow-lan",
        "bind-address",
        "mode",
        "log-level",
        "ipv6",
        "find-process-mode",
        "external-controller",
        "external-controller-cors",
        "secret",
        "unified-delay",
        "tcp-concurrent",
        "keep-alive-interval",
        "geo-auto-update",
        "profile",
        "listeners",
        "interface-name",
        "sniffer",
        "tun",
        "dns",
        "proxies",
        "proxy-groups",
        "rule-providers",
        "rules"
    };

    private static readonly HashSet<string> AllowedLogLevels = new(StringComparer.OrdinalIgnoreCase)
    {
        "silent", "error", "warning", "info", "debug"
    };

    private static readonly HashSet<string> AllowedFindProcessModes = new(StringComparer.OrdinalIgnoreCase)
    {
        "always", "strict", "off"
    };

    private static readonly HashSet<string> AllowedProfileKeys = new(StringComparer.Ordinal)
    {
        "store-selected",
        "store-fake-ip"
    };

    private static readonly HashSet<string> AllowedCorsKeys = new(StringComparer.Ordinal)
    {
        "allow-origins",
        "allow-private-network"
    };

    private static readonly HashSet<string> AllowedTunKeys = new(StringComparer.Ordinal)
    {
        "enable",
        "stack",
        "device",
        "mtu",
        "auto-route",
        "strict-route",
        "auto-detect-interface",
        "dns-hijack"
    };

    private static readonly HashSet<string> AllowedTunStacks = new(StringComparer.OrdinalIgnoreCase)
    {
        "mixed", "system", "gvisor"
    };

    private static readonly HashSet<string> AllowedDnsKeys = new(StringComparer.Ordinal)
    {
        "enable",
        "ipv6",
        "enhanced-mode",
        "respect-rules",
        "default-nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
        "direct-nameserver-follow-policy",
        "nameserver",
        "fake-ip-range",
        "fake-ip-range6",
        "fake-ip-filter",
        "nameserver-policy"
    };

    private static readonly HashSet<string> AllowedListenerKeys = new(StringComparer.Ordinal)
    {
        "name",
        "type",
        "port",
        "listen",
        "proxy"
    };

    private static readonly HashSet<string> AllowedSnifferKeys = new(StringComparer.Ordinal)
    {
        "enable",
        "force-dns-mapping",
        "parse-pure-ip",
        "override-destination",
        "sniff",
        "skip-domain"
    };

    private static readonly HashSet<string> AllowedSniffProtocols = new(StringComparer.Ordinal)
    {
        "HTTP", "TLS", "QUIC"
    };

    private static readonly HashSet<string> AllowedSniffProtoKeys = new(StringComparer.Ordinal)
    {
        "ports",
        "override-destination"
    };

    private static readonly HashSet<string> AllowedSmartRuleProviders = new(StringComparer.Ordinal)
    {
        "carbon-ads",
        "carbon-ru"
    };

    private abstract class StrictYamlNode;
    private sealed class StrictScalar(string Value) : StrictYamlNode
    {
        internal string Value { get; } = Value;
    }
    private sealed class StrictSequence(List<StrictYamlNode> Items) : StrictYamlNode
    {
        internal List<StrictYamlNode> Items { get; } = Items;
    }
    private sealed class StrictMapping(Dictionary<string, StrictYamlNode> Entries) : StrictYamlNode
    {
        internal Dictionary<string, StrictYamlNode> Entries { get; } = Entries;
    }

    internal static bool Validate(string? yaml, int expectedApiPort, string? expectedApiSecret, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(yaml))
        {
            error = AppLocalization.T("core.yaml.empty");
            return false;
        }

        if (expectedApiPort < CoreProtocol.MinApiPort || expectedApiPort > CoreProtocol.MaxApiPort)
        {
            error = AppLocalization.T("core.yaml.invalidApiPort");
            return false;
        }

        if (!CoreProtocol.IsValidApiSecret(expectedApiSecret))
        {
            error = AppLocalization.T("core.yaml.invalidApiSecret");
            return false;
        }

        if (Encoding.UTF8.GetByteCount(yaml) > CoreProtocol.MaxRequestBytes - 4096)
        {
            error = AppLocalization.T("core.yaml.tooLarge");
            return false;
        }

        if (yaml.IndexOf('\0') >= 0)
        {
            error = AppLocalization.T("core.yaml.nullBytes");
            return false;
        }

        if (!TryParseStrictRootMapping(yaml, out StrictMapping? root, out error))
        {
            return false;
        }

        foreach (string key in root!.Entries.Keys)
        {
            if (!AllowedTopLevelKeys.Contains(key))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier(key));
                return false;
            }
        }

        string expectedController = $"127.0.0.1:{expectedApiPort}";
        if (!TryGetScalar(root, "external-controller", out string? actualController) ||
            !string.Equals(actualController, expectedController, StringComparison.Ordinal))
        {
            error = AppLocalization.T("core.yaml.controllerMismatch");
            return false;
        }

        if (!TryGetScalar(root, "secret", out string? actualSecret) ||
            !string.Equals(actualSecret, expectedApiSecret, StringComparison.Ordinal))
        {
            error = AppLocalization.T("core.yaml.secretMismatch");
            return false;
        }

        if (root.Entries.TryGetValue("external-controller-cors", out StrictYamlNode? corsNode) &&
            !ValidateCors(corsNode, out error))
        {
            return false;
        }

        if (root.Entries.TryGetValue("geo-auto-update", out StrictYamlNode? geoNode))
        {
            if (!TryParseBool(geoNode, out bool geoAutoUpdate) || geoAutoUpdate)
            {
                error = AppLocalization.T("core.yaml.geodataDisabled");
                return false;
            }
        }

        if (root.Entries.TryGetValue("mixed-port", out StrictYamlNode? mixedPortNode))
        {
            if (!TryParseInt(mixedPortNode, out int mixedPort) ||
                (mixedPort != 0 && (mixedPort < CoreProtocol.MinApiPort || mixedPort > CoreProtocol.MaxApiPort)))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "mixed-port");
                return false;
            }
        }

        bool allowLan = false;
        if (root.Entries.TryGetValue("allow-lan", out StrictYamlNode? allowLanNode))
        {
            if (!TryParseBool(allowLanNode, out allowLan))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "allow-lan");
                return false;
            }
        }

        if (root.Entries.TryGetValue("bind-address", out StrictYamlNode? bindNode))
        {
            if (bindNode is not StrictScalar bindScalar)
            {
                error = AppLocalization.F("core.yaml.invalidBindLanOff", "<non-scalar>");
                return false;
            }

            string bindAddress = bindScalar.Value.Trim();
            if (!allowLan && !string.IsNullOrEmpty(bindAddress) &&
                !string.Equals(bindAddress, "127.0.0.1", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(bindAddress, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                error = AppLocalization.F("core.yaml.invalidBindLanOff", CoreErrorSanitizer.SanitizeIdentifier(bindAddress, 32));
                return false;
            }

            if (allowLan && !string.IsNullOrEmpty(bindAddress) && !IsAllowedLanBindAddress(bindAddress))
            {
                error = AppLocalization.F("core.yaml.invalidBindLanOn", CoreErrorSanitizer.SanitizeIdentifier(bindAddress, 32));
                return false;
            }
        }

        if (root.Entries.TryGetValue("mode", out StrictYamlNode? modeNode))
        {
            if (modeNode is not StrictScalar modeScalar ||
                !string.Equals(modeScalar.Value.Trim(), "rule", StringComparison.OrdinalIgnoreCase))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "mode");
                return false;
            }
        }

        if (root.Entries.TryGetValue("log-level", out StrictYamlNode? logNode) &&
            (logNode is not StrictScalar logScalar || !AllowedLogLevels.Contains(logScalar.Value.Trim())))
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "log-level");
            return false;
        }

        if (root.Entries.TryGetValue("find-process-mode", out StrictYamlNode? fpmNode) &&
            (fpmNode is not StrictScalar fpmScalar || !AllowedFindProcessModes.Contains(fpmScalar.Value.Trim())))
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "find-process-mode");
            return false;
        }

        foreach (string boolKey in new[] { "ipv6", "unified-delay", "tcp-concurrent" })
        {
            if (root.Entries.TryGetValue(boolKey, out StrictYamlNode? bNode) && !TryParseBool(bNode, out _))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", boolKey);
                return false;
            }
        }

        if (root.Entries.TryGetValue("keep-alive-interval", out StrictYamlNode? kaNode) &&
            (!TryParseInt(kaNode, out int ka) || ka < 0 || ka > 3600))
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "keep-alive-interval");
            return false;
        }

        if (root.Entries.TryGetValue("interface-name", out StrictYamlNode? ifaceNode) &&
            (ifaceNode is not StrictScalar ifaceScalar ||
             string.IsNullOrWhiteSpace(ifaceScalar.Value) ||
             ifaceScalar.Value.Length > 256 ||
             ifaceScalar.Value.Any(char.IsControl)))
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "interface-name");
            return false;
        }

        if (root.Entries.TryGetValue("profile", out StrictYamlNode? profileNode) &&
            !ValidateProfile(profileNode, out error))
        {
            return false;
        }

        if (root.Entries.TryGetValue("tun", out StrictYamlNode? tunNode) &&
            !ValidateTun(tunNode, out error))
        {
            return false;
        }

        if (root.Entries.TryGetValue("dns", out StrictYamlNode? dnsNode) &&
            !ValidateDns(dnsNode, out error))
        {
            return false;
        }

        if (root.Entries.TryGetValue("listeners", out StrictYamlNode? listenersNode) &&
            !ValidateListeners(listenersNode, out error))
        {
            return false;
        }

        if (root.Entries.TryGetValue("sniffer", out StrictYamlNode? snifferNode) &&
            !ValidateSniffer(snifferNode, out error))
        {
            return false;
        }

        HashSet<string> definedRuleProviders = new(StringComparer.Ordinal);
        if (root.Entries.TryGetValue("rule-providers", out StrictYamlNode? providersNode) &&
            !ValidateSmartProviders(providersNode, definedRuleProviders, out error))
        {
            return false;
        }

        HashSet<string> definedProxyNames = new(StringComparer.Ordinal);
        List<string> dialerProxyRefs = [];
        if (root.Entries.TryGetValue("proxies", out StrictYamlNode? proxiesNode) &&
            !ValidateProxies(proxiesNode, definedProxyNames, dialerProxyRefs, out error))
        {
            return false;
        }

        HashSet<string> definedGroupNames = new(StringComparer.Ordinal);
        List<string> groupMemberRefs = [];
        if (root.Entries.TryGetValue("proxy-groups", out StrictYamlNode? groupsNode) &&
            !ValidateProxyGroups(groupsNode, definedProxyNames, definedGroupNames, groupMemberRefs, out error))
        {
            return false;
        }

        HashSet<string> allTargets = new(definedProxyNames, StringComparer.Ordinal);
        allTargets.UnionWith(definedGroupNames);

        foreach (string dialerRef in dialerProxyRefs)
        {
            if (dialerRef is not ("DIRECT" or "REJECT") && !allTargets.Contains(dialerRef))
            {
                error = AppLocalization.F("core.yaml.invalidProxyField", "proxies.dialer-proxy");
                return false;
            }
        }

        foreach (string memberRef in groupMemberRefs)
        {
            if (memberRef is not ("DIRECT" or "REJECT") && !allTargets.Contains(memberRef))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                return false;
            }
        }

        if (root.Entries.TryGetValue("rules", out StrictYamlNode? rulesNode) &&
            !ValidateRules(rulesNode, allTargets, definedRuleProviders, out error))
        {
            return false;
        }

        return true;
    }

    private static bool TryParseStrictRootMapping(string yaml, out StrictMapping? root, out string? error)
    {
        root = null;
        error = null;

        try
        {
            var parser = new Parser(new StringReader(yaml));
            if (!parser.MoveNext() || parser.Current is not StreamStart)
            {
                error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                return false;
            }

            if (!parser.MoveNext() || parser.Current is not DocumentStart docStart)
            {
                error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                return false;
            }

            bool hasCustomTagDirective = docStart.Tags is not null &&
                docStart.Tags.Any(t => !string.Equals(t.Handle, "!", StringComparison.Ordinal) &&
                                       !string.Equals(t.Handle, "!!", StringComparison.Ordinal));
            if (!docStart.IsImplicit || docStart.Version is not null || hasCustomTagDirective)
            {
                error = AppLocalization.T("core.yaml.forbiddenDirective");
                return false;
            }

            if (!parser.MoveNext())
            {
                error = AppLocalization.T("core.yaml.empty");
                return false;
            }

            int nodeCount = 0;
            if (!TryReadNode(parser, depth: 0, ref nodeCount, out StrictYamlNode? rootNode, out error))
            {
                return false;
            }

            if (rootNode is not StrictMapping mapping)
            {
                error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                return false;
            }

            if (parser.Current is not DocumentEnd docEnd || !docEnd.IsImplicit)
            {
                error = AppLocalization.T("core.yaml.forbiddenDirective");
                return false;
            }

            if (!parser.MoveNext() || parser.Current is not StreamEnd)
            {
                error = AppLocalization.T("core.yaml.forbiddenDirective");
                return false;
            }

            root = mapping;
            return true;
        }
        catch (YamlException)
        {
            error = AppLocalization.T("core.yaml.invalidTopLevelLine");
            return false;
        }
    }

    private static bool TryReadNode(
        IParser parser,
        int depth,
        ref int nodeCount,
        out StrictYamlNode? node,
        out string? error)
    {
        node = null;
        error = null;

        if (depth > MaxAstDepth)
        {
            error = AppLocalization.T("core.yaml.complexityExceeded");
            return false;
        }

        if (++nodeCount > MaxAstNodes)
        {
            error = AppLocalization.T("core.yaml.complexityExceeded");
            return false;
        }

        switch (parser.Current)
        {
            case AnchorAlias:
                error = AppLocalization.T("core.yaml.forbiddenDirective");
                return false;

            case Scalar scalar:
                if (!scalar.Anchor.IsEmpty || !scalar.Tag.IsEmpty)
                {
                    error = AppLocalization.T("core.yaml.forbiddenDirective");
                    return false;
                }

                if (scalar.Value.Length > CoreConfigSchema.MaxScalarLength)
                {
                    error = AppLocalization.T("core.yaml.complexityExceeded");
                    return false;
                }

                node = new StrictScalar(scalar.Value);
                if (!parser.MoveNext())
                {
                    error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                    return false;
                }
                return true;

            case SequenceStart seqStart:
                if (!seqStart.Anchor.IsEmpty || !seqStart.Tag.IsEmpty)
                {
                    error = AppLocalization.T("core.yaml.forbiddenDirective");
                    return false;
                }

                if (!parser.MoveNext())
                {
                    error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                    return false;
                }

                List<StrictYamlNode> items = [];
                while (parser.Current is not SequenceEnd)
                {
                    if (!TryReadNode(parser, depth + 1, ref nodeCount, out StrictYamlNode? item, out error))
                    {
                        return false;
                    }
                    items.Add(item!);
                }

                if (!parser.MoveNext())
                {
                    error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                    return false;
                }

                node = new StrictSequence(items);
                return true;

            case MappingStart mapStart:
                if (!mapStart.Anchor.IsEmpty || !mapStart.Tag.IsEmpty)
                {
                    error = AppLocalization.T("core.yaml.forbiddenDirective");
                    return false;
                }

                if (!parser.MoveNext())
                {
                    error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                    return false;
                }

                Dictionary<string, StrictYamlNode> entries = new(StringComparer.Ordinal);
                HashSet<string> seenCaseInsensitive = new(StringComparer.OrdinalIgnoreCase);
                while (parser.Current is not MappingEnd)
                {
                    if (parser.Current is not Scalar keyScalar || !keyScalar.Anchor.IsEmpty || !keyScalar.Tag.IsEmpty)
                    {
                        error = AppLocalization.T("core.yaml.forbiddenDirective");
                        return false;
                    }

                    string key = keyScalar.Value;
                    if (key.Length > CoreConfigSchema.MaxDomainKeyLength || key.Any(char.IsControl))
                    {
                        error = AppLocalization.T("core.yaml.forbiddenDirective");
                        return false;
                    }

                    if (entries.Count >= CoreConfigSchema.MaxNameserverPolicyEntries)
                    {
                        error = AppLocalization.T("core.yaml.complexityExceeded");
                        return false;
                    }

                    if (key == "<<")
                    {
                        error = AppLocalization.T("core.yaml.forbiddenDirective");
                        return false;
                    }

                    if (!seenCaseInsensitive.Add(key))
                    {
                        error = AppLocalization.F("core.yaml.duplicateKey", CoreErrorSanitizer.SanitizeIdentifier(key));
                        return false;
                    }

                    if (!parser.MoveNext())
                    {
                        error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                        return false;
                    }

                    if (!TryReadNode(parser, depth + 1, ref nodeCount, out StrictYamlNode? valueNode, out error))
                    {
                        return false;
                    }

                    entries[key] = valueNode!;
                }

                if (!parser.MoveNext())
                {
                    error = AppLocalization.T("core.yaml.invalidTopLevelLine");
                    return false;
                }

                node = new StrictMapping(entries);
                return true;

            default:
                error = AppLocalization.T("core.yaml.forbiddenDirective");
                return false;
        }
    }

    private static bool ValidateCors(StrictYamlNode node, out string? error)
    {
        error = null;
        if (node is not StrictMapping map)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "external-controller-cors");
            return false;
        }

        foreach (var (key, val) in map.Entries)
        {
            if (!AllowedCorsKeys.Contains(key))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"external-controller-cors.{key}"));
                return false;
            }

            if (key == "allow-origins")
            {
                if (val is not StrictSequence seq || seq.Items.Count != 0)
                {
                    error = AppLocalization.F("core.yaml.forbiddenKey", "external-controller-cors.allow-origins");
                    return false;
                }
            }
            else if (key == "allow-private-network")
            {
                if (!TryParseBool(val, out bool allowPrivate) || allowPrivate)
                {
                    error = AppLocalization.F("core.yaml.forbiddenKey", "external-controller-cors.allow-private-network");
                    return false;
                }
            }
        }

        return true;
    }

    private static bool ValidateProfile(StrictYamlNode node, out string? error)
    {
        error = null;
        if (node is not StrictMapping map)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "profile");
            return false;
        }

        foreach (var (key, val) in map.Entries)
        {
            if (!AllowedProfileKeys.Contains(key))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"profile.{key}"));
                return false;
            }

            if (key == "store-selected")
            {
                if (!TryParseBool(val, out bool storeSelected) || storeSelected)
                {
                    error = AppLocalization.T("core.yaml.storeSelectedDisabled");
                    return false;
                }
            }
            else if (key == "store-fake-ip")
            {
                if (!TryParseBool(val, out bool storeFakeIp) || storeFakeIp)
                {
                    error = AppLocalization.T("core.yaml.storeFakeIpDisabled");
                    return false;
                }
            }
        }

        return true;
    }

    private static bool ValidateTun(StrictYamlNode node, out string? error)
    {
        error = null;
        if (node is not StrictMapping map)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "tun");
            return false;
        }

        bool tunEnabled = false;
        string? tunDevice = null;

        foreach (var (key, val) in map.Entries)
        {
            if (!AllowedTunKeys.Contains(key))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"tun.{key}"));
                return false;
            }

            switch (key)
            {
                case "enable":
                    if (!TryParseBool(val, out tunEnabled))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "tun.enable");
                        return false;
                    }
                    break;
                case "auto-route":
                case "strict-route":
                case "auto-detect-interface":
                    if (!TryParseBool(val, out _))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", $"tun.{key}");
                        return false;
                    }
                    break;
                case "stack":
                    if (val is not StrictScalar stackScalar || !AllowedTunStacks.Contains(stackScalar.Value.Trim()))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "tun.stack");
                        return false;
                    }
                    break;
                case "device":
                    if (val is not StrictScalar deviceScalar)
                    {
                        error = AppLocalization.F("core.yaml.invalidTunDevice", "<non-scalar>");
                        return false;
                    }

                    tunDevice = deviceScalar.Value;
                    if (!string.Equals(tunDevice, GuardProtocol.Adapter, StringComparison.Ordinal))
                    {
                        error = AppLocalization.F("core.yaml.invalidTunDevice", CoreErrorSanitizer.SanitizeIdentifier(tunDevice, 32));
                        return false;
                    }
                    break;
                case "mtu":
                    if (!TryParseInt(val, out int mtu) || mtu < 576 || mtu > 65535)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "tun.mtu");
                        return false;
                    }
                    break;
                case "dns-hijack":
                    if (!ValidateDnsHijackSequence(val))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "tun.dns-hijack");
                        return false;
                    }
                    break;
            }
        }

        if (tunEnabled && !string.Equals(tunDevice, GuardProtocol.Adapter, StringComparison.Ordinal))
        {
            error = AppLocalization.F("core.yaml.invalidTunDevice", CoreErrorSanitizer.SanitizeIdentifier(tunDevice, 32));
            return false;
        }

        return true;
    }

    private static bool ValidateDns(StrictYamlNode node, out string? error)
    {
        error = null;
        if (node is not StrictMapping map)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "dns");
            return false;
        }

        foreach (var (key, val) in map.Entries)
        {
            if (!AllowedDnsKeys.Contains(key))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"dns.{key}"));
                return false;
            }

            switch (key)
            {
                case "enable":
                case "ipv6":
                case "respect-rules":
                case "direct-nameserver-follow-policy":
                    if (!TryParseBool(val, out _))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", $"dns.{key}");
                        return false;
                    }
                    break;
                case "enhanced-mode":
                    if (val is not StrictScalar em ||
                        (!string.Equals(em.Value.Trim(), "redir-host", StringComparison.OrdinalIgnoreCase) &&
                         !string.Equals(em.Value.Trim(), "fake-ip", StringComparison.OrdinalIgnoreCase)))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "dns.enhanced-mode");
                        return false;
                    }
                    break;
                case "default-nameserver":
                case "proxy-server-nameserver":
                case "direct-nameserver":
                case "nameserver":
                case "fake-ip-filter":
                    if (!ValidateSingleLineScalarSequence(val, maxItems: 512, maxLength: 512))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", $"dns.{key}");
                        return false;
                    }
                    break;
                case "fake-ip-range":
                    if (val is not StrictScalar s4 || !IsValidFakeIpRange(s4.Value, expectV6: false))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "dns.fake-ip-range");
                        return false;
                    }
                    break;
                case "fake-ip-range6":
                    if (val is not StrictScalar s6 || !IsValidFakeIpRange(s6.Value, expectV6: true))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "dns.fake-ip-range6");
                        return false;
                    }
                    break;
                case "nameserver-policy":
                    if (val is not StrictMapping policyMap || policyMap.Entries.Count > CoreConfigSchema.MaxNameserverPolicyEntries)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "dns.nameserver-policy");
                        return false;
                    }

                    foreach (var (pKey, pVal) in policyMap.Entries)
                    {
                        if (string.IsNullOrWhiteSpace(pKey) || pKey.Length > CoreConfigSchema.MaxDomainKeyLength ||
                            pKey.Any(char.IsControl) || pKey.Contains(',', StringComparison.Ordinal))
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "dns.nameserver-policy");
                            return false;
                        }

                        if (pVal is StrictScalar ps)
                        {
                            if (string.IsNullOrWhiteSpace(ps.Value) || ps.Value.Length > 512 || ps.Value.Any(char.IsControl))
                            {
                                error = AppLocalization.F("core.yaml.forbiddenKey", "dns.nameserver-policy");
                                return false;
                            }
                        }
                        else if (!ValidateSingleLineScalarSequence(pVal, maxItems: 32, maxLength: 512))
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "dns.nameserver-policy");
                            return false;
                        }
                    }
                    break;
            }
        }

        return true;
    }

    private static bool ValidateListeners(StrictYamlNode node, out string? error)
    {
        error = null;
        if (node is not StrictSequence seq || seq.Items.Count > 32)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "listeners");
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictMapping map)
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "listeners");
                return false;
            }

            foreach (string key in map.Entries.Keys)
            {
                if (!AllowedListenerKeys.Contains(key))
                {
                    error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"listeners.{key}"));
                    return false;
                }
            }

            if (!TryGetScalar(map, "listen", out string? listenAddr) ||
                (!string.Equals(listenAddr, "127.0.0.1", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(listenAddr, "localhost", StringComparison.OrdinalIgnoreCase)))
            {
                error = AppLocalization.F("core.yaml.invalidListenerAddr", CoreErrorSanitizer.SanitizeIdentifier(listenAddr, 32));
                return false;
            }

            if (!TryGetScalar(map, "type", out string? listenType) ||
                (!string.Equals(listenType, "http", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(listenType, "mixed", StringComparison.OrdinalIgnoreCase) &&
                 !string.Equals(listenType, "socks", StringComparison.OrdinalIgnoreCase)))
            {
                error = AppLocalization.F("core.yaml.invalidListenerType", CoreErrorSanitizer.SanitizeIdentifier(listenType, 32));
                return false;
            }

            if (!map.Entries.TryGetValue("port", out StrictYamlNode? portNode) ||
                !TryParseInt(portNode, out int port) ||
                port < CoreProtocol.MinApiPort || port > CoreProtocol.MaxApiPort)
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "listeners.port");
                return false;
            }

            if (!TryGetScalar(map, "name", out string? name) || string.IsNullOrWhiteSpace(name) ||
                name.Length > 128 || name.Any(char.IsControl))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "listeners.name");
                return false;
            }

            if (map.Entries.TryGetValue("proxy", out StrictYamlNode? proxyNode) &&
                (proxyNode is not StrictScalar ps || string.IsNullOrWhiteSpace(ps.Value) ||
                 ps.Value.Length > 512 || ps.Value.Any(char.IsControl)))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "listeners.proxy");
                return false;
            }
        }

        return true;
    }

    private static bool ValidateSniffer(StrictYamlNode node, out string? error)
    {
        error = null;
        if (node is not StrictMapping map)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "sniffer");
            return false;
        }

        foreach (var (key, val) in map.Entries)
        {
            if (!AllowedSnifferKeys.Contains(key))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"sniffer.{key}"));
                return false;
            }

            switch (key)
            {
                case "enable":
                case "force-dns-mapping":
                case "parse-pure-ip":
                case "override-destination":
                    if (!TryParseBool(val, out _))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", $"sniffer.{key}");
                        return false;
                    }
                    break;
                case "skip-domain":
                    if (!ValidateScalarSequence(val))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "sniffer.skip-domain");
                        return false;
                    }
                    break;
                case "sniff":
                    if (val is not StrictMapping sniffMap)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "sniffer.sniff");
                        return false;
                    }

                    foreach (var (proto, protoNode) in sniffMap.Entries)
                    {
                        if (!AllowedSniffProtocols.Contains(proto) || protoNode is not StrictMapping protoMap)
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"sniffer.sniff.{proto}"));
                            return false;
                        }

                        foreach (var (pk, pv) in protoMap.Entries)
                        {
                            if (!AllowedSniffProtoKeys.Contains(pk))
                            {
                                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"sniffer.sniff.{proto}.{pk}"));
                                return false;
                            }

                            if (pk == "ports" && !ValidateScalarSequence(pv))
                            {
                                error = AppLocalization.F("core.yaml.forbiddenKey", $"sniffer.sniff.{proto}.ports");
                                return false;
                            }

                            if (pk == "override-destination" && !TryParseBool(pv, out _))
                            {
                                error = AppLocalization.F("core.yaml.forbiddenKey", $"sniffer.sniff.{proto}.override-destination");
                                return false;
                            }
                        }
                    }
                    break;
            }
        }

        return true;
    }

    private static bool ValidateSmartProviders(
        StrictYamlNode node,
        HashSet<string> definedRuleProviders,
        out string? error)
    {
        error = null;
        if (node is not StrictMapping providers || providers.Entries.Count == 0)
        {
            error = AppLocalization.T("core.yaml.onlyBuiltinRuleSets");
            return false;
        }

        foreach (var (name, providerNode) in providers.Entries)
        {
            if (!AllowedSmartRuleProviders.Contains(name) || providerNode is not StrictMapping map || map.Entries.Count != 3)
            {
                error = AppLocalization.T("core.yaml.onlyBuiltinRuleSets");
                return false;
            }

            if (!TryGetScalar(map, "type", out string? type) ||
                !string.Equals(type, "inline", StringComparison.Ordinal) ||
                !TryGetScalar(map, "behavior", out string? behavior) ||
                !string.Equals(behavior, "domain", StringComparison.Ordinal) ||
                !map.Entries.TryGetValue("payload", out StrictYamlNode? payloadNode) ||
                payloadNode is not StrictSequence payload ||
                payload.Items.Count is < 1 or > 10000)
            {
                error = AppLocalization.T("core.yaml.onlyBuiltinRuleSets");
                return false;
            }

            foreach (StrictYamlNode item in payload.Items)
            {
                if (item is not StrictScalar domain || !IsSmartDomain(domain.Value))
                {
                    error = AppLocalization.T("core.yaml.onlyBuiltinRuleSets");
                    return false;
                }
            }

            definedRuleProviders.Add(name);
        }

        return true;
    }

    private static bool ValidateProxies(
        StrictYamlNode node,
        HashSet<string> definedProxyNames,
        List<string> dialerProxyRefs,
        out string? error)
    {
        error = null;
        if (node is not StrictSequence seq)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "proxies");
            return false;
        }

        if (seq.Items.Count > CoreConfigSchema.MaxProxies)
        {
            error = AppLocalization.T("core.yaml.complexityExceeded");
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictMapping map)
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxies");
                return false;
            }

            if (map.Entries.Count > CoreConfigSchema.MaxMappingKeys)
            {
                error = AppLocalization.T("core.yaml.complexityExceeded");
                return false;
            }

            if (!TryGetScalar(map, "name", out string? name) ||
                string.IsNullOrWhiteSpace(name) ||
                name.Length > 512 ||
                name.Any(char.IsControl) ||
                name is "DIRECT" or "REJECT")
            {
                error = AppLocalization.F("core.yaml.invalidProxyField", "proxies.name");
                return false;
            }

            if (!definedProxyNames.Add(name))
            {
                error = AppLocalization.F("core.yaml.duplicateKey", "proxies.name");
                return false;
            }

            if (!TryGetScalar(map, "type", out string? protocol) ||
                string.IsNullOrWhiteSpace(protocol) ||
                !CoreConfigSchema.ProtocolSchemas.TryGetValue(protocol, out Dictionary<string, SchemaFieldSpec>? protoFields))
            {
                error = AppLocalization.T("core.yaml.invalidProxyProtocol");
                return false;
            }

            HashSet<string> seenNormalized = new(StringComparer.OrdinalIgnoreCase);
            foreach (var (key, val) in map.Entries)
            {
                string norm = CoreConfigSchema.NormalizeMihomoKey(key);
                if (!seenNormalized.Add(norm))
                {
                    error = AppLocalization.F("core.yaml.duplicateKey", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{key}"));
                    return false;
                }

                if (CoreConfigSchema.GloballyForbiddenProxyKeys.Contains(norm) ||
                    (norm.Equals("private-key", StringComparison.OrdinalIgnoreCase) && !CoreConfigSchema.IsPrivateKeyAllowedForProtocol(protocol)))
                {
                    error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{norm}"));
                    return false;
                }

                if (!CoreConfigSchema.TryLookupExactField(key, protoFields, CoreConfigSchema.CommonProxyFields, out SchemaFieldSpec? spec))
                {
                    error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{key}"));
                    return false;
                }

                if (!ValidateSchemaAstNode(val, spec!, protocol, key, depth: 0, out string? badPath))
                {
                    error = AppLocalization.F("core.yaml.invalidProxyField", CoreErrorSanitizer.SanitizeIdentifier(badPath ?? $"proxies.{key}"));
                    return false;
                }

                if (key == "dialer-proxy" && val is StrictScalar dialerScalar && !string.IsNullOrWhiteSpace(dialerScalar.Value))
                {
                    dialerProxyRefs.Add(dialerScalar.Value);
                }
            }
        }

        return true;
    }

    private static bool ValidateSchemaAstNode(
        StrictYamlNode node,
        SchemaFieldSpec spec,
        string protocol,
        string fieldPath,
        int depth,
        out string? badPath)
    {
        badPath = null;
        if (depth > 8)
        {
            badPath = fieldPath;
            return false;
        }

        switch (spec.Kind)
        {
            case SchemaValueKind.Bool:
                if (TryParseBool(node, out _)) return true;
                badPath = fieldPath;
                return false;

            case SchemaValueKind.Int:
                if (TryParseInt(node, out int iv) && iv >= spec.MinInt && iv <= spec.MaxInt) return true;
                badPath = fieldPath;
                return false;

            case SchemaValueKind.Port:
                if (TryParseInt(node, out int pv) && pv is >= 1 and <= 65535) return true;
                badPath = fieldPath;
                return false;

            case SchemaValueKind.Scalar:
            case SchemaValueKind.NonEmptyScalar:
                if (node is not StrictScalar sc) { badPath = fieldPath; return false; }
                if (spec.Kind == SchemaValueKind.NonEmptyScalar && string.IsNullOrWhiteSpace(sc.Value)) { badPath = fieldPath; return false; }
                if (sc.Value.Length > spec.MaxLength) { badPath = fieldPath; return false; }
                if (!spec.AllowMultiline && sc.Value.Any(char.IsControl)) { badPath = fieldPath; return false; }
                if (spec.AllowMultiline && sc.Value.Any(c => char.IsControl(c) && c is not ('\r' or '\n'))) { badPath = fieldPath; return false; }
                if (spec.AllowedValues is not null && !spec.AllowedValues.Contains(sc.Value.Trim())) { badPath = fieldPath; return false; }
                return true;

            case SchemaValueKind.InlinePem:
                if (node is StrictScalar pemScalar &&
                    CoreConfigSchema.IsValidInlinePem(pemScalar.Value, requirePrivateKey: protocol == "ssh" && fieldPath == "private-key"))
                {
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.Base64Scalar:
                if (node is StrictScalar b64Scalar && CoreConfigSchema.IsValidBase64Scalar(b64Scalar.Value, spec.MaxLength))
                {
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.HttpsUrl:
                if (node is StrictScalar urlScalar && CoreConfigSchema.IsValidHttpsUrl(urlScalar.Value))
                {
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.RangeScalar:
                if (node is StrictScalar rngScalar && CoreConfigSchema.IsValidRangeScalar(rngScalar.Value, spec.MinInt, spec.MaxInt))
                {
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.ScalarOrSequence:
                if (node is StrictScalar single)
                {
                    if (single.Value.Length <= spec.MaxLength && !single.Value.Any(char.IsControl)) return true;
                    badPath = fieldPath;
                    return false;
                }
                if (ValidateSingleLineScalarSequence(node, spec.MaxItems, spec.MaxLength)) return true;
                badPath = fieldPath;
                return false;

            case SchemaValueKind.ScalarSequence:
                if (ValidateSingleLineScalarSequence(node, spec.MaxItems, spec.MaxLength)) return true;
                badPath = fieldPath;
                return false;

            case SchemaValueKind.IntSequence:
                if (node is StrictSequence intSeq && intSeq.Items.Count <= spec.MaxItems)
                {
                    foreach (StrictYamlNode elem in intSeq.Items)
                    {
                        if (!TryParseInt(elem, out int n) || n < spec.MinInt || n > spec.MaxInt)
                        {
                            badPath = fieldPath;
                            return false;
                        }
                    }
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.StringMap:
                if (node is StrictMapping strMap && strMap.Entries.Count <= spec.MaxItems)
                {
                    foreach (var (k, v) in strMap.Entries)
                    {
                        if (string.IsNullOrWhiteSpace(k) || k.Length > CoreConfigSchema.MaxKeyLength || k.Any(char.IsControl) ||
                            v is not StrictScalar sv || sv.Value.Length > spec.MaxLength || sv.Value.Any(char.IsControl))
                        {
                            badPath = fieldPath;
                            return false;
                        }
                    }
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.StringOrSequenceMap:
                if (node is StrictMapping mapOrSeq && mapOrSeq.Entries.Count <= spec.MaxItems)
                {
                    SchemaFieldSpec itemSpec = new(SchemaValueKind.ScalarOrSequence, MaxLength: spec.MaxLength, MaxItems: 32);
                    foreach (var (k, v) in mapOrSeq.Entries)
                    {
                        if (string.IsNullOrWhiteSpace(k) || k.Length > CoreConfigSchema.MaxKeyLength || k.Any(char.IsControl) ||
                            !ValidateSchemaAstNode(v, itemSpec, protocol, $"{fieldPath}.{k}", depth + 1, out badPath))
                        {
                            badPath ??= fieldPath;
                            return false;
                        }
                    }
                    return true;
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.NestedMap:
                if (node is StrictMapping nestedMap &&
                    !string.IsNullOrEmpty(spec.NestedSchema) &&
                    CoreConfigSchema.NestedSchemas.TryGetValue(spec.NestedSchema, out Dictionary<string, SchemaFieldSpec>? nestedSchema))
                {
                    return ValidateNestedMapAst(nestedMap, nestedSchema, protocol, fieldPath, depth + 1, out badPath);
                }
                badPath = fieldPath;
                return false;

            case SchemaValueKind.NestedMapSequence:
                if (node is StrictSequence nestedSeq &&
                    nestedSeq.Items.Count <= spec.MaxItems &&
                    !string.IsNullOrEmpty(spec.NestedSchema) &&
                    CoreConfigSchema.NestedSchemas.TryGetValue(spec.NestedSchema, out Dictionary<string, SchemaFieldSpec>? itemSchema))
                {
                    foreach (StrictYamlNode elem in nestedSeq.Items)
                    {
                        if (elem is not StrictMapping elemMap ||
                            !ValidateNestedMapAst(elemMap, itemSchema, protocol, fieldPath, depth + 1, out badPath))
                        {
                            badPath ??= fieldPath;
                            return false;
                        }
                    }
                    return true;
                }
                badPath = fieldPath;
                return false;

            default:
                badPath = fieldPath;
                return false;
        }
    }

    private static bool ValidateNestedMapAst(
        StrictMapping map,
        Dictionary<string, SchemaFieldSpec> schema,
        string protocol,
        string parentPath,
        int depth,
        out string? badPath)
    {
        badPath = null;
        if (map.Entries.Count > CoreConfigSchema.MaxMappingKeys)
        {
            badPath = parentPath;
            return false;
        }

        HashSet<string> seenNorm = new(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, val) in map.Entries)
        {
            string norm = CoreConfigSchema.NormalizeMihomoKey(key);
            if (!seenNorm.Add(norm) ||
                CoreConfigSchema.GloballyForbiddenProxyKeys.Contains(norm) ||
                norm.Equals("private-key", StringComparison.OrdinalIgnoreCase))
            {
                badPath = $"{parentPath}.{norm}";
                return false;
            }

            if (!CoreConfigSchema.TryLookupExactField(key, schema, null, out SchemaFieldSpec? fieldSpec))
            {
                badPath = $"{parentPath}.{key}";
                return false;
            }

            if (!ValidateSchemaAstNode(val, fieldSpec!, protocol, $"{parentPath}.{key}", depth + 1, out badPath))
            {
                badPath ??= $"{parentPath}.{key}";
                return false;
            }
        }

        return true;
    }

    private static bool ValidateProxyGroups(
        StrictYamlNode node,
        HashSet<string> definedProxyNames,
        HashSet<string> definedGroupNames,
        List<string> groupMemberRefs,
        out string? error)
    {
        error = null;
        if (node is not StrictSequence seq)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups");
            return false;
        }

        if (seq.Items.Count > CoreConfigSchema.MaxProxyGroups)
        {
            error = AppLocalization.T("core.yaml.complexityExceeded");
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictMapping map)
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups");
                return false;
            }

            if (!TryGetScalar(map, "name", out string? name) ||
                string.IsNullOrWhiteSpace(name) ||
                name.Length > 512 ||
                name.Any(char.IsControl) ||
                name is "DIRECT" or "REJECT")
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.name");
                return false;
            }

            if (definedProxyNames.Contains(name) || !definedGroupNames.Add(name))
            {
                error = AppLocalization.F("core.yaml.duplicateKey", "proxy-groups.name");
                return false;
            }

            if (!TryGetScalar(map, "type", out string? type) ||
                string.IsNullOrWhiteSpace(type) ||
                !CoreConfigSchema.AllowedGroupTypes.Contains(type))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.type");
                return false;
            }

            bool isAutoGroup = type is "url-test" or "fallback" or "load-balance";
            bool hasProxies = false;
            HashSet<string> seenNorm = new(StringComparer.OrdinalIgnoreCase);

            foreach (var (key, val) in map.Entries)
            {
                string norm = CoreConfigSchema.NormalizeMihomoKey(key);
                if (!seenNorm.Add(norm))
                {
                    error = AppLocalization.F("core.yaml.duplicateKey", CoreErrorSanitizer.SanitizeIdentifier($"proxy-groups.{key}"));
                    return false;
                }

                switch (key)
                {
                    case "name":
                    case "type":
                        break;

                    case "hidden":
                        if (!TryParseBool(val, out _))
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.hidden");
                            return false;
                        }
                        break;

                    case "proxies":
                        if (val is not StrictSequence proxiesSeq || proxiesSeq.Items.Count == 0 || proxiesSeq.Items.Count > CoreConfigSchema.MaxProxies + 64)
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                            return false;
                        }

                        foreach (StrictYamlNode memberNode in proxiesSeq.Items)
                        {
                            if (memberNode is not StrictScalar memberScalar || !CoreConfigSchema.IsValidGroupMemberName(memberScalar.Value))
                            {
                                error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                                return false;
                            }
                            groupMemberRefs.Add(memberScalar.Value);
                        }
                        hasProxies = true;
                        break;

                    case "url":
                        if (!isAutoGroup || val is not StrictScalar urlScalar || !CoreConfigSchema.IsValidHttpsUrl(urlScalar.Value))
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.url");
                            return false;
                        }
                        break;

                    case "interval":
                        if (!isAutoGroup || !TryParseInt(val, out int interval) || interval is < 1 or > 86400)
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.interval");
                            return false;
                        }
                        break;

                    case "tolerance":
                        if (type != "url-test" || !TryParseInt(val, out int tol) || tol is < 0 or > 60000)
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.tolerance");
                            return false;
                        }
                        break;

                    case "timeout":
                        if (!isAutoGroup || !TryParseInt(val, out int timeout) || timeout is < 100 or > 60000)
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.timeout");
                            return false;
                        }
                        break;

                    case "lazy":
                        if (!isAutoGroup || !TryParseBool(val, out _))
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.lazy");
                            return false;
                        }
                        break;

                    default:
                        error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"proxy-groups.{key}"));
                        return false;
                }
            }

            if (!hasProxies)
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                return false;
            }
        }

        return true;
    }

    private static bool ValidateRules(
        StrictYamlNode node,
        HashSet<string> allowedTargets,
        HashSet<string> definedRuleProviders,
        out string? error)
    {
        error = null;
        if (node is not StrictSequence seq)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "rules");
            return false;
        }

        if (seq.Items.Count > CoreConfigSchema.MaxRules)
        {
            error = AppLocalization.T("core.yaml.complexityExceeded");
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictScalar ruleScalar ||
                !CoreConfigSchema.ValidateRule(ruleScalar.Value, allowedTargets, definedRuleProviders, out error))
            {
                error ??= AppLocalization.T("core.yaml.invalidRule");
                return false;
            }
        }

        return true;
    }

    private static bool ValidateSingleLineScalarSequence(StrictYamlNode node, int maxItems, int maxLength)
    {
        if (node is not StrictSequence seq || seq.Items.Count > maxItems)
        {
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictScalar scalar ||
                scalar.Value.Length > maxLength ||
                scalar.Value.Any(char.IsControl))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ValidateDnsHijackSequence(StrictYamlNode node)
    {
        if (node is not StrictSequence seq || seq.Items.Count > 16)
        {
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictScalar sc || string.IsNullOrWhiteSpace(sc.Value) || sc.Value.Length > 64 || sc.Value.Any(char.IsControl))
            {
                return false;
            }

            string v = sc.Value.Trim();
            if (v.StartsWith("tcp://", StringComparison.OrdinalIgnoreCase) ||
                v.StartsWith("udp://", StringComparison.OrdinalIgnoreCase))
            {
                v = v[6..];
            }

            int colon = v.LastIndexOf(':');
            if (colon <= 0 || !int.TryParse(v[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
            {
                return false;
            }

            string host = v[..colon];
            if (!string.Equals(host, "any", StringComparison.OrdinalIgnoreCase) &&
                !CoreConfigSchema.TryParseStrictIpAddress(host.Trim('[', ']'), out _))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsValidFakeIpRange(string raw, bool expectV6)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 64 || raw.Any(char.IsControl))
        {
            return false;
        }

        string s = raw.Trim();
        int slash = s.IndexOf('/');
        if (slash <= 0 || s.IndexOf('/', slash + 1) >= 0)
        {
            return false;
        }

        string addr = s[..slash];
        string prefixStr = s[(slash + 1)..];
        if (!CoreConfigSchema.TryParseStrictIpAddress(addr, out IPAddress? ip))
        {
            return false;
        }

        bool isV6 = ip!.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        if (isV6 != expectV6)
        {
            return false;
        }

        int maxPrefix = expectV6 ? 128 : 32;
        return int.TryParse(prefixStr, NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) &&
               prefix >= 1 && prefix <= maxPrefix;
    }

    private static bool TryGetScalar(StrictMapping map, string key, out string? value)
    {
        value = null;
        if (!map.Entries.TryGetValue(key, out StrictYamlNode? node) || node is not StrictScalar scalar)
        {
            return false;
        }

        value = scalar.Value;
        return true;
    }

    private static bool TryParseBool(StrictYamlNode node, out bool result)
    {
        result = false;
        if (node is not StrictScalar scalar)
        {
            return false;
        }

        string s = scalar.Value.Trim();
        if (string.Equals(s, "true", StringComparison.OrdinalIgnoreCase))
        {
            result = true;
            return true;
        }

        if (string.Equals(s, "false", StringComparison.OrdinalIgnoreCase))
        {
            result = false;
            return true;
        }

        return false;
    }

    private static bool TryParseInt(StrictYamlNode node, out int result)
    {
        result = 0;
        return node is StrictScalar scalar &&
               int.TryParse(scalar.Value.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out result);
    }

    private static bool ValidateScalarSequence(StrictYamlNode node)
    {
        if (node is not StrictSequence seq)
        {
            return false;
        }

        foreach (StrictYamlNode item in seq.Items)
        {
            if (item is not StrictScalar)
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsSmartDomain(string entry)
    {
        string host = entry.StartsWith("+.", StringComparison.Ordinal) ? entry[2..] : entry;
        if (host.Length is < 2 or > 253) return false;
        foreach (string label in host.Split('.'))
        {
            if (label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')) return false;
        }
        return !IPAddress.TryParse(host, out _);
    }

    private static bool IsAllowedLanBindAddress(string address) =>
        address is "*" or "0.0.0.0" or "::" ||
        string.Equals(address, "127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(address, "localhost", StringComparison.OrdinalIgnoreCase) ||
        IPAddress.TryParse(address, out _);
}
