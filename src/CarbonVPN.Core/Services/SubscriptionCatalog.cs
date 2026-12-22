using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Metadata and content digest of a subscription source. Raw payload text is kept only transiently
/// between import and encrypted staging on disk.
/// </summary>
internal sealed class SourcePayload : IEquatable<SourcePayload>
{
    internal SourcePayload(string url, string body, string? routingHeader = null)
    {
        Url = url ?? string.Empty;
        string normalizedBody = body ?? string.Empty;
        string? normalizedRouting = string.IsNullOrWhiteSpace(routingHeader) ? null : routingHeader.Trim();
        BodyHash = ComputeBodyHash(normalizedBody, normalizedRouting);
        PendingBody = normalizedBody;
        RoutingHeader = normalizedRouting;
    }

    private SourcePayload(string url, string bodyHash, string? pendingBody, string? routingHeader)
    {
        Url = url ?? string.Empty;
        BodyHash = bodyHash ?? string.Empty;
        PendingBody = pendingBody;
        RoutingHeader = string.IsNullOrWhiteSpace(routingHeader) ? null : routingHeader.Trim();
    }

    public string Url { get; }
    public string BodyHash { get; }
    internal string? PendingBody { get; }
    internal string? RoutingHeader { get; }

    internal static SourcePayload FromPersistedHash(string url, string bodyHash, string? routingHeader = null) =>
        new(url, bodyHash, pendingBody: null, routingHeader: routingHeader);

    internal static string ComputeBodyHash(string body, string? routingHeader = null) =>
        string.IsNullOrEmpty(routingHeader)
            ? Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(body ?? string.Empty)))
            : Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes((body ?? string.Empty) + "\0" + routingHeader)));

    internal SourcePayload WithoutPendingBody() =>
        PendingBody is null ? this : new(Url, BodyHash, pendingBody: null, routingHeader: RoutingHeader);

    public bool Equals(SourcePayload? other) =>
        other is not null &&
        string.Equals(Url, other.Url, StringComparison.Ordinal) &&
        string.Equals(BodyHash, other.BodyHash, StringComparison.Ordinal) &&
        string.Equals(RoutingHeader, other.RoutingHeader, StringComparison.Ordinal);

    public override bool Equals(object? obj) => obj is SourcePayload other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(
        StringComparer.Ordinal.GetHashCode(Url),
        StringComparer.Ordinal.GetHashCode(BodyHash), RoutingHeader);

    public static bool operator ==(SourcePayload? left, SourcePayload? right) =>
        ReferenceEquals(left, right) || (left is not null && left.Equals(right));

    public static bool operator !=(SourcePayload? left, SourcePayload? right) => !(left == right);
}

internal sealed record PersistedSourcePayload(string Url, string Body, string? RoutingHeader = null,
    Dictionary<string, string>? BackupKeys = null, string? ProfileId = null, string? Revision = null);

internal sealed record CatalogEntry(SubscriptionProfile Profile, SourcePayload? Source, List<ServerNode> Nodes, string? StorageStatus = null)
{
    internal Dictionary<string, string>? BackupKeys { get; init; }

    internal bool SamePayload(CatalogEntry other) =>
        Source == other.Source && Nodes.Count == other.Nodes.Count &&
        (BackupKeys == other.BackupKeys || BackupKeys != null && other.BackupKeys != null &&
            BackupKeys.Count == other.BackupKeys.Count &&
            BackupKeys.All(p => other.BackupKeys.GetValueOrDefault(p.Key) == p.Value));

    internal SubscriptionView View => new(Profile.Id, Profile.Title, Profile.Enabled, Profile.AutoUpdate,
        Profile.IntervalHours, Source == null && Profile.Revision == null, Source?.Url == "",
        Source == null ? Profile.Meta with { ProviderWebPageUrl = null, SupportUrl = null } :
            ProviderLinks.ForView(Profile.AccessWithdrawn ? Profile.Meta with { NodeCount = 0 } : Profile.Meta, Source.Url),
        SubscriptionHwidModes.Normalize(Profile.HwidMode), Profile.HwidOrigin, Profile.AllowPartialNodes,
        StorageStatus);
    internal bool CanRoute => Profile.Enabled && !Profile.AccessWithdrawn;
    internal bool Scheduled => Profile is { Enabled: true, AutoUpdate: true } && Source?.Url.Length > 0;
    internal bool IsDue(DateTimeOffset now) => Scheduled &&
        !(Profile.Meta.RetryAfter is { } retry && retry > now && retry - now <= TimeSpan.FromDays(1)) &&
        (Profile.Meta.UpdatedAt is not { } last || last > now || now - last >= TimeSpan.FromHours(Profile.IntervalHours));
}

// Save new payloads under unique revisions. The atomic config replacement
// commits them together, even across a crash during refresh-all.
internal sealed class SubscriptionCatalog(string dataDir)
{
    private readonly string _directory = Path.Combine(dataDir, "profiles");
    private static readonly string[] ServerSchemes =
    [
        "vless", "vmess", "trojan", "ss", "hy2", "hysteria2", "tuic",
        "anytls", "wireguard", "wg", "mierus"
    ];

    public static (string Source, bool Local, string Description) Inspect(string source)
    {
        if (string.IsNullOrWhiteSpace(source))
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));

        string text = source.TrimStart('\uFEFF').Trim();
        if (text.Length == 0)
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));

        bool isSingleLine = text.Length <= 32768 && !text.Any(char.IsControl);
        if (isSingleLine && DeepLinkParser.IsDeepLink(text))
        {
            ParsedDeepLink parsed = DeepLinkParser.Parse(text);
            return (parsed.Source, parsed.IsLocal, parsed.Description);
        }

        return InspectDirectSource(text);
    }

    internal static (string Source, bool Local, string Description) InspectDirectSource(string source)
    {
        string text = source.TrimStart('\uFEFF').Trim();
        if (text.Length == 0)
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));

        if (Encoding.UTF8.GetByteCount(text) > SubscriptionImportLimits.Default.MaxDownloadBytes)
            throw new SubscriptionSizeLimitException("local", AppLocalization.T("sub.payloadTooLarge"));

        if (text.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')))
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));

        bool isSingleLine = text.Length <= 32768 && !text.Any(char.IsControl);
        if (isSingleLine && Uri.TryCreate(text, UriKind.Absolute, out var url) && url.Scheme is "http" or "https" &&
            !string.IsNullOrWhiteSpace(url.Host) && url.UserInfo.Length == 0)
            return (text, false, url.Scheme + "://" + url.Authority + "/••••");

        if (isSingleLine)
        {
            int separator = text.IndexOf("://", StringComparison.Ordinal);
            if (separator > 0)
            {
                string scheme = text[..separator];
                if (ServerSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase))
                {
                    try
                    {
                        var nodes = SubscriptionPipeline.Default.Parse(text).Nodes;
                        if (nodes.Count == 1) return (text, true, AppLocalization.F("sub.singleServerPreview", nodes[0].Protocol.ToUpperInvariant()));
                        if (nodes.Count > 1 && scheme.Equals("mierus", StringComparison.OrdinalIgnoreCase))
                            return (text, true, AppLocalization.F("sub.mieruServersPreview", nodes.Count));
                    }
                    catch { /* Do not forward parser output containing an imported secret. */ }
                }
            }
        }

        // Local pasted/file configuration text: Xray JSON, sing-box JSON, Clash YAML, multi-line URI list, or Base64 payload.
        try
        {
            NormalizedSubscription parsed = SubscriptionPipeline.Default.Parse(text, includePartial: false);
            int usableCount = parsed.Nodes.Count + parsed.EffectivePartialCandidates.Count;
            if (usableCount > 0)
            {
                string formatLabel = parsed.Nodes switch
                {
                    [{ Protocol: "masque" }] => "MASQUE",
                    [{ Protocol: "wireguard" }] => "WireGuard",
                    _ => FormatDisplayName(parsed.Format.Kind)
                };
                return (text, true, AppLocalization.F("sub.localConfigPreview", formatLabel, usableCount));
            }

            if (parsed.Format.Kind == SubscriptionFormatKind.WireGuardConf)
                throw new InvalidDataException(AppLocalization.T("sub.invalidWireGuard"));

            if (parsed.Format.Kind is SubscriptionFormatKind.ClashYaml or SubscriptionFormatKind.Base64ClashYaml &&
                parsed.ValidationReport.UnsupportedNodes > 0)
                throw new InvalidDataException(
                    AppLocalization.F("sub.allNodesIncompatible", parsed.ValidationReport.UnsupportedNodes));

            if (parsed.Format.Kind is SubscriptionFormatKind.XrayJson or SubscriptionFormatKind.Base64XrayJson
                    or SubscriptionFormatKind.SingBoxJson or SubscriptionFormatKind.Base64SingBoxJson &&
                parsed.ValidationReport.IncompatibleNodes > 0)
            {
                throw new InvalidDataException(
                    AppLocalization.F("sub.allNodesIncompatible", parsed.ValidationReport.IncompatibleNodes));
            }
        }
        catch (SubscriptionSizeLimitException)
        {
            throw;
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch
        {
            /* Do not forward parser output containing an imported secret. */
        }

        throw new InvalidDataException(AppLocalization.T("sub.unrecognizedSource"));
    }

    private static string FormatDisplayName(SubscriptionFormatKind kind) => kind switch
    {
        SubscriptionFormatKind.XrayJson or SubscriptionFormatKind.Base64XrayJson => "Xray JSON",
        SubscriptionFormatKind.SingBoxJson or SubscriptionFormatKind.Base64SingBoxJson => "sing-box JSON",
        SubscriptionFormatKind.ClashYaml or SubscriptionFormatKind.Base64ClashYaml => "Clash YAML",
        SubscriptionFormatKind.WireGuardConf => "WireGuard",
        _ => "URI"
    };

    public static string Key(string providerId, string name)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(name.Trim()));
        return "cvpn-" + providerId + "-" + Convert.ToHexStringLower(hash.AsSpan(0, 12));
    }

    public static void BindReferences(AppConfig cfg, Func<string, string> key)
    {
        cfg.UserChains = [.. cfg.UserChains.Select(c => new UserChain(key(c.Id), key(c.FirstId), key(c.ExitId)))];
        if (!string.IsNullOrWhiteSpace(cfg.MainPinnedServer)) cfg.MainPinnedServer = key(cfg.MainPinnedServer);
        if (!string.IsNullOrWhiteSpace(cfg.GameServer)) cfg.GameServer = key(cfg.GameServer);
        if (!string.IsNullOrWhiteSpace(cfg.LastVerifiedAutoServer)) cfg.LastVerifiedAutoServer = key(cfg.LastVerifiedAutoServer);
        if (cfg.MainRecovery.Current is { } current) cfg.MainRecovery = cfg.MainRecovery with { Current = key(current) };
        foreach (var tunnel in cfg.Tunnels)
            if (tunnel.Recovery.Current is { } active) tunnel.Recovery = tunnel.Recovery with { Current = key(active) };
        if (!string.IsNullOrWhiteSpace(cfg.GeminiCalibrationActiveNode)) cfg.GeminiCalibrationActiveNode = key(cfg.GeminiCalibrationActiveNode);
        if (!string.IsNullOrWhiteSpace(cfg.FaceitMoscowServer) && cfg.FaceitMoscowServer != "DIRECT")
            cfg.FaceitMoscowServer = key(cfg.FaceitMoscowServer);
        if (!string.IsNullOrWhiteSpace(cfg.FaceitFarServer)) cfg.FaceitFarServer = key(cfg.FaceitFarServer);
        cfg.FavoriteServers = [.. cfg.FavoriteServers.Select(key).Distinct(StringComparer.Ordinal)];
        if (cfg.NodeCompatibilityOverrides is { Count: > 0 })
        {
            Dictionary<string, NodeCompatibilityOverride> rebound = new(StringComparer.Ordinal);
            foreach ((string k, NodeCompatibilityOverride v) in cfg.NodeCompatibilityOverrides)
            {
                if (!string.IsNullOrWhiteSpace(k) && v is { HasAnyEffect: true })
                {
                    rebound[key(k)] = v;
                }
            }
            cfg.NodeCompatibilityOverrides = rebound;
        }
        foreach (var t in cfg.Tunnels.Where(t => t.RouteMode == TunnelRouteMode.PinnedServer && t.TargetKey.Length > 0))
            t.TargetKey = key(t.TargetKey);
    }

    public static CatalogEntry Create(SubscriptionProfile profile, SourcePayload source,
        List<ServerNode> nodes, SubscriptionMeta meta)
    {
        if (!Guid.TryParseExact(profile.Id, "N", out _)) throw new InvalidDataException(AppLocalization.T("sub.corruptId"));
        var keys = nodes.ToDictionary(n => n.Name, n => Key(profile.Id, n.Name), StringComparer.Ordinal);
        foreach (var node in nodes)
        {
            node.OriginalName = node.Name;
            node.ProviderId = profile.Id;
            node.IsPersonalServer = source.Url.Length == 0 && profile.VerifiedVpsDigest == source.BodyHash;
            node.Name = keys[node.Name];
            node.RawProxy["name"] = node.Name;
        }
        nodes.FirstOrDefault()?.Routing?.Bind(nodes, profile.Id);

        ProviderRoutingOffer? routingOffer = null;
        if (!string.IsNullOrWhiteSpace(source.RoutingHeader) &&
            HappRoutingParser.TryParse(source.RoutingHeader) is { } parsedRouting)
        {
            bool approved = !string.IsNullOrWhiteSpace(profile.ApprovedRoutingFingerprint) &&
                string.Equals(profile.ApprovedRoutingFingerprint, parsedRouting.Fingerprint, StringComparison.Ordinal);
            if (nodes.Count > 0)
            {
                ClashRouting routing = nodes[0].Routing ?? new ClashRouting();
                if (nodes[0].Routing is null)
                {
                    routing.Bind(nodes, profile.Id);
                }

                routing.AttachRoutingHeader(parsedRouting, approved);
            }

            routingOffer = parsedRouting.ToSafeOffer(approved);
        }

        var masked = Uri.TryCreate(source.Url, UriKind.Absolute, out var uri)
            ? $"{uri.Scheme}://{uri.Authority}/••••" : "";
        var cleanMeta = meta with
        {
            Title = string.IsNullOrWhiteSpace(meta.Title) ? AppLocalization.T("sub.defaultTitle") : meta.Title,
            HasSourceUrl = source.Url.Length > 0, MaskedSourceUrl = masked,
            NodeCount = nodes.Count, LastError = null,
            RoutingOffer = routingOffer
        };
        return new CatalogEntry(profile with { Meta = cleanMeta, AutoUpdate = profile.AutoUpdate && source.Url.Length > 0 },
            source, nodes);
    }

    // Mark an immutable payload before applying a withdrawal. Even an older
    // index restored after a failed transaction must not reactivate this revision.
    internal void Withdraw(string revision) =>
        PendingFile.Write(PayloadPath(revision) + ".withdrawn", [1]);

    public CatalogEntry Load(SubscriptionProfile profile)
    {
        if (profile.Revision == null) return new(profile, null, []);
        string path = PayloadPath(profile.Revision);
        if (!profile.AccessWithdrawn && File.Exists(path + ".withdrawn"))
            profile = profile with { AccessWithdrawn = true,
                Meta = profile.Meta with { AccessIssue = nameof(SubscriptionIssue.SUBSCRIPTION_INACTIVE) } };
        var primary = LoadFile(profile, path, out var verified);
        if (primary.Source != null)
        {
            VerifyBackup(primary, path + ".bak", verified!);
            return primary;
        }
        var backup = LoadFile(profile, path + ".bak");
        if (backup.Source == null)
            return backup.StorageStatus == "locked" ? backup : primary;
        if (primary.StorageStatus != "locked") RepairCopy(backup, path + ".bak", path);
        return backup with { StorageStatus = "recovered" };
    }

    private void VerifyBackup(CatalogEntry primary, string path, byte[] verified)
    {
        try
        {
            if (File.Exists(path))
            {
                if (File.ReadAllBytes(path).AsSpan().SequenceEqual(verified)) return;
                // Older revisions may have independently encrypted copies.
                var backup = LoadFile(primary.Profile, path);
                if (backup.StorageStatus == "locked" || backup.SamePayload(primary)) return;
            }
            PendingFile.Write(path, verified);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Retry on a subsequent load, without blocking a healthy profile.
        }
    }

    private void RepairCopy(CatalogEntry backup, string from, string to)
    {
        try
        {
            // Revisions are immutable. Never replace a file while it is in use.
            using var repair = new PendingFile(to, File.ReadAllBytes(from));
            if (LoadFile(backup.Profile, to).SamePayload(backup)) repair.Commit();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private CatalogEntry LoadFile(SubscriptionProfile profile, string path) =>
        LoadFile(profile, path, out _);

    private CatalogEntry LoadFile(SubscriptionProfile profile, string path, out byte[]? verified)
    {
        verified = null;
        try
        {
            byte[] data = ReadWithRetry(path);
            byte[] json = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
            PersistedSourcePayload persisted;
            try { persisted = JsonSerializer.Deserialize<PersistedSourcePayload>(json) ?? throw new InvalidDataException(); }
            finally { CryptographicOperations.ZeroMemory(json); }
            // Older clients wrote neither identifier. A newer encrypted copy
            // belongs only to its original profile and immutable revision.
            if ((persisted.ProfileId != null || persisted.Revision != null) &&
                (persisted.ProfileId != profile.Id || persisted.Revision != profile.Revision))
                throw new InvalidDataException();
            NormalizedSubscription normalized = SubscriptionPipeline.Default.Parse(
                persisted.Body,
                includePartial: profile.AllowPartialNodes);
            List<ServerNode> nodes = normalized.Nodes;
            if (nodes.Count == 0 && persisted.Url.Length == 0) throw new InvalidDataException();
            string? effectiveRoutingHeader = persisted.RoutingHeader ?? normalized.DocumentMeta.InlineRoutingHeader;
            SourcePayload compactSource = SourcePayload.FromPersistedHash(
                persisted.Url,
                SourcePayload.ComputeBodyHash(persisted.Body, effectiveRoutingHeader),
                effectiveRoutingHeader);
            SubscriptionMeta loadedMeta = profile.Meta with
            {
                ImportReport = profile.Meta.ImportReport ?? normalized.ToSafeReport()
            };
            if (!CatalogIdentity.ValidKeys(persisted.BackupKeys)) throw new InvalidDataException();
            var entry = Create(profile, compactSource, nodes, loadedMeta) with { BackupKeys = persisted.BackupKeys };
            // Recreate only known access messages in the current language. Never
            // surface an arbitrary string or a stale file-lock error from disk.
            var meta = entry.Profile.Meta;
            if (Enum.TryParse<SubscriptionIssue>(meta.AccessIssue, out var issue) &&
                Enum.IsDefined(issue) && issue.ToString() == meta.AccessIssue)
                meta.LastError = SubscriptionAccessException.Describe(issue);
            verified = data;
            return entry;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            string status = ex switch
            {
                FileNotFoundException or DirectoryNotFoundException => "missing",
                UnauthorizedAccessException or IOException => "locked",
                CryptographicException => "decryptionFailed",
                _ => "invalid"
            };
            return new(profile with { Meta = profile.Meta with
                { LastError = AppLocalization.T("sub.storage." + status), NodeCount = 0 } }, null, [], status);
        }
    }

    private static byte[] ReadWithRetry(string path)
    {
        for (int attempt = 0; ; attempt++)
        {
            try { return File.ReadAllBytes(path); }
            catch (IOException ex) when (ex is not FileNotFoundException and not DirectoryNotFoundException && attempt < 2)
            {
                Thread.Sleep(40 * (attempt + 1));
            }
        }
    }

    public CatalogEntry Stage(CatalogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry.Source);
        string bodyToPersist = entry.Source.PendingBody
            ?? throw new InvalidOperationException("Cannot stage a subscription payload whose raw body was already released.");
        string revision = Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(_directory);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(
            new PersistedSourcePayload(entry.Source.Url, bodyToPersist, entry.Source.RoutingHeader, entry.BackupKeys,
                entry.Profile.Id, revision));
        byte[] data;
        try { data = ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(json); }
        var profile = entry.Profile with { Revision = revision };
        string path = PayloadPath(revision);
        using var primary = new PendingFile(path, data);
        using var backup = new PendingFile(path + ".bak", data);
        if (!LoadFile(profile, path).SamePayload(entry) || !LoadFile(profile, path + ".bak").SamePayload(entry))
            throw new InvalidDataException(AppLocalization.T("sub.openSavedFailed"));
        primary.Commit();
        backup.Commit();
        return entry with
        {
            Profile = profile,
            StorageStatus = null,
            Source = entry.Source.WithoutPendingBody()
        };
    }

    public void Retire(IEnumerable<CatalogEntry> old, IEnumerable<CatalogEntry> current)
    {
        var retained = current.Select(e => e.Profile.Revision).ToHashSet(StringComparer.Ordinal);
        foreach (var entry in old)
        {
            if (entry.Profile.Revision is not { } id || retained.Contains(id)) continue;
            foreach (var suffix in new[] { "", ".bak", ".withdrawn" })
            {
                try { File.Delete(PayloadPath(id) + suffix); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    private string PayloadPath(string revision) => Guid.TryParseExact(revision, "N", out var guid)
        ? Path.Combine(_directory, guid.ToString("N") + ".dat")
        : throw new InvalidDataException(AppLocalization.T("sub.corruptCacheId"));
}
