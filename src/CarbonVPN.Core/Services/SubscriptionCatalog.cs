using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed record SourcePayload(string Url, string Body);

internal sealed record CatalogEntry(SubscriptionProfile Profile, SourcePayload? Source, List<ServerNode> Nodes)
{
    internal SubscriptionView View => new(Profile.Id, Profile.Title, Profile.Enabled, Profile.AutoUpdate,
        Profile.IntervalHours, Source == null, Source?.Url == "", Profile.Meta);
    internal bool Scheduled => Profile is { Enabled: true, AutoUpdate: true } && Source?.Url.Length > 0;
    internal bool IsDue(DateTimeOffset now) => Scheduled && (Profile.Meta.UpdatedAt is null ||
        now - Profile.Meta.UpdatedAt >= TimeSpan.FromHours(Profile.IntervalHours));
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
        string text = source.Trim();
        if (text.Length is 0 or > 32768 || text.Any(char.IsControl))
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));
        if (DeepLinkParser.IsDeepLink(text))
        {
            ParsedDeepLink parsed = DeepLinkParser.Parse(text);
            return (parsed.Source, parsed.IsLocal, parsed.Description);
        }
        return InspectDirectSource(text);
    }

    internal static (string Source, bool Local, string Description) InspectDirectSource(string source)
    {
        string text = source.Trim();
        if (text.Length is 0 or > 32768 || text.Any(char.IsControl))
            throw new InvalidDataException(AppLocalization.T("sub.invalidLinkSingle"));
        if (Uri.TryCreate(text, UriKind.Absolute, out var url) && url.Scheme is "http" or "https" &&
            !string.IsNullOrWhiteSpace(url.Host) && url.UserInfo.Length == 0)
            return (text, false, url.Scheme + "://" + url.Authority + "/••••");

        int separator = text.IndexOf("://", StringComparison.Ordinal);
        if (separator > 0)
        {
            string scheme = text[..separator];
            if (ServerSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    var nodes = SubscriptionService.ParseSubscriptionYaml(text).Nodes;
                    if (nodes.Count == 1) return (text, true, AppLocalization.F("sub.singleServerPreview", nodes[0].Protocol.ToUpperInvariant()));
                    if (nodes.Count > 1 && scheme.Equals("mierus", StringComparison.OrdinalIgnoreCase))
                        return (text, true, AppLocalization.F("sub.mieruServersPreview", nodes.Count));
                }
                catch { /* Do not forward parser output containing an imported secret. */ }
            }
        }
        throw new InvalidDataException(AppLocalization.T("sub.unrecognizedSource"));
    }

    public static string Key(string providerId, string name)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(name.Trim()));
        return "cvpn-" + providerId + "-" + Convert.ToHexStringLower(hash.AsSpan(0, 12));
    }

    public static void BindReferences(AppConfig cfg, Func<string, string> key)
    {
        if (!string.IsNullOrWhiteSpace(cfg.MainPinnedServer)) cfg.MainPinnedServer = key(cfg.MainPinnedServer);
        if (!string.IsNullOrWhiteSpace(cfg.GeminiCalibrationActiveNode)) cfg.GeminiCalibrationActiveNode = key(cfg.GeminiCalibrationActiveNode);
        if (!string.IsNullOrWhiteSpace(cfg.FaceitMoscowServer) && cfg.FaceitMoscowServer != "DIRECT")
            cfg.FaceitMoscowServer = key(cfg.FaceitMoscowServer);
        if (!string.IsNullOrWhiteSpace(cfg.FaceitFarServer)) cfg.FaceitFarServer = key(cfg.FaceitFarServer);
        cfg.FavoriteServers = [.. cfg.FavoriteServers.Select(key).Distinct(StringComparer.Ordinal)];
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
            node.Name = keys[node.Name];
            node.RawProxy["name"] = node.Name;
        }
        nodes.FirstOrDefault()?.Routing?.Bind(nodes, profile.Id);
        var masked = Uri.TryCreate(source.Url, UriKind.Absolute, out var uri)
            ? $"{uri.Scheme}://{uri.Authority}/••••" : "";
        var cleanMeta = meta with
        {
            Title = string.IsNullOrWhiteSpace(meta.Title) ? AppLocalization.T("sub.defaultTitle") : meta.Title,
            HasSourceUrl = source.Url.Length > 0, MaskedSourceUrl = masked,
            NodeCount = nodes.Count, LastError = null
        };
        return new CatalogEntry(profile with { Meta = cleanMeta, AutoUpdate = profile.AutoUpdate && source.Url.Length > 0 },
            source, nodes);
    }

    public CatalogEntry Load(SubscriptionProfile profile)
    {
        if (profile.Revision == null) return new(profile, null, []);
        try
        {
            byte[] data = File.ReadAllBytes(PayloadPath(profile.Revision));
            byte[] json = ProtectedData.Unprotect(data, null, DataProtectionScope.CurrentUser);
            SourcePayload source;
            try { source = JsonSerializer.Deserialize<SourcePayload>(json) ?? throw new InvalidDataException(); }
            finally { CryptographicOperations.ZeroMemory(json); }
            var nodes = SubscriptionService.ParseSubscriptionYaml(source.Body).Nodes;
            if (nodes.Count == 0 && source.Url.Length == 0) throw new InvalidDataException();
            return Create(profile, source, nodes, profile.Meta);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new(profile with { Meta = profile.Meta with
                { LastError = AppLocalization.T("sub.openSavedFailed"), NodeCount = 0, HasSourceUrl = false } }, null, []);
        }
    }

    public CatalogEntry Stage(CatalogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry.Source);
        string revision = Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(_directory);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(entry.Source);
        try
        {
            byte[] data = ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser);
            using var file = new FileStream(PayloadPath(revision), FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(data);
            file.Flush(true);
        }
        finally { CryptographicOperations.ZeroMemory(json); }
        return entry with { Profile = entry.Profile with { Revision = revision } };
    }

    public void Retire(IEnumerable<CatalogEntry> old, IEnumerable<CatalogEntry> current)
    {
        var retained = current.Select(e => e.Profile.Revision).ToHashSet(StringComparer.Ordinal);
        foreach (var entry in old)
        {
            if (entry.Profile.Revision is not { } id || retained.Contains(id)) continue;
            try { File.Delete(PayloadPath(id)); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private string PayloadPath(string revision) => Guid.TryParseExact(revision, "N", out var guid)
        ? Path.Combine(_directory, guid.ToString("N") + ".dat")
        : throw new InvalidDataException(AppLocalization.T("sub.corruptCacheId"));
}
