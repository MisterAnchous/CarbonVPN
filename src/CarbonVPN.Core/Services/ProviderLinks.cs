using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// A panel can return a bearer URL for any link, including the feed itself.
// Only the origin crosses the UI bridge. Keep the two links together in the
// same atomic generation as the metadata, protected for this Windows account.
internal static partial class ProviderLinks
{
    private sealed record Pair(string? Cabinet, string? Support);

    // Some panels repeat the account or support link in a display field.
    // These fields are kept in the readable index and sent to the WebView.
    [GeneratedRegex(@"[a-z][a-z0-9+.\-]{0,62}://\S+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex InlineLink();

    internal static string DisplayText(string? value) =>
        value is null ? "" : !value.Contains("://", StringComparison.Ordinal) ? value :
            InlineLink().Replace(value, match => Origin(match.Value, support: true) ?? "…");

    internal static string? Origin(string? raw, bool support)
    {
        if (SubscriptionService.SanitizeExternalUrl(raw, support) is not { } link) return null;
        var uri = new Uri(link);
        if (uri.Scheme == "tg") return "Telegram (@" + uri.Query["?domain=".Length..].Split('&')[0] + ")";
        return $"{uri.Scheme}://{uri.IdnHost}" + (uri.IsDefaultPort ? "" : $":{uri.Port}");
    }

    private static string Decode(string text)
    {
        for (int i = 0; i < 4; i++)
        {
            string decoded = Uri.UnescapeDataString(text);
            if (decoded == text) return text;
            text = decoded;
        }
        return text;
    }

    private static bool ContainsFeed(string link, Uri feed)
    {
        string target = Decode(link);
        if (target.Any(char.IsControl) || Uri.UnescapeDataString(target) != target) return true;
        string path = Decode(feed.AbsolutePath).TrimEnd('/');
        var destination = new Uri(link);
        string destinationPath = Decode(destination.AbsolutePath).TrimEnd('/');
        if (feed.IdnHost.Equals(destination.IdnHost, StringComparison.OrdinalIgnoreCase) &&
            (destinationPath.Equals(path, StringComparison.OrdinalIgnoreCase) ||
             path.Length > 0 && destinationPath.StartsWith(path + "/", StringComparison.OrdinalIgnoreCase)))
            return true;
        if (target.Contains(Decode(feed.AbsoluteUri), StringComparison.OrdinalIgnoreCase)) return true;

        // A provider can repeat only the secret portion on a different host.
        var query = feed.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(pair => Decode(pair[(pair.IndexOf('=') + 1)..]));
        var parts = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var token in query.Concat(parts.Where(p => p.Length >= 8)))
            if (token.Length >= 4 && target.Contains(token, StringComparison.OrdinalIgnoreCase)) return true;
        return parts.Length > 0 && parts[^1].Length < 8 &&
            target.Split('/', '?', '&', '=', '#').Contains(parts[^1], StringComparer.OrdinalIgnoreCase);
    }

    internal static SubscriptionMeta ForView(SubscriptionMeta meta, string? source)
    {
        string? Filter(string? raw, bool support)
        {
            if (SubscriptionService.SanitizeExternalUrl(raw, support) is not { } link) return null;
            if (Uri.TryCreate(source, UriKind.Absolute, out var feed) && ContainsFeed(link, feed)) return null;
            return link;
        }
        return meta with { ProviderWebPageUrl = Filter(meta.ProviderWebPageUrl, false), SupportUrl = Filter(meta.SupportUrl, true) };
    }

    internal static void Protect(AppConfig config, JsonObject root)
    {
        static void Save(SubscriptionMeta? meta, JsonNode? node)
        {
            if (meta is null || node is null) return;
            node.AsObject().Remove("providerOrigin");
            node.AsObject().Remove("supportOrigin");
            if (meta.ProviderWebPageUrl is null && meta.SupportUrl is null) return;
            byte[] plain = JsonSerializer.SerializeToUtf8Bytes(new Pair(meta.ProviderWebPageUrl, meta.SupportUrl));
            try
            {
                node["protectedLinks"] = Convert.ToBase64String(ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser));
            }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        Save(config.CachedMeta, root["cachedMeta"]);
        if (config.Profiles is { } profiles)
            for (int i = 0; i < profiles.Count; i++)
                Save(profiles[i].Meta, root["profiles"]?[i]?["meta"]);
    }

    internal static bool Restore(AppConfig config, JsonElement root)
    {
        bool migrate = false;
        void Load(SubscriptionMeta? meta, JsonElement parent, string field)
        {
            if (meta == null || !parent.TryGetProperty(field, out var node) || node.ValueKind != JsonValueKind.Object) return;
            if (node.TryGetProperty("title", out var title) && title.ValueKind == JsonValueKind.String &&
                title.GetString() != meta.Title ||
                node.TryGetProperty("announceText", out var notice) && notice.ValueKind == JsonValueKind.String &&
                notice.GetString() != meta.AnnounceText)
                migrate = true;
            if (node.TryGetProperty("providerWebPageUrl", out var web))
            {
                migrate = true;
                if (web.ValueKind == JsonValueKind.String) meta.ProviderWebPageUrl = SubscriptionService.SanitizeExternalUrl(web.GetString());
            }
            if (node.TryGetProperty("supportUrl", out var support))
            {
                migrate = true;
                if (support.ValueKind == JsonValueKind.String) meta.SupportUrl = SubscriptionService.SanitizeExternalUrl(support.GetString(), true);
            }
            if (!node.TryGetProperty("protectedLinks", out var cipher)) return;
            meta.ProviderWebPageUrl = meta.SupportUrl = null;
            try
            {
                if (cipher.ValueKind != JsonValueKind.String || !cipher.TryGetBytesFromBase64(out var bytes) || bytes.Length > 32768) return;
                var plain = ProtectedData.Unprotect(bytes, null, DataProtectionScope.CurrentUser);
                try
                {
                    if (JsonSerializer.Deserialize<Pair>(plain) is { } links)
                    {
                        meta.ProviderWebPageUrl = SubscriptionService.SanitizeExternalUrl(links.Cabinet);
                        meta.SupportUrl = SubscriptionService.SanitizeExternalUrl(links.Support, true);
                    }
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
            catch (Exception ex) when (ex is CryptographicException or JsonException)
            {
                // A missing user key must not discard settings or change a subscription's device identity.
            }
        }
        Load(config.CachedMeta, root, "cachedMeta");
        if (config.Profiles is { } profiles)
        {
            var rows = root.GetProperty("profiles");
            for (int i = 0; i < profiles.Count; i++)
                Load(profiles[i].Meta, rows[i], "meta");
        }
        return migrate;
    }
}
