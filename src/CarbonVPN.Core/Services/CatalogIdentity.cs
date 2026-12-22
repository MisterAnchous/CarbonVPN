using System.Security.Cryptography;
using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

// Names remain the public keys for compatibility. Compare the effective connection
// and its required hops entirely in memory before a refreshed list becomes visible.
internal static class CatalogIdentity
{
    internal static void Rebind(AppConfig draft, CatalogEntry[] before, CatalogEntry[] after)
    {
        var replacements = new Dictionary<string, string>(StringComparer.Ordinal);
        HashSet<string>? lostProfiles = null;
        for (int i = 0; i < after.Length; i++)
        {
            var next = after[i];
            var old = before.FirstOrDefault(e => e.Profile.Id == next.Profile.Id);
            if (old == null || next.Source == null) continue;
            if (old.Source == null)
            {
                // Reopening the original revision preserves its keys. An imported
                // replacement must not claim pins even on a later backup restore.
                if (next.Source.PendingBody != null)
                {
                    if (old.Profile.Revision != null) (lostProfiles ??= new(StringComparer.Ordinal)).Add(old.Profile.Id);
                    after[i] = next with
                    {
                        BackupKeys = next.Nodes.ToDictionary(n => n.Name, _ => NewKey(next.Profile.Id), StringComparer.Ordinal)
                    };
                }
                continue;
            }
            if (next.Source == old.Source)
            {
                if (next.BackupKeys != old.BackupKeys) after[i] = next with { BackupKeys = old.BackupKeys };
                continue;
            }
            var previous = Identities(old.Nodes);
            var current = Identities(next.Nodes);
            var oldMatches = previous.Where(p => p.Value != null).ToLookup(p => p.Value!, p => p.Key);
            var newMatches = current.Where(p => p.Value != null).ToLookup(p => p.Value!, p => p.Key);
            var origins = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (name, identity) in previous)
            {
                if (identity != null && current.GetValueOrDefault(name) == identity)
                {
                    origins.Add(name, name);
                    continue;
                }
                // Reusing an old label, even after a gap, cannot revive a pin.
                if (identity != null && oldMatches[identity].Count() == 1 && newMatches[identity].Count() == 1)
                {
                    string renamed = newMatches[identity].Single();
                    replacements[name] = renamed;
                    origins.Add(renamed, name);
                }
                else replacements[name] = NewKey(old.Profile.Id);
            }
            // The first catalog uses the original keys, including legacy backups.
            // Carry identities forward only on a proven match. Retain no history
            // of deleted servers and never put a credential digest into a backup.
            Dictionary<string, string>? keys = null;
            foreach (var name in current.Keys)
            {
                string key = origins.TryGetValue(name, out string? origin)
                    ? old.BackupKeys?.GetValueOrDefault(origin) ?? origin : NewKey(old.Profile.Id);
                if (name != key) (keys ??= new(StringComparer.Ordinal)).Add(name, key);
            }
            after[i] = next with { BackupKeys = keys };
        }
        if (replacements.Count == 0 && lostProfiles == null) return;
        SubscriptionCatalog.BindReferences(draft, key =>
        {
            if (replacements.TryGetValue(key, out string? replacement)) return replacement;
            if (lostProfiles == null || !UserChains.IsLeaf(key) || !lostProfiles.Contains(key[5..37])) return key;
            return replacements[key] = NewKey(key[5..37]);
        });
    }

    private static string NewKey(string provider) => SubscriptionCatalog.Key(provider, Guid.NewGuid().ToString("N"));

    internal static string? ExportFaceitTarget(string? value, bool moscow)
    {
        value = moscow ? MihomoConfigGenerator.NormalizeFaceitMoscowServer(value)
            : MihomoConfigGenerator.NormalizeFaceitFarServer(value);
        if (value == null || moscow && value == "DIRECT" || UserChains.IsLeaf(value) || UserChains.IsChain(value))
            return value;
        // A legacy display label cannot safely identify an endpoint. Represent it
        // like any other unresolved pin, without exporting a private label.
        return NewKey(Guid.Empty.ToString("N"));
    }

    internal static bool ValidKeys(Dictionary<string, string>? keys) =>
        keys == null || keys.All(p => UserChains.IsLeaf(p.Key) && UserChains.IsLeaf(p.Value) &&
            p.Key.AsSpan(0, 38).SequenceEqual(p.Value.AsSpan(0, 38))) &&
            keys.Values.Distinct(StringComparer.Ordinal).Count() == keys.Count;

    private static HashSet<string> ReferencedServers(SettingsBackup backup, bool includeFavorites = true)
    {
        HashSet<string> keys = new(StringComparer.Ordinal);
        void Include(string? key) { if (UserChains.IsLeaf(key)) keys.Add(key!); }
        Include(backup.Pinned);
        Include(backup.FaceitMoscow);
        Include(backup.FaceitFar);
        if (includeFavorites)
            foreach (var key in backup.Favorites) Include(key);
        foreach (var tunnel in backup.Tunnels)
            if (tunnel.RouteMode == TunnelRouteMode.PinnedServer) Include(tunnel.TargetKey);
        foreach (var chain in backup.UserChains ?? []) { Include(chain.FirstId); Include(chain.ExitId); }
        return keys;
    }

    internal static Dictionary<string, string>? CaptureKeys(SettingsBackup backup, CatalogEntry[]? entries)
    {
        if (entries == null || !entries.Any(e => e.BackupKeys != null)) return null;
        var saved = ReferencedServers(backup);
        Dictionary<string, string>? result = null;
        foreach (var entry in entries)
            if (entry.BackupKeys != null)
                foreach (var (name, token) in entry.BackupKeys)
                    if (saved.Contains(name)) (result ??= new(StringComparer.Ordinal)).Add(name, token);
        return result;
    }

    internal static Dictionary<string, string> RestoreKeys(SettingsBackup backup, CatalogEntry[] entries, out int unresolved)
    {
        unresolved = 0;
        var saved = ReferencedServers(backup);
        if (saved.Count == 0) return [];
        var known = new HashSet<string>(StringComparer.Ordinal);
        var current = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            if (entry.Source == null) continue;
            known.Add(entry.Profile.Id);
            foreach (var node in entry.Nodes)
                current.Add(entry.BackupKeys?.GetValueOrDefault(node.Name) ?? node.Name, node.Name);
        }
        var routes = ReferencedServers(backup, includeFavorites: false);
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string name in saved)
        {
            string provider = name[5..37];
            // Explicit linking can restore an ordinary favorite by label, but
            // cannot prove that a new endpoint still uses the required hops.
            if (!known.Contains(provider) && !routes.Contains(name)) continue;
            string token = backup.BackupKeys?.GetValueOrDefault(name) ?? name;
            if (current.TryGetValue(token, out var key)) result[name] = key;
            else
            {
                result[name] = NewKey(provider);
                unresolved++;
            }
        }
        return result;
    }

    internal static HashSet<string> ChangedNodeNames(List<ServerNode> before, List<ServerNode> after)
    {
        HashSet<string> changed = new(StringComparer.Ordinal);
        if (before.Count == 0 || after.Count == 0) return changed;
        var previous = Identities(before);
        var current = Identities(after);
        foreach (var (name, nextId) in current)
        {
            if (previous.TryGetValue(name, out var prevId) &&
                (prevId == null || nextId == null || !string.Equals(prevId, nextId, StringComparison.Ordinal)))
            {
                changed.Add(name);
            }
        }
        return changed;
    }

    // Object members are unordered. Array order still matters for endpoints and hops.
    internal static object? Canonical(object? value)
    {
        if (value is Dictionary<string, object?> map)
        {
            var sorted = new SortedDictionary<string, object?>(StringComparer.Ordinal);
            foreach (var (key, item) in map) sorted.Add(key, Canonical(item));
            return sorted;
        }
        return value is List<object?> items ? items.Select(Canonical).ToArray() : value;
    }

    private static Dictionary<string, string?> Identities(List<ServerNode> nodes)
    {
        var byName = nodes.ToDictionary(n => n.Name, StringComparer.Ordinal);
        var groups = (nodes.FirstOrDefault()?.Routing?.ExportStaticGroups() ?? [])
            .ToDictionary(g => (string)g["name"]!, StringComparer.Ordinal);
        var cache = new Dictionary<string, string?>(StringComparer.Ordinal);
        string? Identity(string id, int depth)
        {
            if (id is "DIRECT" or "REJECT") return id;
            if (cache.TryGetValue(id, out string? known)) return known;
            if (depth >= 64) return null;
            cache[id] = null;
            var fields = new SortedDictionary<string, object?>(StringComparer.Ordinal);
            if (byName.TryGetValue(id, out var node))
            {
                foreach (var (key, value) in node.RawProxy)
                    if (key != "name") fields[key] = Canonical(value);
                if (fields.TryGetValue("dialer-proxy", out var via))
                {
                    if (via is not string target || Identity(target, depth + 1) is not { } hop) return null;
                    fields["dialer-proxy"] = hop;
                }
                // Provider labels can also change the price or allowed country.
                fields["$scope"] = new { node.CountryCode, node.IsLte, node.LteMultiplier, node.IsBridge, node.IsPersonalServer };
            }
            else if (groups.TryGetValue(id, out var group))
            {
                var members = ((List<string>)group["proxies"]!).Select(key => Identity(key, depth + 1)).ToArray();
                if (members.Contains(null)) return null;
                fields["type"] = group["type"];
                fields["proxies"] = members;
            }
            else return null;
            byte[] raw = JsonSerializer.SerializeToUtf8Bytes(fields);
            try { return cache[id] = Convert.ToHexString(SHA256.HashData(raw)); }
            finally { CryptographicOperations.ZeroMemory(raw); }
        }
        return nodes.ToDictionary(n => n.Name, n => Identity(n.Name, 0), StringComparer.Ordinal);
    }
}
