using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed record BackupSlot(string Id, string Name, bool Enabled, bool AutoUpdate, int IntervalHours);
public sealed record BackupSummary(DateTimeOffset CreatedAt, int Tunnels, int PreviousTunnels, int Favorites,
    int Profiles, int MissingSources, string Accent, bool ChangesRouting, bool Undo);

// Separate allow-list, not a redacted AppConfig. No controller keys, provider
// responses, source links, device bindings or OS security settings.
public sealed record SettingsBackup(
    int Version, DateTimeOffset CreatedAt, string Accent, bool ChromeCompatibility, bool AutoPing,
    bool HotspotLte, bool Gemini, bool Faceit, string? FaceitMoscow, string? FaceitFar,
    string SelectionMode, string Country, string? Pinned, string[] Favorites, TunnelRule[] Tunnels, BackupSlot[] Profiles)
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 12
    };

    internal static SettingsBackup Capture(AppConfig config, string accent)
    {
        var slots = (config.Profiles ?? []).Select((p, i) => new BackupSlot(p.Id,
            string.IsNullOrEmpty(p.Alias) ? $"Подписка {i + 1}" : p.Alias,
            p.Enabled, p.AutoUpdate, p.IntervalHours)).ToArray();
        return new(1, DateTimeOffset.UtcNow, accent, config.ChromeCompatibilityEnabled, config.AutoPingEnabled,
            config.HotspotLteMode, config.GeminiCalibrationEnabled, config.FaceitMoscowWhitelistEnabled,
            config.FaceitMoscowServer, config.FaceitFarServer, config.MainSelectionMode,
            config.MainCountryCode, config.MainPinnedServer, [.. config.FavoriteServers],
            [.. config.Tunnels.Select(t => t.Clone())], slots);
    }

    private const int SizeLimit = 8 * 1024 * 1024;

    private void Validate()
    {
        static void Check(bool valid)
        {
            if (!valid) throw new InvalidDataException("Состав копии не соответствует формату CarbonVPN.");
        }
        static bool Text(string? s, int max) => s != null && s.Length <= max && !s.Any(char.IsControl)
            && !s.Contains("://", StringComparison.Ordinal);
        static bool Server(string? key) => key is null or "" || Regex.IsMatch(key, @"^cvpn-[a-f0-9]{32}-[a-f0-9]{24}\z");

        if (Version != 1) throw new InvalidDataException("Эта версия резервной копии не поддерживается.");
        Check(UiPreferences.ColorOf(Accent) != null && CreatedAt != default && Text(Country, 12) &&
            Regex.IsMatch(Country, @"^[A-Za-z0-9_-]+$") && SelectionMode is "CountryAuto" or "PinnedServer");
        Check(Server(Pinned) && (FaceitMoscow == "DIRECT" || Server(FaceitMoscow)) && Server(FaceitFar));
        Check(Profiles.Length <= 2048 && Profiles.Select(p => p.Id).Distinct().Count() == Profiles.Length);
        foreach (var slot in Profiles)
            Check(Guid.TryParseExact(slot.Id, "N", out _) && Text(slot.Name, 80) && slot.IntervalHours is >= 1 and <= 168);
        Check(Favorites.Length <= 100000 && Favorites.All(s => !string.IsNullOrEmpty(s) && Server(s)));
        Check(Tunnels.Length <= 4096 && Tunnels.Select(t => t.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() == Tunnels.Length);
        foreach (var t in Tunnels)
        {
            Check(Text(t.Name, 160) && Text(t.Icon, 128) && Enum.IsDefined(t.RouteMode) &&
                Regex.IsMatch(t.Id, @"^[\p{L}\d._-]{1,128}\z"));
            Check(Text(t.TargetKey, 128) && !t.TargetKey.Contains(','));
            if (t.RouteMode == TunnelRouteMode.PinnedServer) Check(Server(t.TargetKey));
            if (t.RouteMode == TunnelRouteMode.CountryAuto) Check(Regex.IsMatch(t.TargetKey, @"^[A-Za-z0-9_-]{1,12}$"));
            foreach (var value in t.Processes.Concat(t.Domains).Concat(t.IpCidrs))
                Check(Text(value, 512) && !value.Contains(','));
        }
    }

    public void Write(string path)
    {
        Validate();
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(this, Options);
        if (bytes.Length > SizeLimit) throw new InvalidDataException("Копия превышает 8 МБ.");
        string tmp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(tmp, bytes);
            File.Move(tmp, path, true);
        }
        finally { File.Delete(tmp); }
    }

    public static SettingsBackup Read(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length is <= 0 or > SizeLimit) throw new InvalidDataException("Копия пуста или превышает 8 МБ.");
            var backup = JsonSerializer.Deserialize<SettingsBackup>(file, Options) ?? throw new JsonException();
            backup.Validate();
            return backup;
        }
        catch (InvalidDataException) { throw; }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new InvalidDataException("Не удалось прочитать копию. Проверьте формат и целостность файла.");
        }
    }

    internal CatalogEntry[] Apply(AppConfig cfg, CatalogEntry[] existing)
    {
        Validate();
        cfg.ChromeCompatibilityEnabled = ChromeCompatibility;
        cfg.AutoPingEnabled = AutoPing;
        cfg.HotspotLteMode = HotspotLte;
        cfg.GeminiCalibrationEnabled = Gemini;
        cfg.GeminiCalibrationActiveNode = null;
        cfg.FaceitMoscowWhitelistEnabled = Faceit;
        cfg.FaceitMoscowServer = FaceitMoscow;
        cfg.FaceitFarServer = FaceitFar;
        cfg.MainSelectionMode = SelectionMode;
        cfg.MainCountryCode = Country;
        cfg.MainPinnedServer = Pinned;
        cfg.FavoriteServers = [.. Favorites];
        cfg.Tunnels = [.. Tunnels.Select(t => t.Clone())];

        List<CatalogEntry> entries = [];
        foreach (var slot in Profiles)
        {
            var match = existing.FirstOrDefault(e => e.Profile.Id == slot.Id);
            var profile = match?.Profile ?? new SubscriptionProfile { Id = slot.Id, Alias = slot.Name };
            profile = profile with
            {
                Enabled = slot.Enabled, AutoUpdate = slot.AutoUpdate, IntervalHours = slot.IntervalHours,
                Alias = slot.Name == $"Подписка {entries.Count + 1}" && match?.Source != null ? "" : slot.Name
            };
            entries.Add(new(profile, match?.Source, match?.Nodes ?? []));
        }
        // Never allow an imported settings file to erase unrelated credentials.
        entries.AddRange(existing.Where(e => e.Profile.Revision != null && Profiles.All(s => s.Id != e.Profile.Id)));
        return [.. entries];
    }
}
