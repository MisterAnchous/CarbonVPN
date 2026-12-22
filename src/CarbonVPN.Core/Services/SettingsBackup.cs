using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed record BackupSlot(string Id, string Name, bool Enabled, bool AutoUpdate, int IntervalHours);
public sealed record BackupSummary(DateTimeOffset CreatedAt, int Tunnels, int PreviousTunnels, int Favorites,
    int Profiles, int MissingSources, string Accent, bool ChangesRouting, bool Undo, string Source = "file",
    string? Language = null, int UnresolvedServers = 0, bool Older = false);

// Separate allow-list, not a redacted AppConfig. No controller keys, provider
// responses, source links, device bindings or OS security settings.
public sealed record SettingsBackup(
    int Version, DateTimeOffset CreatedAt, string Accent, bool ChromeCompatibility, bool AutoPing,
    bool HotspotLte, bool Gemini, bool Faceit, string? FaceitMoscow, string? FaceitFar,
    string SelectionMode, string Country, string? Pinned, string[] Favorites, TunnelRule[] Tunnels, BackupSlot[] Profiles,
    bool ProviderRules = false, string? DnsPreset = null, string[]? CustomDnsServers = null,
    string? RegionalDnsPreset = null, bool DnsFakeIp = false, bool Ipv6 = false,
    bool AllowLan = false, bool HideDeviceHwid = false,
    bool TlsFragment = false, string? TlsFragmentPreset = null,
    string? TlsFragmentLength = null, string? TlsFragmentInterval = null,
    bool Ech = false, string? EchQueryServerName = null, string? EchConfig = null,
    bool Smux = false, string? SmuxProtocol = null, int? SmuxMaxConnections = null,
    bool? SmuxPadding = null, bool SmuxOnlyTcp = false, bool RuDirect = false, bool AdBlock = false,
    string? Language = null, UserChain[]? UserChains = null, AppSpeedLimit[]? SpeedLimits = null,
    RecoveryPolicy? MainRecovery = null, bool SimpleMode = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault), JsonPropertyName("subscriptionViaVpnOnly")] bool SubscriptionRequestsPaused = false,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Dictionary<string, string>? BackupKeys = null)
{
    private static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 12
    };

    internal static SettingsBackup Capture(AppConfig config, string accent, CatalogEntry[]? entries = null)
    {
        var slots = (config.Profiles ?? []).Select((p, i) => new BackupSlot(p.Id,
            string.IsNullOrEmpty(p.Alias) ? AppLocalization.F("backup.defaultProfileSlot", i + 1) : p.Alias,
            p.Enabled, p.AutoUpdate, p.IntervalHours)).ToArray();
        string? language = AppLanguages.TryNormalize(config.Language, out string normalizedLanguage)
            ? normalizedLanguage
            : null;
        var backup = new SettingsBackup(2, DateTimeOffset.UtcNow, accent, config.ChromeCompatibilityEnabled, config.AutoPingEnabled,
            config.HotspotLteMode, config.GeminiCalibrationEnabled, config.FaceitMoscowWhitelistEnabled,
            CatalogIdentity.ExportFaceitTarget(config.FaceitMoscowServer, moscow: true),
            CatalogIdentity.ExportFaceitTarget(config.FaceitFarServer, moscow: false), config.MainSelectionMode,
            config.MainCountryCode, config.MainPinnedServer, [.. config.FavoriteServers],
            [.. config.Tunnels.Select(t => t.Clone())], slots,
            config.ProviderRulesEnabled,
            DnsSettings.NormalizePresetId(config.DnsPreset),
            [.. DnsSettings.SanitizeStoredCustomServers(config.CustomDnsServers)],
            PresetCatalog.Dns.NormalizeRegionalPresetId(config.RegionalDnsPreset),
            config.DnsFakeIpEnabled,
            config.Ipv6Enabled,
            config.AllowLanEnabled,
            config.HideDeviceHwid,
            config.TlsFragmentEnabled,
            AntiDpiSettings.NormalizeTlsFragmentPreset(config.TlsFragmentPreset),
            config.TlsFragmentLength,
            config.TlsFragmentInterval,
            config.EchEnabled,
            string.IsNullOrWhiteSpace(config.EchQueryServerName) ? null : config.EchQueryServerName,
            string.IsNullOrWhiteSpace(config.EchConfig) ? null : config.EchConfig,
            config.SmuxEnabled,
            AntiDpiSettings.NormalizeSmuxProtocol(config.SmuxProtocol),
            AntiDpiSettings.NormalizeSmuxMaxConnections(config.SmuxMaxConnections),
            config.SmuxPadding,
            config.SmuxOnlyTcp, config.RuDirectEnabled, config.AdBlockEnabled, language, [.. config.UserChains], [.. config.SpeedLimits],
            config.MainRecovery.Copy(), config.SimpleMode, config.SubscriptionRequestsPaused);
        return backup with { BackupKeys = CatalogIdentity.CaptureKeys(backup, entries) };
    }

    private const int SizeLimit = 8 * 1024 * 1024;

    private void Validate()
    {
        static void Check(bool valid)
        {
            if (!valid) throw new InvalidDataException(AppLocalization.T("backup.invalidFormat"));
        }
        static bool Text(string? s, int max) => s != null && s.Length <= max && !s.Any(char.IsControl)
            && !s.Contains("://", StringComparison.Ordinal);
        static bool Server(string? key) => key is null or "" || Services.UserChains.IsChain(key) || Regex.IsMatch(key, @"^cvpn-[a-f0-9]{32}-[a-f0-9]{24}\z");

        if (Version is not (1 or 2)) throw new InvalidDataException(AppLocalization.T("backup.unsupportedVersion"));
        Check(UiPreferences.ColorOf(Accent) != null && CreatedAt != default && Text(Country, 12) &&
            Regex.IsMatch(Country, @"^[A-Za-z0-9_-]+$") && SelectionMode is "CountryAuto" or "PinnedServer");
        Check(Version == 1 ? SpeedLimits is null : AppSpeedLimit.ValidRules(SpeedLimits));
        if (Language is not null) Check(AppLanguages.IsSupported(Language));
        if (UserChains != null)
            Check(UserChains.Length <= 128 && UserChains.All(c => c != null && Services.UserChains.ValidReferences(c)) &&
                UserChains.DistinctBy(c => c.Id).Count() == UserChains.Length);
        Check(Server(Pinned) && (FaceitMoscow == "DIRECT" || Server(FaceitMoscow)) && Server(FaceitFar));
        Check(MainRecovery == null || RecoveryPolicy.Valid(MainRecovery));
        Check(CatalogIdentity.ValidKeys(BackupKeys));
        if (DnsPreset is not null) Check(DnsSettings.IsValidPresetId(DnsPreset));
        if (RegionalDnsPreset is not null) Check(PresetCatalog.Dns.TryGetRegionalPreset(RegionalDnsPreset, out _));
        if (CustomDnsServers is not null)
        {
            Check(CustomDnsServers.Length <= DnsSettings.MaxCustomServers);
            foreach (string dns in CustomDnsServers)
                Check(DnsSettings.TryNormalizeCustomServer(dns, out _, out _));
        }
        if (TlsFragmentPreset is not null) Check(AntiDpiSettings.IsValidTlsFragmentPreset(TlsFragmentPreset));
        if (TlsFragmentLength is not null)
            Check(AntiDpiSettings.TryNormalizeRange(TlsFragmentLength, AntiDpiSettings.MinFragmentLength, AntiDpiSettings.MaxFragmentLength, out _, out _));
        if (TlsFragmentInterval is not null)
            Check(AntiDpiSettings.TryNormalizeRange(TlsFragmentInterval, AntiDpiSettings.MinFragmentIntervalMs, AntiDpiSettings.MaxFragmentIntervalMs, out _, out _));
        if (EchQueryServerName is not null)
            Check(AntiDpiSettings.TryNormalizeEchQueryServerName(EchQueryServerName, out _, out _));
        if (EchConfig is not null)
            Check(AntiDpiSettings.TryNormalizeEchConfig(EchConfig, out _, out _));
        if (SmuxProtocol is not null) Check(AntiDpiSettings.IsValidSmuxProtocol(SmuxProtocol));
        if (SmuxMaxConnections is not null)
            Check(SmuxMaxConnections.Value is >= AntiDpiSettings.MinSmuxMaxConnections and <= AntiDpiSettings.MaxSmuxMaxConnections);
        Check(Profiles.Length <= 2048 && Profiles.Select(p => p.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() == Profiles.Length);
        foreach (var slot in Profiles)
            Check(Guid.TryParseExact(slot.Id, "N", out _) && Text(slot.Name, 80) && slot.IntervalHours is >= 1 and <= 168);
        Check(Favorites.Length <= 100000 && Favorites.All(s => !string.IsNullOrEmpty(s) && Server(s)));
        Check(Tunnels.Length <= 4096 && Tunnels.Select(t => t.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() == Tunnels.Length);
        foreach (var t in Tunnels)
        {
            Check(RecoveryPolicy.Valid(t.Recovery));
            Check(Text(t.Name, 160) && Text(t.Icon, 128) && Enum.IsDefined(t.RouteMode) &&
                Regex.IsMatch(t.Id, @"^[\p{L}\d._-]{1,128}\z"));
            Check(Text(t.TargetKey, 128) && !t.TargetKey.Contains(','));
            if (t.RouteMode == TunnelRouteMode.PinnedServer) Check(Server(t.TargetKey));
            if (t.RouteMode == TunnelRouteMode.CountryAuto) Check(Regex.IsMatch(t.TargetKey, @"^[A-Za-z0-9_-]{1,12}$"));
            foreach (var value in t.ProcessPaths)
                Check(Text(value, 800) && CoreConfigSchema.NormalizeProcessPath(value).Length > 0);
            foreach (var value in t.Processes)
                Check(Text(value, 512) && (string.IsNullOrWhiteSpace(value) || !string.IsNullOrEmpty(CoreConfigSchema.NormalizeProcessName(value))));
            foreach (var value in t.Domains)
                Check(Text(value, 512) && (string.IsNullOrWhiteSpace(value) || !string.IsNullOrEmpty(CoreConfigSchema.NormalizeDomain(value))));
            foreach (var value in t.IpCidrs)
                Check(Text(value, 512) && (string.IsNullOrWhiteSpace(value) || !string.IsNullOrEmpty(CoreConfigSchema.NormalizeIpCidr(value))));
        }
    }

    public byte[] SerializeToUtf8Bytes()
    {
        Validate();
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(this, Options);
        if (bytes.Length > SizeLimit) throw new InvalidDataException(AppLocalization.T("backup.tooLarge"));
        return bytes;
    }

    public static SettingsBackup ReadBytes(ReadOnlySpan<byte> bytes)
    {
        try
        {
            if (bytes.Length is <= 0 or > SizeLimit) throw new InvalidDataException(AppLocalization.T("backup.emptyOrTooLarge"));
            var backup = JsonSerializer.Deserialize<SettingsBackup>(bytes, Options) ?? throw new JsonException();
            backup.Validate();
            return backup;
        }
        catch (InvalidDataException) { throw; }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new InvalidDataException(AppLocalization.T("backup.readFailed"));
        }
    }

    public void Write(string path)
    {
        PendingFile.Write(path, SerializeToUtf8Bytes());
    }

    public static SettingsBackup Read(string path)
    {
        try
        {
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (file.Length is <= 0 or > SizeLimit) throw new InvalidDataException(AppLocalization.T("backup.emptyOrTooLarge"));
            var backup = JsonSerializer.Deserialize<SettingsBackup>(file, Options) ?? throw new JsonException();
            backup.Validate();
            return backup;
        }
        catch (InvalidDataException) { throw; }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new InvalidDataException(AppLocalization.T("backup.readFailed"));
        }
    }

    internal CatalogEntry[] Apply(AppConfig cfg, CatalogEntry[] existing)
    {
        Validate();
        var keys = CatalogIdentity.RestoreKeys(this, existing, out _);
        string Resolve(string name) => keys.GetValueOrDefault(name, name);
        cfg.ChromeCompatibilityEnabled = ChromeCompatibility;
        cfg.AutoPingEnabled = AutoPing;
        cfg.HotspotLteMode = HotspotLte;
        cfg.GeminiCalibrationEnabled = Gemini;
        cfg.GeminiCalibrationActiveNode = null;
        cfg.FaceitMoscowWhitelistEnabled = Faceit;
        cfg.FaceitMoscowServer = FaceitMoscow == null ? null : Resolve(FaceitMoscow);
        cfg.FaceitFarServer = FaceitFar == null ? null : Resolve(FaceitFar);
        cfg.MainSelectionMode = SelectionMode;
        cfg.MainCountryCode = Country;
        cfg.MainPinnedServer = Pinned == null ? null : Resolve(Pinned);
        cfg.LastVerifiedAutoServer = null;
        cfg.MainRecovery = MainRecovery?.Copy() ?? new();
        cfg.SimpleMode = SimpleMode;
        if (SpeedLimits is not null) cfg.SpeedLimits = [.. SpeedLimits];
        cfg.UserChains = [.. (UserChains ?? []).Select(c => new UserChain(c.Id, Resolve(c.FirstId), Resolve(c.ExitId)))];
        cfg.FavoriteServers = [.. Favorites.Select(Resolve)];
        cfg.Tunnels = [.. Tunnels.Select(t => t.Clone())];
        foreach (var rule in cfg.Tunnels) rule.RestoreLegacyRule();
        foreach (var tunnel in cfg.Tunnels.Where(t => t.RouteMode == TunnelRouteMode.PinnedServer))
            tunnel.TargetKey = Resolve(tunnel.TargetKey);
        cfg.ProviderRulesEnabled = ProviderRules;
        cfg.ProviderRuleApprovals = ProviderRules ? cfg.ProviderRuleApprovals ?? [] : [];
        cfg.RuDirectEnabled = RuDirect;
        cfg.AdBlockEnabled = AdBlock;
        if (DnsPreset is not null) cfg.DnsPreset = DnsSettings.NormalizePresetId(DnsPreset);
        if (CustomDnsServers is not null) cfg.CustomDnsServers = DnsSettings.SanitizeStoredCustomServers(CustomDnsServers);
        if (RegionalDnsPreset is not null) cfg.RegionalDnsPreset = PresetCatalog.Dns.NormalizeRegionalPresetId(RegionalDnsPreset);
        cfg.DnsFakeIpEnabled = DnsFakeIp;
        cfg.Ipv6Enabled = Ipv6;
        cfg.AllowLanEnabled = AllowLan;
        // Importing preferences cannot grant permission to send identity
        // headers or connect directly to a panel on this computer.
        cfg.HideDeviceHwid |= HideDeviceHwid;
        cfg.SubscriptionRequestsPaused |= SubscriptionRequestsPaused;
        cfg.TlsFragmentEnabled = TlsFragment;
        if (TlsFragmentPreset is not null) cfg.TlsFragmentPreset = AntiDpiSettings.NormalizeTlsFragmentPreset(TlsFragmentPreset);
        if (TlsFragmentLength is not null &&
            AntiDpiSettings.TryNormalizeRange(TlsFragmentLength, AntiDpiSettings.MinFragmentLength, AntiDpiSettings.MaxFragmentLength, out string normLen, out _))
            cfg.TlsFragmentLength = normLen;
        if (TlsFragmentInterval is not null &&
            AntiDpiSettings.TryNormalizeRange(TlsFragmentInterval, AntiDpiSettings.MinFragmentIntervalMs, AntiDpiSettings.MaxFragmentIntervalMs, out string normInt, out _))
            cfg.TlsFragmentInterval = normInt;
        cfg.EchEnabled = Ech;
        cfg.EchQueryServerName = EchQueryServerName is not null &&
            AntiDpiSettings.TryNormalizeEchQueryServerName(EchQueryServerName, out string normEchQuery, out _)
            ? normEchQuery : string.Empty;
        cfg.EchConfig = EchConfig is not null &&
            AntiDpiSettings.TryNormalizeEchConfig(EchConfig, out string normEchCfg, out _)
            ? normEchCfg : string.Empty;
        cfg.SmuxEnabled = Smux;
        if (SmuxProtocol is not null) cfg.SmuxProtocol = AntiDpiSettings.NormalizeSmuxProtocol(SmuxProtocol);
        if (SmuxMaxConnections is not null) cfg.SmuxMaxConnections = AntiDpiSettings.NormalizeSmuxMaxConnections(SmuxMaxConnections.Value);
        if (SmuxPadding is not null) cfg.SmuxPadding = SmuxPadding.Value;
        cfg.SmuxOnlyTcp = SmuxOnlyTcp;
        if (Language is not null && AppLanguages.TryNormalize(Language, out string restoredLanguage))
            cfg.Language = restoredLanguage;

        List<CatalogEntry> entries = [];
        foreach (var slot in Profiles)
        {
            var match = existing.FirstOrDefault(e => string.Equals(e.Profile.Id, slot.Id, StringComparison.OrdinalIgnoreCase));
            var profile = match?.Profile ?? new SubscriptionProfile { Id = slot.Id, Alias = slot.Name };
            profile = profile with
            {
                Enabled = slot.Enabled, AutoUpdate = slot.AutoUpdate, IntervalHours = slot.IntervalHours,
                Alias = AppLocalization.IsDefaultSubscriptionSlotName(slot.Name, entries.Count + 1) && match?.Source != null ? "" : slot.Name
            };
            entries.Add(new(profile, match?.Source, match?.Nodes ?? [], match?.StorageStatus));
        }
        // Never allow an imported settings file to erase unrelated credentials.
        entries.AddRange(existing.Where(e => e.Profile.Revision != null &&
            Profiles.All(s => !string.Equals(s.Id, e.Profile.Id, StringComparison.OrdinalIgnoreCase))));
        return [.. entries];
    }
}
