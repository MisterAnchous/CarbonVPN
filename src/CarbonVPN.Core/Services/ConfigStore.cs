using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Persists and normalizes <see cref="AppConfig"/> with atomic writes and Windows DPAPI
/// encryption for legacy credentials. Multi-source payloads are owned by SubscriptionCatalog.
/// </summary>
public sealed class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowDuplicateProperties = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly string _dataDir;
    private readonly string _configPath;
    private readonly string _subscriptionDataPath;
    private readonly Func<string> _detectSystemLanguage;
    private readonly object _gate = new();

    public ConfigStore(string? baseDataDir = null, Func<string>? detectSystemLanguage = null)
    {
        _dataDir = string.IsNullOrWhiteSpace(baseDataDir)
            ? ResolveDefaultDataDirectory()
            : baseDataDir;
        _configPath = Path.Combine(_dataDir, "config.json");
        _subscriptionDataPath = Path.Combine(_dataDir, "subscription.dat");
        _detectSystemLanguage = detectSystemLanguage ?? (() => AppLanguages.DetectSystemLanguage());
    }

    public static string ResolveDefaultDataDirectory() =>
        ResolveDefaultDataDirectory(Environment.GetEnvironmentVariable);

    internal static string ResolveDefaultDataDirectory(Func<string, string?> getEnvironmentVariable)
    {
        ArgumentNullException.ThrowIfNull(getEnvironmentVariable);

        string? explicitDataDir = getEnvironmentVariable("CARBONVPN_DATA_DIR");
        if (!string.IsNullOrWhiteSpace(explicitDataDir))
        {
            // The working directory varies between Explorer, a shortcut,
            // Task Scheduler and a de-elevated update. Never create a new
            // profile store relative to whichever one launched us.
            return AbsoluteDataPath(explicitDataDir.Trim(), "CARBONVPN_DATA_DIR");
        }

        string? envLocalAppData = getEnvironmentVariable("LOCALAPPDATA");
        string localAppData = !string.IsNullOrWhiteSpace(envLocalAppData)
            ? envLocalAppData.Trim()
            : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(AbsoluteDataPath(localAppData, "LOCALAPPDATA"), "CarbonVPN");

        static string AbsoluteDataPath(string value, string variable)
        {
            if (!Path.IsPathFullyQualified(value))
                throw new InvalidDataException(AppLocalization.F("config.absoluteDataPath", variable));
            return Path.GetFullPath(value);
        }
    }

    public string BaseDataDir => _dataDir;
    public string ConfigPath => _configPath;
    public string SubscriptionDataPath => _subscriptionDataPath;
    private string BackupPath => _configPath + ".bak";
    private string DigestPath => _configPath + ".sha256";

    private bool HasProfileFiles()
    {
        string directory = Path.Combine(_dataDir, "profiles");
        // An interrupted staging write is not a profile index. Never remove
        // unknown files or ignore a nonempty primary or its recovery copy.
        return Directory.Exists(directory) && new DirectoryInfo(directory).EnumerateFiles("*.dat*")
            .Any(f => f.Length > 0 && (f.Name.EndsWith(".dat", StringComparison.OrdinalIgnoreCase) ||
                f.Name.EndsWith(".dat.bak", StringComparison.OrdinalIgnoreCase)));
    }

    private static string Digest(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    public AppConfig Load() => Load(saveMigrations: true);

    // Keep the last compatible index intact until an updated client is accepted.
    // Repairs and migrations run on the next save or ordinary launch.
    internal AppConfig Load(bool saveMigrations)
    {
        lock (_gate)
        {
            using var lease = DataFileLock.Acquire(_configPath);
            AppConfig config;
            bool existed = File.Exists(_configPath) || File.Exists(BackupPath) || File.Exists(DigestPath);
            bool repair = false;
            bool hasLegacySubscriptionField = false;
            bool hasLegacyApiSecretField = false;
            bool hasRegionalDnsPresetField = false;

            AppConfig ReadConfig(bool backup)
            {
                string json = ReadIndex(backup ? BackupPath : _configPath);
                string? recorded = ReadDigest();
                bool matches = recorded == Digest(Encoding.UTF8.GetBytes(json));
                // Older clients have no digest. A newer backup must match the committed generation,
                // even if the old payload files could not be retired after a profile was removed.
                if (backup && recorded != null && !matches) throw new JsonException();

                using var document = JsonDocument.Parse(json, new JsonDocumentOptions { AllowDuplicateProperties = false });
                var root = document.RootElement;
                var parsed = root.Deserialize<AppConfig>(JsonOptions) ?? throw new JsonException();
                if (!JsonOptions.GetTypeInfo(typeof(AppConfig)).Properties.Any(p => root.TryGetProperty(p.Name, out _)))
                    throw new JsonException();

                if (parsed.Profiles is null)
                {
                    // Null lists occurred in the single-source format. Do not mistake a truncated
                    // multi-profile manifest for that format and overwrite the only usable index.
                    if (!matches && HasProfileFiles() && (File.Exists(BackupPath) ||
                        string.IsNullOrWhiteSpace(parsed.SubscriptionUrl) && !File.Exists(_subscriptionDataPath) &&
                        !File.Exists(Path.Combine(_dataDir, "subscription_cache.yaml"))))
                        throw new JsonException();
                    parsed.Tunnels ??= [];
                    parsed.FavoriteServers ??= [];
                }
                else if (root.GetProperty("profiles").EnumerateArray().Any(p =>
                    p.ValueKind != JsonValueKind.Object || !p.TryGetProperty("id", out _)))
                {
                    // SubscriptionProfile generates an ID for new profiles. Existing ones must supply it.
                    throw new JsonException();
                }
                Validate(parsed);
                if (!backup && !matches && parsed.Profiles != null)
                    PreserveRecoveryCandidates(parsed);
                hasLegacySubscriptionField = root.TryGetProperty("subscriptionUrl", out _);
                hasLegacyApiSecretField = root.TryGetProperty("apiSecret", out _);
                hasRegionalDnsPresetField = root.TryGetProperty("regionalDnsPreset", out _);
                if (!root.TryGetProperty("appMaintenance", out _))
                    parsed.OfferAppMaintenance = true;
                bool migrateLinks = ProviderLinks.Restore(parsed, root);
                repair = backup || !matches || migrateLinks;
                if (saveMigrations && !repair) RepairIndexBackup(Encoding.UTF8.GetBytes(json));
                return parsed;
            }

            if (existed)
            {
                try
                {
                    config = ReadConfig(backup: false);
                }
                catch (Exception ex) when (ex is JsonException or FileNotFoundException or InvalidDataException)
                {
                    try
                    {
                        config = ReadConfig(backup: true);
                    }
                    catch (Exception backupError) when (backupError is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
                    {
                        throw new InvalidDataException(AppLocalization.T("config.readFailed"));
                    }
                }
            }
            else
            {
                if (HasProfileFiles())
                    throw new InvalidDataException(AppLocalization.T("config.readFailed"));
                bool fresh = !File.Exists(_subscriptionDataPath) && !File.Exists(Path.Combine(_dataDir, "subscription_cache.yaml"));
                config = new AppConfig
                {
                    SimpleMode = fresh, InitialSetupPending = fresh,
                    AppMaintenance = fresh ? "prepare" : "manual"
                };
            }

            if (config.AppMaintenance is not ("prepare" or "check" or "boot")) config.AppMaintenance = "manual";
            string legacyPlaintextUrl = config.Profiles == null ? config.SubscriptionUrl?.Trim() ?? "" : "";

            if (!string.IsNullOrEmpty(legacyPlaintextUrl))
            {
                // One-time seamless migration: move plaintext subscriptionUrl from legacy config.json
                // into DPAPI-encrypted subscription.dat before stripping it from config.json.
                config.SubscriptionUrl = legacyPlaintextUrl;
            }
            else if (config.Profiles is null)
            {
                config.SubscriptionUrl = TryLoadEncryptedSubscriptionUrl();
            }

            bool migratedRegionalPreset = false;
            if (existed && !hasRegionalDnsPresetField && LooksLikeLegacyProfile(config))
            {
                // Seamless upgrade: preserve RU regional DNS (Yandex DNS for .ru/.рф/.su)
                // for existing pre-3.4 user profiles while new installs stay universal.
                config.RegionalDnsPreset = DnsPresetsCatalog.RussiaRegionalId;
                migratedRegionalPreset = true;
            }

            bool migratedHwidModes = false;
            if (config.Profiles is { Count: > 0 })
            {
                for (int i = 0; i < config.Profiles.Count; i++)
                {
                    SubscriptionProfile profile = config.Profiles[i];
                    if (profile.HwidMode is null)
                    {
                        // Reuse the previous HWID only for profiles that already sent it.
                        // Otherwise the provider may count an upgrade as another device.
                        string migratedMode = existed && !config.HideDeviceHwid && profile.Revision is not null
                            ? SubscriptionHwidModes.Legacy
                            : SubscriptionHwidModes.Private;
                        config.Profiles[i] = profile with { HwidMode = migratedMode };
                        migratedHwidModes = true;
                    }
                    else if (!SubscriptionHwidModes.IsValid(profile.HwidMode))
                    {
                        config.Profiles[i] = profile with { HwidMode = SubscriptionHwidModes.Private, HwidOrigin = null };
                        migratedHwidModes = true;
                    }
                }
            }

            bool changed = Normalize(config, existed, _detectSystemLanguage);
            if (saveMigrations && (repair || !existed || changed || hasLegacySubscriptionField ||
                hasLegacyApiSecretField || migratedRegionalPreset || migratedHwidModes))
            {
                SaveConfigJsonInternal(config, persistSubscription: legacyPlaintextUrl.Length > 0);
            }

            if (!saveMigrations && !File.Exists(_configPath)) throw UpdateProfileCheckpoint.Mismatch();
            config.Generation = new ConfigGeneration(Digest(File.ReadAllBytes(_configPath)));
            return config;
        }
    }

    private string? ReadDigest()
    {
        if (!File.Exists(DigestPath)) return null;
        string digest = File.ReadAllText(DigestPath).Trim();
        return digest.Length == 64 && digest.All(char.IsAsciiHexDigit) ? digest.ToLowerInvariant() : null;
    }

    private void RepairIndexBackup(byte[] verified)
    {
        try
        {
            if (File.Exists(BackupPath) && File.ReadAllBytes(BackupPath).AsSpan().SequenceEqual(verified)) return;
            // Another writer may be an older build without the cross-process lock.
            if (File.ReadAllBytes(_configPath).AsSpan().SequenceEqual(verified))
                PendingFile.Write(BackupPath, verified);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A busy backup must not make a verified primary unavailable.
        }
    }

    private static string ReadIndex(string path)
    {
        for (int attempt = 0; ; attempt++)
        {
            try { return File.ReadAllText(path, Encoding.UTF8); }
            catch (IOException ex) when ((ex.HResult & 0xffff) is 32 or 33 && attempt < 4)
            {
                Thread.Sleep(20 << attempt);
            }
        }
    }

    // A valid older client may have intentionally cleared its list. Preserve
    // references from a verified previous index, never reactivate them on load.
    private void PreserveRecoveryCandidates(AppConfig primary)
    {
        if (!File.Exists(BackupPath) || !File.Exists(DigestPath)) return;
        byte[] bytes = File.ReadAllBytes(BackupPath);
        if (Digest(bytes) != ReadDigest()) return;
        AppConfig? previous;
        try
        {
            previous = JsonSerializer.Deserialize<AppConfig>(bytes, JsonOptions);
            if (previous?.Profiles == null) return;
            Validate(previous);
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException) { return; }

        foreach (var profile in previous.Profiles)
        {
            if (profile.Revision is not { } revision ||
                primary.Profiles!.Any(p => p.Revision == revision || p.Id == profile.Id && p.Revision != null) ||
                primary.RecoveryCandidates?.Any(p => p.Id == profile.Id || p.Revision == revision) == true) continue;
            string path = Path.Combine(_dataDir, "profiles", revision + ".dat");
            if (File.Exists(path) || File.Exists(path + ".bak"))
                (primary.RecoveryCandidates ??= []).Add(new(profile.Id, revision));
        }
    }

    private int? _handoffParent;

    // Compare the saved choices, independent of temporary OS observations
    // (e.g. unavailable task scheduler). Guard itself is machine-owned.
    internal void WithCurrentIndex(AppConfig config, Action<AppConfig> action, int? handoffParent = null)
    {
        lock (_gate)
        {
            using var lease = DataFileLock.Acquire(_configPath);
            if (config.Generation == null) throw new ConfigConflictException();
            EnsureCurrent(config);
            var saved = JsonSerializer.Deserialize<AppConfig>(File.ReadAllBytes(_configPath), JsonOptions)
                ?? throw UpdateProfileCheckpoint.Mismatch();
            saved.GuardEnabled = config.GuardEnabled;
            saved.RecoveryCandidates = config.RecoveryCandidates;
            action(saved);
            _handoffParent = handoffParent;
        }
    }

    internal void EndHandoff(int parent)
    {
        lock (_gate)
            if (_handoffParent == parent) _handoffParent = null;
    }

    private void EnsureCurrent(AppConfig config)
    {
        if (_handoffParent.HasValue) throw new ConfigConflictException();
        if (config.Generation is { } generation &&
            (!File.Exists(_configPath) || Digest(File.ReadAllBytes(_configPath)) != generation.Digest))
            throw new ConfigConflictException();
    }

    // A competing UI-only edit must not cause an endless conflict on every
    // retry. Compare the exact prior file with just that field reverted.
    internal void AdoptDisplayChange(AppConfig config)
    {
        lock (_gate)
        {
            using var lease = DataFileLock.Acquire(_configPath);
            if (config.Generation is not { } generation || !File.Exists(_configPath)) return;
            var bytes = File.ReadAllBytes(_configPath);
            JsonObject? root;
            try { root = JsonNode.Parse(bytes) as JsonObject; }
            catch (JsonException) { return; }
            if (root?["simpleMode"] is not JsonValue value || !value.TryGetValue<bool>(out bool mode)) return;
            root["simpleMode"] = config.SimpleMode;
            if (Digest(JsonSerializer.SerializeToUtf8Bytes(root, JsonOptions)) != generation.Digest) return;
            config.SimpleMode = mode;
            generation.Digest = Digest(bytes);
        }
    }

    public void Save(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        lock (_gate)
        {
            using var lease = DataFileLock.Acquire(_configPath);
            EnsureCurrent(config);
            Validate(config);
            Normalize(config, fileExisted: true, _detectSystemLanguage);
            SaveConfigJsonInternal(config, persistSubscription: config.Profiles is null);
        }
    }

    /// <summary>
    /// Masks the token path in a subscription URL.
    /// </summary>
    public static string MaskUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return string.Empty;
        }

        return Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https"
            ? $"{uri.Scheme}://{uri.Authority}/••••" : "••••";
    }

    private static bool LooksLikeLegacyProfile(AppConfig config) =>
        (config.Profiles is { Count: > 0 }) ||
        !string.IsNullOrWhiteSpace(config.SubscriptionUrl) ||
        config.Tunnels.Count > 0 ||
        config.FavoriteServers.Count > 0 ||
        config.FaceitMoscowWhitelistEnabled ||
        config.CachedMeta is not null;

    private static bool Normalize(AppConfig config, bool fileExisted, Func<string> detectSystemLanguage)
    {
        bool changed = false;

        if (!fileExisted)
        {
            config.Language = AppLanguages.Normalize(detectSystemLanguage(), AppLanguages.En);
            config.ConnectionMode = ConnectionModes.Tun;
            config.MainVpnEnabled = true;
            config.MainSelectionMode = "CountryAuto";
            config.MainCountryCode = "DE";
            config.MixedPort = 28757;
            config.ApiPort = 28756;
            config.ProbePort = MihomoConfigGenerator.DefaultProbePort;
            config.StartMinimizedToTray = true;
            config.AutoPingEnabled = true;
            config.AutoUpdateSubscriptionEnabled = false;
            config.AutoUpdateSubscriptionIntervalHours = 12;
            config.FaceitMoscowWhitelistEnabled = false;
            config.FaceitMoscowServer = null;
            config.FaceitFarServer = null;
            config.GeminiCalibrationEnabled = false;
            config.GeminiCalibrationActiveNode = null;
            config.DnsPreset = DnsPresetsCatalog.AutoProfileId;
            config.CustomDnsServers = [];
            config.RegionalDnsPreset = DnsPresetsCatalog.UniversalRegionalId;
            config.DnsFakeIpEnabled = false;
            config.Ipv6Enabled = false;
            config.AllowLanEnabled = false;
            config.HideDeviceHwid = false;
            config.TlsFragmentEnabled = false;
            config.TlsFragmentPreset = AntiDpiSettings.FragmentPresetBalanced;
            config.TlsFragmentLength = AntiDpiSettings.DefaultFragmentLength;
            config.TlsFragmentInterval = AntiDpiSettings.DefaultFragmentInterval;
            config.EchEnabled = false;
            config.EchQueryServerName = string.Empty;
            config.EchConfig = string.Empty;
            config.SmuxEnabled = false;
            config.SmuxProtocol = AntiDpiSettings.SmuxProtocolH2Mux;
            config.SmuxMaxConnections = AntiDpiSettings.DefaultSmuxMaxConnections;
            config.SmuxPadding = true;
            config.SmuxOnlyTcp = false;
            changed = true;
        }

        config.SubscriptionUrl = config.SubscriptionUrl?.Trim() ?? string.Empty;

        string normalizedLanguage = AppLanguages.TryNormalize(config.Language, out string validLanguage)
            ? validLanguage
            : AppLanguages.Normalize(detectSystemLanguage(), AppLanguages.En);
        if (!string.Equals(config.Language, normalizedLanguage, StringComparison.Ordinal))
        {
            config.Language = normalizedLanguage;
            changed = true;
        }

        config.UserChains ??= [];
        if (config.UserChains.RemoveAll(c => c == null || !UserChains.ValidReferences(c)) > 0) changed = true;
        string normalizedDnsPreset = DnsSettings.NormalizePresetId(config.DnsPreset);
        if (!string.Equals(config.DnsPreset, normalizedDnsPreset, StringComparison.Ordinal))
        {
            config.DnsPreset = normalizedDnsPreset;
            changed = true;
        }

        List<string> sanitizedCustomDns = DnsSettings.SanitizeStoredCustomServers(config.CustomDnsServers);
        if (config.CustomDnsServers is null || !config.CustomDnsServers.SequenceEqual(sanitizedCustomDns, StringComparer.Ordinal))
        {
            config.CustomDnsServers = sanitizedCustomDns;
            changed = true;
        }

        string normalizedRegionalDns = PresetCatalog.Dns.NormalizeRegionalPresetId(config.RegionalDnsPreset);
        if (!string.Equals(config.RegionalDnsPreset, normalizedRegionalDns, StringComparison.Ordinal))
        {
            config.RegionalDnsPreset = normalizedRegionalDns;
            changed = true;
        }

        string normalizedConnectionMode = ConnectionModes.Normalize(config.ConnectionMode);
        if (!string.Equals(config.ConnectionMode, normalizedConnectionMode, StringComparison.Ordinal))
        {
            config.ConnectionMode = normalizedConnectionMode;
            changed = true;
        }

        string normalizedFragPreset = AntiDpiSettings.NormalizeTlsFragmentPreset(config.TlsFragmentPreset);
        if (!string.Equals(config.TlsFragmentPreset, normalizedFragPreset, StringComparison.Ordinal))
        {
            config.TlsFragmentPreset = normalizedFragPreset;
            changed = true;
        }

        string normalizedFragLen = AntiDpiSettings.TryNormalizeRange(
            config.TlsFragmentLength,
            AntiDpiSettings.MinFragmentLength,
            AntiDpiSettings.MaxFragmentLength,
            out string validFragLen,
            out _)
            ? validFragLen
            : AntiDpiSettings.DefaultFragmentLength;
        if (!string.Equals(config.TlsFragmentLength, normalizedFragLen, StringComparison.Ordinal))
        {
            config.TlsFragmentLength = normalizedFragLen;
            changed = true;
        }

        string normalizedFragInterval = AntiDpiSettings.TryNormalizeRange(
            config.TlsFragmentInterval,
            AntiDpiSettings.MinFragmentIntervalMs,
            AntiDpiSettings.MaxFragmentIntervalMs,
            out string validFragInterval,
            out _)
            ? validFragInterval
            : AntiDpiSettings.DefaultFragmentInterval;
        if (!string.Equals(config.TlsFragmentInterval, normalizedFragInterval, StringComparison.Ordinal))
        {
            config.TlsFragmentInterval = normalizedFragInterval;
            changed = true;
        }

        string normalizedEchQuery = AntiDpiSettings.TryNormalizeEchQueryServerName(
            config.EchQueryServerName,
            out string validEchQuery,
            out _)
            ? validEchQuery
            : string.Empty;
        if (!string.Equals(config.EchQueryServerName, normalizedEchQuery, StringComparison.Ordinal))
        {
            config.EchQueryServerName = normalizedEchQuery;
            changed = true;
        }

        string normalizedEchCfg = AntiDpiSettings.TryNormalizeEchConfig(
            config.EchConfig,
            out string validEchCfg,
            out _)
            ? validEchCfg
            : string.Empty;
        if (!string.Equals(config.EchConfig, normalizedEchCfg, StringComparison.Ordinal))
        {
            config.EchConfig = normalizedEchCfg;
            changed = true;
        }

        string normalizedSmuxProto = AntiDpiSettings.NormalizeSmuxProtocol(config.SmuxProtocol);
        if (!string.Equals(config.SmuxProtocol, normalizedSmuxProto, StringComparison.Ordinal))
        {
            config.SmuxProtocol = normalizedSmuxProto;
            changed = true;
        }

        int normalizedSmuxMax = AntiDpiSettings.NormalizeSmuxMaxConnections(config.SmuxMaxConnections);
        if (config.SmuxMaxConnections != normalizedSmuxMax)
        {
            config.SmuxMaxConnections = normalizedSmuxMax;
            changed = true;
        }

        if (config.NodeCompatibilityOverrides is null)
        {
            config.NodeCompatibilityOverrides = new(StringComparer.Ordinal);
            changed = true;
        }
        else if (config.NodeCompatibilityOverrides.Count > 0)
        {
            Dictionary<string, NodeCompatibilityOverride> sanitizedOverrides = new(StringComparer.Ordinal);
            bool overrideChanged = false;
            foreach ((string rawKey, NodeCompatibilityOverride? rawOv) in config.NodeCompatibilityOverrides)
            {
                string key = rawKey?.Trim() ?? string.Empty;
                if (key.Length == 0 || key.Length > 256 || rawOv is null || !rawOv.HasAnyEffect)
                {
                    overrideChanged = true;
                    continue;
                }

                string? preset = rawOv.TlsFragmentEnabled == true
                    ? AntiDpiSettings.NormalizeTlsFragmentPreset(rawOv.TlsFragmentPreset)
                    : null;
                string modeId = string.IsNullOrWhiteSpace(rawOv.ModeId) ? "custom" : rawOv.ModeId.Trim();
                if (modeId.Length > 64) modeId = modeId[..64];
                NodeCompatibilityOverride cleanOv = rawOv with
                {
                    ModeId = modeId,
                    TlsFragmentPreset = preset
                };
                if (!string.Equals(rawKey, key, StringComparison.Ordinal) || cleanOv != rawOv)
                {
                    overrideChanged = true;
                }
                sanitizedOverrides[key] = cleanOv;
            }

            if (overrideChanged)
            {
                config.NodeCompatibilityOverrides = sanitizedOverrides;
                changed = true;
            }
        }

        if (config.MixedPort <= 0)
        {
            config.MixedPort = 28757;
            changed = true;
        }

        if (config.ApiPort <= 0)
        {
            config.ApiPort = 28756;
            changed = true;
        }

        if (config.ProbePort is <= 0 or > 65535 ||
            config.ProbePort == config.ApiPort ||
            config.ProbePort == config.MixedPort)
        {
            int fallbackProbe = MihomoConfigGenerator.DefaultProbePort;
            if (fallbackProbe == config.ApiPort || fallbackProbe == config.MixedPort)
            {
                fallbackProbe = config.ApiPort + 2;
                if (fallbackProbe == config.MixedPort || fallbackProbe > 65535)
                {
                    fallbackProbe = 17892;
                }
            }

            config.ProbePort = fallbackProbe;
            changed = true;
        }

        string? normalizedGeminiNode = string.IsNullOrWhiteSpace(config.GeminiCalibrationActiveNode)
            ? null
            : config.GeminiCalibrationActiveNode.Trim();
        if (!string.Equals(config.GeminiCalibrationActiveNode, normalizedGeminiNode, StringComparison.Ordinal))
        {
            config.GeminiCalibrationActiveNode = normalizedGeminiNode;
            changed = true;
        }

        int normalizedAutoSubHours = VpnController.NormalizeAutoUpdateSubscriptionIntervalHours(
            config.AutoUpdateSubscriptionIntervalHours);
        if (config.AutoUpdateSubscriptionIntervalHours != normalizedAutoSubHours)
        {
            config.AutoUpdateSubscriptionIntervalHours = normalizedAutoSubHours;
            changed = true;
        }

        string? normalizedFaceitMoscow = MihomoConfigGenerator.NormalizeFaceitMoscowServer(config.FaceitMoscowServer);
        if (!string.Equals(config.FaceitMoscowServer, normalizedFaceitMoscow, StringComparison.Ordinal))
        {
            config.FaceitMoscowServer = normalizedFaceitMoscow;
            changed = true;
        }

        string? normalizedFaceitFar = MihomoConfigGenerator.NormalizeFaceitFarServer(config.FaceitFarServer);
        if (!string.Equals(config.FaceitFarServer, normalizedFaceitFar, StringComparison.Ordinal))
        {
            config.FaceitFarServer = normalizedFaceitFar;
            changed = true;
        }

        if (string.IsNullOrWhiteSpace(config.MainCountryCode))
        {
            config.MainCountryCode = "DE";
            changed = true;
        }

        if (string.IsNullOrWhiteSpace(config.MainSelectionMode))
        {
            config.MainSelectionMode = "CountryAuto";
            changed = true;
        }

        if (string.IsNullOrWhiteSpace(config.ApiSecret))
        {
            config.ApiSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        }

        config.Tunnels ??= [];
        foreach (var rule in config.Tunnels) changed |= rule.RestoreLegacyRule();
        config.FavoriteServers ??= [];

        if (config.Profiles is { Count: > 0 })
        {
            for (int i = 0; i < config.Profiles.Count; i++)
            {
                SubscriptionProfile profile = config.Profiles[i];
                string normalizedHwidMode = SubscriptionHwidModes.Normalize(profile.HwidMode);
                string? normalizedHwidOrigin = normalizedHwidMode == SubscriptionHwidModes.Pseudonym
                    ? HwidPrivacyStore.NormalizeOrigin(profile.HwidOrigin)
                    : null;
                if (normalizedHwidMode == SubscriptionHwidModes.Pseudonym && normalizedHwidOrigin is null)
                {
                    normalizedHwidMode = SubscriptionHwidModes.Private;
                }

                if (!string.Equals(profile.HwidMode, normalizedHwidMode, StringComparison.Ordinal) ||
                    !string.Equals(profile.HwidOrigin, normalizedHwidOrigin, StringComparison.Ordinal))
                {
                    config.Profiles[i] = profile with
                    {
                        HwidMode = normalizedHwidMode,
                        HwidOrigin = normalizedHwidOrigin
                    };
                    changed = true;
                }
            }
        }

        if (config.CachedMeta is not null && config.Profiles is null)
        {
            config.CachedMeta.HasSourceUrl = !string.IsNullOrWhiteSpace(config.SubscriptionUrl);
            string masked = MaskUrl(config.SubscriptionUrl);
            changed |= config.CachedMeta.MaskedSourceUrl != masked;
            config.CachedMeta.MaskedSourceUrl = masked;
        }

        return changed;
    }

    private static byte[]? ProtectLink(string? url)
    {
        if (string.IsNullOrWhiteSpace(url)) return null;
        var bytes = Encoding.UTF8.GetBytes(url.Trim());
        try { return ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private string TryLoadEncryptedSubscriptionUrl()
    {
        if (!File.Exists(_subscriptionDataPath))
        {
            return string.Empty;
        }

        try
        {
            byte[] protectedBytes = File.ReadAllBytes(_subscriptionDataPath);
            if (protectedBytes.Length == 0)
            {
                return string.Empty;
            }

            byte[] plainBytes = ProtectedData.Unprotect(protectedBytes, optionalEntropy: null, DataProtectionScope.CurrentUser);
            try { return Encoding.UTF8.GetString(plainBytes).Trim(); }
            finally { CryptographicOperations.ZeroMemory(plainBytes); }
        }
        catch
        {
            // Never replace an unreadable DPAPI link with a cache-only profile.
            throw new InvalidDataException(AppLocalization.T("config.dpapiSubscriptionFailed"));
        }
    }

    // Route and settings edits leave the separately encrypted subscription untouched.
    internal void SaveProfileJson(AppConfig config) => SaveProfileJson(config, CancellationToken.None);

    internal void SaveProfileJson(AppConfig config, CancellationToken ct)
    {
        lock (_gate)
        {
            using var lease = DataFileLock.Acquire(_configPath);
            ct.ThrowIfCancellationRequested();
            EnsureCurrent(config);
            SaveConfigJsonInternal(config);
        }
    }

    private static void Validate(AppConfig config)
    {
        if (config.RecoveryCandidates is { } candidates &&
            (candidates.Any(p => p == null || !Guid.TryParseExact(p.Id, "N", out _) ||
                !Guid.TryParseExact(p.Revision, "N", out _)) ||
             candidates.DistinctBy(p => p.Id, StringComparer.OrdinalIgnoreCase).Count() != candidates.Count ||
             candidates.DistinctBy(p => p.Revision, StringComparer.OrdinalIgnoreCase).Count() != candidates.Count))
            throw new InvalidDataException(AppLocalization.T("config.profilesCorrupted"));
        if (config.Profiles is { } profiles &&
            (profiles.Any(p => p == null || p.Meta == null || !Guid.TryParseExact(p.Id, "N", out _) ||
                p.Revision != null && !Guid.TryParseExact(p.Revision, "N", out _)) ||
             profiles.Select(p => p.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() != profiles.Count))
            throw new InvalidDataException(AppLocalization.T("config.profilesCorrupted"));
        static bool Invalid(List<string>? items) => items == null || items.Contains(null!);
        if (Invalid(config.FavoriteServers) || config.Tunnels == null ||
            config.Tunnels.Any(t => t == null || string.IsNullOrWhiteSpace(t.Id) || t.TargetKey == null ||
                Invalid(t.Processes) || Invalid(t.ProcessPaths) || Invalid(t.Domains) || Invalid(t.IpCidrs)) ||
            config.Tunnels.DistinctBy(t => t.Id, StringComparer.OrdinalIgnoreCase).Count() != config.Tunnels.Count)
            throw new InvalidDataException(AppLocalization.T("config.readFailed"));
        if (!GameRoutes.ValidSettings(config) || !AppSpeedLimit.ValidRules(config.SpeedLimits))
            throw new InvalidDataException(AppLocalization.T("limits.invalid"));
        if (!RecoveryPolicy.Valid(config.MainRecovery) || config.Tunnels.Any(t => !RecoveryPolicy.Valid(t.Recovery)))
            throw new InvalidDataException(AppLocalization.T("recovery.invalid"));
        if (config.ZapretPendingAction is not (null or "disable" or "remove") ||
            config.ZapretVideoProfile > 2 ||
            config.ZapretPreference != 0 && !CarbonVPN.Protection.ZapretBundle.ValidChoice(config.ZapretPreference))
            throw new InvalidDataException(AppLocalization.T("config.readFailed"));
    }

    private void SaveConfigJsonInternal(AppConfig config, bool persistSubscription = false)
    {
        Validate(config);
        Directory.CreateDirectory(_dataDir);
        var document = JsonSerializer.SerializeToNode(config, JsonOptions)!.AsObject();
        document.Remove("subscriptionUrl");
        document.Remove("apiSecret");
        ProviderLinks.Protect(config, document);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(document, JsonOptions);

        // Publish the primary last. A failed replacement rolls back the other files in reverse order.
        using var link = persistSubscription ? new PendingFile(_subscriptionDataPath, ProtectLink(config.SubscriptionUrl)) : null;
        using var backup = new PendingFile(BackupPath, bytes);
        string hash = Digest(bytes);
        using var digest = new PendingFile(DigestPath, Encoding.ASCII.GetBytes(hash));
        PendingFile.Write(_configPath, bytes);
        digest.Commit();
        backup.Commit();
        link?.Commit();
        if (config.Generation == null) config.Generation = new ConfigGeneration(hash);
        else config.Generation.Digest = hash;
    }
}

internal sealed class ConfigConflictException() : IOException(AppLocalization.T("config.changedElsewhere"));
