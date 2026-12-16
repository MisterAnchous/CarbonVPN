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
            return explicitDataDir.Trim();
        }

        string? envLocalAppData = getEnvironmentVariable("LOCALAPPDATA");
        string localAppData = !string.IsNullOrWhiteSpace(envLocalAppData)
            ? envLocalAppData.Trim()
            : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "CarbonVPN");
    }

    public string BaseDataDir => _dataDir;
    public string ConfigPath => _configPath;
    public string SubscriptionDataPath => _subscriptionDataPath;

    public AppConfig Load()
    {
        lock (_gate)
        {
            Directory.CreateDirectory(_dataDir);

            AppConfig config;
            bool existed = File.Exists(_configPath);
            bool hasLegacySubscriptionField = false;
            bool hasLegacyApiSecretField = false;
            bool hasRegionalDnsPresetField = false;

            if (existed)
            {
                try
                {
                    string json = File.ReadAllText(_configPath, Encoding.UTF8);
                    config = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions) ?? throw new JsonException();
                    hasLegacySubscriptionField = ContainsTopLevelProperty(json, "subscriptionUrl");
                    hasLegacyApiSecretField = ContainsTopLevelProperty(json, "apiSecret");
                    hasRegionalDnsPresetField = ContainsTopLevelProperty(json, "regionalDnsPreset");
                }
                catch (JsonException)
                {
                    throw new InvalidDataException(AppLocalization.T("config.readFailed"));
                }
            }
            else
            {
                config = new AppConfig();
            }

            if (config.Profiles is { } profiles &&
                (profiles.Any(p => p == null || p.Meta == null || !Guid.TryParseExact(p.Id, "N", out _) ||
                   p.Revision != null && !Guid.TryParseExact(p.Revision, "N", out _)) ||
                 profiles.Select(p => p.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count() != profiles.Count))
                throw new InvalidDataException(AppLocalization.T("config.profilesCorrupted"));
            string legacyPlaintextUrl = config.Profiles == null ? config.SubscriptionUrl?.Trim() ?? "" : "";
            bool migratedLegacyUrl = false;

            if (!string.IsNullOrEmpty(legacyPlaintextUrl))
            {
                // One-time seamless migration: move plaintext subscriptionUrl from legacy config.json
                // into DPAPI-encrypted subscription.dat before stripping it from config.json.
                SaveEncryptedSubscriptionUrl(legacyPlaintextUrl);
                config.SubscriptionUrl = legacyPlaintextUrl;
                migratedLegacyUrl = true;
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
            if (!existed || changed || migratedLegacyUrl || hasLegacySubscriptionField || hasLegacyApiSecretField || migratedRegionalPreset || migratedHwidModes)
            {
                SaveConfigJsonInternal(config);
            }

            return config;
        }
    }

    public void Save(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        lock (_gate)
        {
            Normalize(config, fileExisted: true, _detectSystemLanguage);
            if (config.Profiles is null) PersistSubscriptionUrl(config.SubscriptionUrl);
            SaveConfigJsonInternal(config);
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

        string trimmed = url.Trim();
        if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            string hostPart = $"{uri.Scheme}://{uri.Authority}";
            string path = uri.AbsolutePath.Trim('/');
            string maskedPath = string.IsNullOrEmpty(path)
                ? string.Empty
                : "/" + MaskToken(path);
            string maskedQuery = string.IsNullOrEmpty(uri.Query) ? string.Empty : "?***";
            return hostPart + maskedPath + maskedQuery;
        }

        return MaskToken(trimmed);
    }

    private static string MaskToken(string value)
    {
        if (value.Length <= 3)
        {
            return "***";
        }

        if (value.Length <= 7)
        {
            return $"{value[..2]}...{value[^1..]}";
        }

        return $"{value[..4]}...{value[^3..]}";
    }

    private static bool LooksLikeLegacyProfile(AppConfig config) =>
        (config.Profiles is { Count: > 0 }) ||
        !string.IsNullOrWhiteSpace(config.SubscriptionUrl) ||
        config.Tunnels.Count > 0 ||
        config.FavoriteServers.Count > 0 ||
        config.FaceitMoscowWhitelistEnabled ||
        config.CachedMeta is not null;

    private static bool ContainsTopLevelProperty(string json, string propertyName)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
            {
                if (string.Equals(prop.Name, propertyName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        catch
        {
            // Ignore malformed JSON; caller handles fallback.
        }

        return false;
    }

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

        if (config.SpeedLimits is not { Length: <= AppSpeedLimit.MaxRules } limits ||
            limits.Any(l => l is null || !l.IsValid || (l.Download == 0 && l.Upload == 0)) ||
            limits.DistinctBy(l => l.Process, StringComparer.OrdinalIgnoreCase).Count() != limits.Length)
            throw new InvalidDataException(AppLocalization.T("limits.invalid"));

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
            config.CachedMeta.MaskedSourceUrl = MaskUrl(config.SubscriptionUrl);
        }

        return changed;
    }

    private void PersistSubscriptionUrl(string? subscriptionUrl)
    {
        string trimmed = subscriptionUrl?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(trimmed))
        {
            if (File.Exists(_subscriptionDataPath))
            {
                File.Delete(_subscriptionDataPath);
            }

            return;
        }

        SaveEncryptedSubscriptionUrl(trimmed);
    }

    private void SaveEncryptedSubscriptionUrl(string plainUrl)
    {
        Directory.CreateDirectory(_dataDir);
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainUrl);
        byte[] protectedBytes;
        try { protectedBytes = ProtectedData.Protect(plainBytes, optionalEntropy: null, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(plainBytes); }
        string tempPath = Path.Combine(_dataDir, $"subscription.dat.tmp.{Guid.NewGuid():N}");
        File.WriteAllBytes(tempPath, protectedBytes);
        File.Move(tempPath, _subscriptionDataPath, overwrite: true);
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
    internal void SaveProfileJson(AppConfig config)
    {
        lock (_gate) SaveConfigJsonInternal(config);
    }

    private void SaveConfigJsonInternal(AppConfig config)
    {
        Directory.CreateDirectory(_dataDir);
        JsonObject jsonObject = JsonSerializer.SerializeToNode(config, JsonOptions)?.AsObject()
            ?? new JsonObject();
        jsonObject.Remove("subscriptionUrl");
        jsonObject.Remove("apiSecret");

        string json = JsonSerializer.Serialize(jsonObject, JsonOptions);
        string tempPath = Path.Combine(_dataDir, $"config.json.tmp.{Guid.NewGuid():N}");
        try
        {
            File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, _configPath, overwrite: true);
        }
        catch
        {
            try { File.Delete(tempPath); } catch (IOException) { }
            throw;
        }
    }
}
