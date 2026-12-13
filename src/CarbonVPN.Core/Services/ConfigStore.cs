using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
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
    private readonly object _gate = new();

    public ConfigStore(string? baseDataDir = null)
    {
        _dataDir = string.IsNullOrWhiteSpace(baseDataDir)
            ? ResolveDefaultDataDirectory()
            : baseDataDir;
        _configPath = Path.Combine(_dataDir, "config.json");
        _subscriptionDataPath = Path.Combine(_dataDir, "subscription.dat");
    }

    public static string ResolveDefaultDataDirectory()
    {
        string? explicitDataDir = Environment.GetEnvironmentVariable("CARBONVPN_DATA_DIR");
        if (!string.IsNullOrWhiteSpace(explicitDataDir))
        {
            return explicitDataDir.Trim();
        }

        string? envLocalAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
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

            if (existed)
            {
                try
                {
                    string json = File.ReadAllText(_configPath, Encoding.UTF8);
                    config = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions) ?? throw new JsonException();
                    hasLegacySubscriptionField = ContainsSubscriptionUrlProperty(json);
                }
                catch (JsonException)
                {
                    throw new InvalidDataException("Не удалось прочитать config.json. Исходные параметры и подписки сохранены.");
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
                throw new InvalidDataException("Список подписок повреждён. Исходные файлы сохранены.");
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

            bool changed = Normalize(config, existed);
            if (!existed || changed || migratedLegacyUrl || hasLegacySubscriptionField)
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
            Normalize(config, fileExisted: true);
            if (config.Profiles is null) PersistSubscriptionUrl(config.SubscriptionUrl);
            SaveConfigJsonInternal(config);
        }
    }

    /// <summary>
    /// Masks subscription URL token path so secrets are never leaked to UI or logs.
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

    private static bool ContainsSubscriptionUrlProperty(string json)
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
                if (string.Equals(prop.Name, "subscriptionUrl", StringComparison.OrdinalIgnoreCase))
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

    private static bool Normalize(AppConfig config, bool fileExisted)
    {
        bool changed = false;

        if (!fileExisted)
        {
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
            changed = true;
        }

        config.SubscriptionUrl = config.SubscriptionUrl?.Trim() ?? string.Empty;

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
            config.ApiSecret = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            changed = true;
        }

        config.Tunnels ??= [];
        config.FavoriteServers ??= [];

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
            throw new InvalidDataException("Windows не смогла открыть подписку. Проверьте учётную запись. Исходные файлы сохранены.");
        }
    }

    private void SaveConfigJsonInternal(AppConfig config)
    {
        Directory.CreateDirectory(_dataDir);
        JsonObject jsonObject = JsonSerializer.SerializeToNode(config, JsonOptions)?.AsObject()
            ?? new JsonObject();
        jsonObject.Remove("subscriptionUrl");

        string json = JsonSerializer.Serialize(jsonObject, JsonOptions);
        string tempPath = Path.Combine(_dataDir, $"config.json.tmp.{Guid.NewGuid():N}");
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _configPath, overwrite: true);
    }
}
