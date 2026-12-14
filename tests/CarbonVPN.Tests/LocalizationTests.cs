using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class LocalizationTests
{
    private static readonly Regex CSharpPlaceholderRegex = new(@"\{(\d+)(?:[^}]*)\}", RegexOptions.Compiled);
    private static readonly Regex TsPairRegex = new(@"'([^']+)'\s*:\s*\r?\n?\s*'((?:\\.|[^'\\])*)'", RegexOptions.Compiled);
    private static readonly Regex TsPlaceholderRegex = new(@"\{([a-zA-Z0-9_]+)\}", RegexOptions.Compiled);

    private const string SampleSeedYaml = """
        proxies:
          - name: "🇩🇪 Germany Frankfurt"
            type: vless
            server: 198.51.100.10
            port: 443
            uuid: 11111111-1111-1111-1111-111111111111
            tls: true
            network: tcp
        proxy-groups:
          - name: PROXY
            type: select
            proxies:
              - "🇩🇪 Germany Frankfurt"
        rules:
          - MATCH,PROXY
        """;

    [Fact]
    public void CSharpDictionaries_HaveExactKeyAndPlaceholderParityAcrossAllLanguages()
    {
        var all = AppLocalization.AllDictionaries;
        Assert.Equal(AppLanguages.All.OrderBy(x => x), all.Keys.OrderBy(x => x));

        var ru = all[AppLanguages.Ru];
        Assert.NotEmpty(ru);

        foreach (string lang in new[] { AppLanguages.En, AppLanguages.ZhCn })
        {
            var target = all[lang];
            string[] missing = ru.Keys.Where(k => !target.ContainsKey(k)).OrderBy(k => k).ToArray();
            string[] extra = target.Keys.Where(k => !ru.ContainsKey(k)).OrderBy(k => k).ToArray();

            Assert.True(missing.Length == 0, $"Language '{lang}' is missing C# keys: {string.Join(", ", missing.Take(10))}");
            Assert.True(extra.Length == 0, $"Language '{lang}' has extra C# keys: {string.Join(", ", extra.Take(10))}");

            foreach (var (key, ruValue) in ru)
            {
                string targetValue = target[key];
                Assert.False(string.IsNullOrWhiteSpace(ruValue), $"Empty ru value for '{key}'");
                Assert.False(string.IsNullOrWhiteSpace(targetValue), $"Empty '{lang}' value for '{key}'");

                string[] ruSlots = ExtractCSharpPlaceholderIndices(ruValue);
                string[] targetSlots = ExtractCSharpPlaceholderIndices(targetValue);
                Assert.Equal(ruSlots, targetSlots);
            }
        }

        Assert.Equal("Германия", AppLocalization.CountryName("DE", null, AppLanguages.Ru));
        Assert.Equal("Germany", AppLocalization.CountryName("DE", null, AppLanguages.En));
        Assert.Equal("德国", AppLocalization.CountryName("DE", null, AppLanguages.ZhCn));
    }

    [Fact]
    public void ReactUiLocales_HaveExactKeyAndPlaceholderParityAcrossAllLanguages()
    {
        string localesDir = ResolveUiLocalesDir();
        Assert.True(Directory.Exists(localesDir), $"Expected UI locales directory at '{localesDir}'.");

        var parsed = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        foreach (string lang in AppLanguages.All)
        {
            string filePath = Path.Combine(localesDir, $"{lang}.ts");
            Assert.True(File.Exists(filePath), $"Missing UI locale file: {filePath}");

            string content = File.ReadAllText(filePath, Encoding.UTF8);
            var map = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (Match match in TsPairRegex.Matches(content))
            {
                string key = match.Groups[1].Value;
                string value = match.Groups[2].Value
                    .Replace("\\'", "'", StringComparison.Ordinal)
                    .Replace("\\n", "\n", StringComparison.Ordinal)
                    .Replace("\\\\", "\\", StringComparison.Ordinal);

                Assert.True(map.TryAdd(key, value), $"Duplicate UI key '{key}' in {lang}.ts");
                Assert.False(string.IsNullOrWhiteSpace(value), $"Empty UI value for '{key}' in {lang}.ts");
            }

            Assert.NotEmpty(map);
            parsed[lang] = map;
        }

        var ru = parsed[AppLanguages.Ru];
        foreach (string lang in new[] { AppLanguages.En, AppLanguages.ZhCn })
        {
            var target = parsed[lang];
            string[] missing = ru.Keys.Where(k => !target.ContainsKey(k)).OrderBy(k => k).ToArray();
            string[] extra = target.Keys.Where(k => !ru.ContainsKey(k)).OrderBy(k => k).ToArray();

            Assert.True(missing.Length == 0, $"UI locale '{lang}.ts' is missing keys: {string.Join(", ", missing.Take(10))}");
            Assert.True(extra.Length == 0, $"UI locale '{lang}.ts' has extra keys: {string.Join(", ", extra.Take(10))}");

            foreach (var (key, ruValue) in ru)
            {
                string[] ruParams = ExtractTsPlaceholders(ruValue);
                string[] targetParams = ExtractTsPlaceholders(target[key]);
                Assert.Equal(ruParams, targetParams);
            }
        }
    }

    [Theory]
    [InlineData("ru-RU", AppLanguages.Ru)]
    [InlineData("ru-UA", AppLanguages.Ru)]
    [InlineData("ru", AppLanguages.Ru)]
    [InlineData("zh-CN", AppLanguages.ZhCn)]
    [InlineData("zh-Hans", AppLanguages.ZhCn)]
    [InlineData("zh-SG", AppLanguages.ZhCn)]
    [InlineData("zh-TW", AppLanguages.ZhCn)]
    [InlineData("en-US", AppLanguages.En)]
    [InlineData("en-GB", AppLanguages.En)]
    [InlineData("de-DE", AppLanguages.En)]
    [InlineData("fr-FR", AppLanguages.En)]
    [InlineData("ja-JP", AppLanguages.En)]
    public void DetectSystemLanguage_MapsWindowsUiCulturesCorrectly(string cultureName, string expected)
    {
        CultureInfo culture = CultureInfo.GetCultureInfo(cultureName);
        Assert.Equal(expected, AppLanguages.DetectSystemLanguage(culture, CultureInfo.InvariantCulture));
    }

    [Fact]
    public void DetectSystemLanguage_FallsBackToInstalledCultureAndEnglish()
    {
        Assert.Equal(
            AppLanguages.ZhCn,
            AppLanguages.DetectSystemLanguage(CultureInfo.InvariantCulture, CultureInfo.GetCultureInfo("zh-CN")));
        Assert.Equal(
            AppLanguages.En,
            AppLanguages.DetectSystemLanguage(CultureInfo.InvariantCulture, CultureInfo.InvariantCulture));
        Assert.Throws<ArgumentException>(() => AppLanguages.NormalizeStrict("fr-FR"));
    }

    [Fact]
    public void ConfigStore_AutoDetectsOnFirstLaunch_AndPersistsManualSelection()
    {
        string tempDir = CreateTempDir("config-lang");
        try
        {
            var firstStore = new ConfigStore(tempDir, detectSystemLanguage: () => AppLanguages.ZhCn);
            AppConfig first = firstStore.Load();
            Assert.Equal(AppLanguages.ZhCn, first.Language);

            // Subsequent launch on a Russian OS keeps the saved language.
            var secondStore = new ConfigStore(tempDir, detectSystemLanguage: () => AppLanguages.Ru);
            AppConfig second = secondStore.Load();
            Assert.Equal(AppLanguages.ZhCn, second.Language);

            // Manual change persists cleanly across reloads.
            second.Language = AppLanguages.En;
            secondStore.Save(second);
            Assert.Equal(AppLanguages.En, secondStore.Load().Language);

            // Legacy / unsupported language field re-detects and normalizes cleanly.
            File.WriteAllText(
                firstStore.ConfigPath,
                """{"language":"de-DE","mainVpnEnabled":true,"mainSelectionMode":"CountryAuto","mainCountryCode":"DE"}""",
                Encoding.UTF8);
            var fallbackStore = new ConfigStore(tempDir, detectSystemLanguage: () => AppLanguages.Ru);
            Assert.Equal(AppLanguages.Ru, fallbackStore.Load().Language);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task SettingsBackup_RoundTripsLanguage_SupportsUndo_AndAcceptsLegacyBackups()
    {
        using IDisposable isolatedLanguage = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("backup-lang");
        string backupFile = Path.Combine(tempDir, "settings.carbonbackup");
        try
        {
            Assert.True(AppLocalization.IsDefaultSubscriptionSlotName("Подписка 1", 1));
            Assert.True(AppLocalization.IsDefaultSubscriptionSlotName("Subscription 1", 1));
            Assert.True(AppLocalization.IsDefaultSubscriptionSlotName("订阅 1", 1));
            Assert.False(AppLocalization.IsDefaultSubscriptionSlotName("My Provider", 1));

            using var controller = new VpnController(tempDir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            await controller.SetLanguageAsync(AppLanguages.ZhCn);

            await controller.ExportBackupAsync(backupFile);
            string exportedJson = File.ReadAllText(backupFile, Encoding.UTF8);
            Assert.Contains("\"language\": \"zh-CN\"", exportedJson, StringComparison.Ordinal);

            // Encrypted WebDAV cloud backup envelope must also preserve Language verbatim.
            byte[] encryptedCloud = CloudBackupCrypto.Encrypt(
                Encoding.UTF8.GetBytes(exportedJson),
                "cloud-pass-2026",
                CloudBackupCrypto.MinIterations);
            byte[] decryptedCloud = CloudBackupCrypto.Decrypt(encryptedCloud, "cloud-pass-2026");
            SettingsBackup cloudRoundTrip = SettingsBackup.ReadBytes(decryptedCloud);
            Assert.Equal(AppLanguages.ZhCn, cloudRoundTrip.Language);

            // Switch to English, inspect the backup, restore it, then undo back to English.
            await controller.SetLanguageAsync(AppLanguages.En);
            Assert.Equal(AppLanguages.En, controller.Language);

            var (backup, summary) = controller.InspectBackup(backupFile);
            Assert.Equal(AppLanguages.ZhCn, summary.Language);

            AppStateSnapshot restored = await controller.RestoreBackupAsync(backup);
            Assert.Equal(AppLanguages.ZhCn, restored.Language);
            Assert.Equal(AppLanguages.ZhCn, controller.Language);

            Assert.True(controller.CanUndoRestore);
            var (undoBackup, undoSummary) = controller.InspectBackup(null);
            Assert.Equal(AppLanguages.En, undoSummary.Language);
            Assert.True(undoSummary.Undo);

            AppStateSnapshot undone = await controller.RestoreBackupAsync(undoBackup);
            Assert.Equal(AppLanguages.En, undone.Language);

            // Legacy pre-5.5 backup without "language" field must still restore cleanly and preserve current language.
            using var doc = JsonDocument.Parse(exportedJson);
            var legacyMap = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (JsonProperty prop in doc.RootElement.EnumerateObject())
            {
                if (!string.Equals(prop.Name, "language", StringComparison.OrdinalIgnoreCase))
                {
                    legacyMap[prop.Name] = prop.Value.Clone();
                }
            }

            string legacyFile = Path.Combine(tempDir, "legacy.carbonbackup");
            File.WriteAllText(legacyFile, JsonSerializer.Serialize(legacyMap), Encoding.UTF8);
            var (legacyBackup, legacySummary) = controller.InspectBackup(legacyFile);
            Assert.Null(legacySummary.Language);

            AppStateSnapshot afterLegacy = await controller.RestoreBackupAsync(legacyBackup);
            Assert.Equal(AppLanguages.En, afterLegacy.Language);

            // Invalid language in backup must be rejected.
            legacyMap["language"] = JsonDocument.Parse("\"fr-FR\"").RootElement.Clone();
            string invalidFile = Path.Combine(tempDir, "invalid-lang.carbonbackup");
            File.WriteAllText(invalidFile, JsonSerializer.Serialize(legacyMap), Encoding.UTF8);
            Assert.Throws<InvalidDataException>(() => controller.InspectBackup(invalidFile));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task VpnController_SetLanguageAsync_UpdatesImmediatelyWithoutRestartingRunningCore()
    {
        string mihomoExe = TestPaths.ResolveMihomoExe();
        Assert.True(File.Exists(mihomoExe), $"Expected mihomo.exe at '{mihomoExe}'.");

        using IDisposable isolatedLanguage = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("live-lang-switch");
        string seedYaml = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedYaml, SampleSeedYaml, Encoding.UTF8);

        var store = new ConfigStore(tempDir, detectSystemLanguage: () => AppLanguages.Ru);
        AppConfig cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.AutoPingEnabled = false;
        cfg.MainVpnEnabled = true;
        cfg.MainSelectionMode = "CountryAuto";
        cfg.MainCountryCode = "DE";
        cfg.Language = AppLanguages.Ru;
        store.Save(cfg);

        using var controller = new VpnController(tempDir, TestPaths.ResolveRuntimeDir(), seedYaml)
        {
            IsSelfTestMode = true
        };

        int stateEvents = 0;
        controller.StateChanged += _ => Interlocked.Increment(ref stateEvents);

        try
        {
            await controller.InitializeAsync();
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            int? initialPid = controller.CoreProcessId;
            Assert.NotNull(initialPid);
            Assert.True(initialPid > 0);

            // Switch to tunnels-only so ActiveMainNode is a localized status string ("Напрямую (без VPN)").
            AppStateSnapshot tunnelsOnly = await controller.ToggleMainVpnAsync(false);
            Assert.Equal(AppLocalization.T("routing.target.direct", AppLanguages.Ru), tunnelsOnly.ActiveMainNode);
            Assert.Equal(initialPid, controller.CoreProcessId);

            int beforeEvents = Volatile.Read(ref stateEvents);

            // Switch RU -> EN while core is running: PID must stay identical and text updates immediately.
            AppStateSnapshot enSnap = await controller.SetLanguageAsync(AppLanguages.En);
            Assert.True(enSnap.CoreRunning);
            Assert.Equal(initialPid, controller.CoreProcessId);
            Assert.Equal(AppLanguages.En, enSnap.Language);
            Assert.Equal(AppLocalization.T("routing.target.direct", AppLanguages.En), enSnap.ActiveMainNode);
            Assert.Equal(AppLanguages.En, store.Load().Language);
            Assert.True(Volatile.Read(ref stateEvents) > beforeEvents);

            // Switch EN -> ZH-CN while core is running: PID must still stay identical.
            AppStateSnapshot zhSnap = await controller.SetLanguageAsync(AppLanguages.ZhCn);
            Assert.True(zhSnap.CoreRunning);
            Assert.Equal(initialPid, controller.CoreProcessId);
            Assert.Equal(AppLanguages.ZhCn, zhSnap.Language);
            Assert.Equal(AppLocalization.T("routing.target.direct", AppLanguages.ZhCn), zhSnap.ActiveMainNode);
            Assert.Equal(AppLanguages.ZhCn, store.Load().Language);

            // Switch ZH-CN -> RU while core is running.
            AppStateSnapshot ruSnap = await controller.SetLanguageAsync(AppLanguages.Ru);
            Assert.True(ruSnap.CoreRunning);
            Assert.Equal(initialPid, controller.CoreProcessId);
            Assert.Equal(AppLanguages.Ru, ruSnap.Language);
            Assert.Equal(AppLocalization.T("routing.target.direct", AppLanguages.Ru), ruSnap.ActiveMainNode);
        }
        finally
        {
            await controller.StopCoreAsync();
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public void CoreYamlValidator_AndScopedLocalization_FormatErrorsInRequestedLanguage()
    {
        using (AppLocalization.PushScope(AppLanguages.Ru))
        {
            Assert.False(CoreYamlValidator.Validate(string.Empty, 9090, "secret", out string? errEmptyRu));
            Assert.Equal(AppLocalization.T("core.yaml.empty", AppLanguages.Ru), errEmptyRu);
            Assert.False(CoreYamlValidator.Validate("allow-lan: false", 9090, "short", out string? errSecretRu));
            Assert.Equal(AppLocalization.T("core.yaml.invalidApiSecret", AppLanguages.Ru), errSecretRu);
        }

        using (AppLocalization.PushScope(AppLanguages.En))
        {
            Assert.False(CoreYamlValidator.Validate(string.Empty, 9090, "secret", out string? errEn));
            Assert.Equal(AppLocalization.T("core.yaml.empty", AppLanguages.En), errEn);
            Assert.False(CoreYamlValidator.Validate("allow-lan: false", 9090, "short", out string? errSecretEn));
            Assert.Equal(AppLocalization.T("core.yaml.invalidApiSecret", AppLanguages.En), errSecretEn);
        }

        using (AppLocalization.PushScope(AppLanguages.ZhCn))
        {
            Assert.False(CoreYamlValidator.Validate(string.Empty, 9090, "secret", out string? errZh));
            Assert.Equal(AppLocalization.T("core.yaml.empty", AppLanguages.ZhCn), errZh);
            Assert.False(CoreYamlValidator.Validate("allow-lan: false", 9090, "short", out string? errSecretZh));
            Assert.Equal(AppLocalization.T("core.yaml.invalidApiSecret", AppLanguages.ZhCn), errSecretZh);
        }
    }

    private static string[] ExtractCSharpPlaceholderIndices(string value) =>
        CSharpPlaceholderRegex.Matches(value)
            .Select(m => m.Groups[1].Value)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

    private static string[] ExtractTsPlaceholders(string value) =>
        TsPlaceholderRegex.Matches(value)
            .Select(m => m.Groups[1].Value)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToArray();

    private static string ResolveUiLocalesDir()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, "ui", "src", "i18n", "locales");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate ui/src/i18n/locales from test output directory.");
    }

    private static string CreateTempDir(string prefix)
    {
        string path = Path.Combine(Path.GetTempPath(), $"CarbonVPN_I18n_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupDir(string path)
    {
        if (!Directory.Exists(path)) return;
        for (int i = 0; i < 6; i++)
        {
            try
            {
                Directory.Delete(path, recursive: true);
                return;
            }
            catch
            {
                Thread.Sleep(150);
            }
        }
    }
}
