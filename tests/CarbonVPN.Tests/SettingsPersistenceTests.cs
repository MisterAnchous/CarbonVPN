using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class SettingsPersistenceTests
{
    [Theory]
    [InlineData("favorites")]
    [InlineData("language")]
    [InlineData("autoPing")]
    [InlineData("hideHwid")]
    [InlineData("lte")]
    [InlineData("server")]
    [InlineData("mainVpn")]
    [InlineData("mode")]
    public async Task LockedProfileKeepsLastSavedSettingsAndAllowsRetry(string setting)
    {
        using var locale = AppLocalization.BeginIsolatedDefaultScope("en");
        var root = Directory.CreateTempSubdirectory("carbon-settings-");
        try
        {
            var store = new ConfigStore(root.FullName, () => "en");
            var config = store.Load();
            config.HideDeviceHwid = true;
            store.Save(config);

            using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true,
                ProbeAdaptersAsync = (_, _) => Task.FromResult(new List<AdapterCandidate>())
            };
            await app.InitializeAsync();
            var before = app.GetSnapshot();
            Task<AppStateSnapshot> Change() => setting switch
            {
                "favorites" => app.SetFavoriteServersAsync(["cvpn-synthetic"]),
                "language" => app.SetLanguageAsync("ru"),
                "autoPing" => app.SetAutoPingEnabledAsync(!before.AutoPingEnabled),
                "hideHwid" => app.SetHideDeviceHwidAsync(false),
                "lte" => app.ToggleHotspotLteAsync(true, "test-adapter"),
                "server" => app.SelectMainCountryAsync("FR", "cvpn-synthetic"),
                "mainVpn" => app.ToggleMainVpnAsync(!before.MainVpnEnabled),
                "mode" => app.SetConnectionModeAsync(ConnectionModes.SystemProxy),
                _ => throw new ArgumentOutOfRangeException(nameof(setting))
            };

            var original = File.ReadAllBytes(store.ConfigPath);
            using (File.Open(store.ConfigPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var error = await Record.ExceptionAsync(() => Change());
                Assert.True(error is IOException or UnauthorizedAccessException, error?.GetType().Name);
            }

            Assert.Equal(original, File.ReadAllBytes(store.ConfigPath));
            Assert.Empty(root.GetFiles("config.json.tmp.*"));
            AssertSettings(store.Load(), app.GetSnapshot());
            Assert.Equal(before.Language, AppLocalization.CurrentLanguage);
            var saved = await Change();
            AssertSettings(store.Load(), saved);
            Assert.NotEqual(original, File.ReadAllBytes(store.ConfigPath));
            Assert.False(saved.CoreRunning);
        }
        finally
        {
            root.Delete(true);
        }
    }

    private static void AssertSettings(AppConfig config, AppStateSnapshot state)
    {
        Assert.Equal(config.Language, state.Language);
        Assert.Equal(config.AutoPingEnabled, state.AutoPingEnabled);
        Assert.Equal(config.HideDeviceHwid, state.HideDeviceHwid);
        Assert.Equal(config.FavoriteServers, state.FavoriteServers);
        Assert.Equal(config.HotspotLteMode, state.HotspotLteMode);
        Assert.Equal(config.PreferredHotspotInterface, state.PreferredHotspotInterface);
        Assert.Equal(config.MainCountryCode, state.MainCountryCode);
        Assert.Equal(config.MainSelectionMode, state.MainSelectionMode);
        Assert.Equal(config.MainPinnedServer, state.MainPinnedServer);
        Assert.Equal(config.MainVpnEnabled, state.MainVpnEnabled);
        Assert.Equal(config.ConnectionMode, state.ConnectionMode);
    }
}
