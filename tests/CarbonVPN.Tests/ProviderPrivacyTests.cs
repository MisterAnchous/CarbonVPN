using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public class ProviderPrivacyTests
{
    private const string Marker = "synthetic-personal-marker";
    private const string Cabinet = "https://panel.example.org/account/" + Marker;
    private const string Support = "tg://resolve?domain=help&start=" + Marker;

    [Fact]
    public void PersonalLinksStayLocalThroughMigrationSaveAndRecovery()
    {
        var dir = Directory.CreateTempSubdirectory("links-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            File.WriteAllText(store.ConfigPath, $$"""
              { "profiles":[{"id":"{{Guid.NewGuid():N}}","meta":{"providerWebPageUrl":"{{Cabinet}}","supportUrl":"{{Support}}"} }],
                "cachedMeta":{"providerWebPageUrl":"{{Cabinet}}"} }
              """.TrimEnd());
            var config = store.Load();
            void VerifyIndex()
            {
                foreach (string file in new[] { store.ConfigPath, store.ConfigPath + ".bak" })
                    Assert.DoesNotContain(Marker, File.ReadAllText(file));
            }
            VerifyIndex();
            var copy = SubscriptionCoordinator.CopyConfig(config);
            store.Save(copy);
            VerifyIndex();
            File.WriteAllText(store.ConfigPath, "{");
            var restored = store.Load();
            var profile = Assert.Single(restored.Profiles!);
            Assert.Equal(Cabinet, profile.Meta.ProviderWebPageUrl);
            Assert.Equal(Support, profile.Meta.SupportUrl);
            Assert.Equal(Cabinet, restored.CachedMeta!.ProviderWebPageUrl);
            Assert.DoesNotContain(Marker, JsonSerializer.Serialize(profile.Meta));
            VerifyIndex();
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task RepeatedPrivateLinksInTitleAndAnnouncementsStayOutOfPublicMetadata()
    {
        using LocalHttpServer panel = new((_, _) => (200, "OK",
            new() { ["Profile-Title"] = "Example " + Cabinet, ["Announce"] = "Help " + Support + " now",
                ["Profile-Web-Page-Url"] = Cabinet, ["Support-Url"] = Support },
            "vless://11111111-1111-1111-1111-111111111111@example.com:443#test"u8.ToArray()));
        var (_, _, result) = await SubscriptionService.DownloadDetailedAsync(panel.Origin, null, null,
            null, null, null, CancellationToken.None);
        Assert.DoesNotContain(Marker, JsonSerializer.Serialize(result.Meta));
        Assert.StartsWith("Example ", result.Meta.Title);
        Assert.StartsWith("Help ", result.Meta.AnnounceText);
        Assert.EndsWith(" now", result.Meta.AnnounceText);
        Assert.Equal(Cabinet, result.Meta.ProviderWebPageUrl);
        Assert.Equal(Support, result.Meta.SupportUrl);
    }

    [Theory]
    [InlineData("carbonvpn://install-config?url=https%3A%2F%2Fpanel.example.org%2F")]
    [InlineData("clash+meta://install-config?token=")]
    [InlineData("provider-support://app/renew/")]
    public void PrivateAppLinksAreNotDisplayText(string prefix)
    {
        string announcement = "Help " + prefix + Marker + " here";
        var meta = new SubscriptionMeta { Title = announcement, AnnounceText = announcement };
        Assert.DoesNotContain(Marker, JsonSerializer.Serialize(meta));
        Assert.Equal("Help … here", meta.Title);
        Assert.Equal(meta.Title, meta.AnnounceText);
    }

    [Fact]
    public void UpgradeRemovesLinksFromExistingAnnouncementsAndTheirRecoveryCopy()
    {
        var dir = Directory.CreateTempSubdirectory("announcements-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            File.WriteAllText(store.ConfigPath, $$"""
              { "profiles":[{"id":"{{Guid.NewGuid():N}}","meta":{"title":"Panel","announceText":"News {{Cabinet}}"} }],
                "cachedMeta":{"title":"Support {{Support}}"} }
              """);
            var config = store.Load();
            Assert.Equal("Panel", Assert.Single(config.Profiles!).Meta.Title);
            Assert.DoesNotContain(Marker, JsonSerializer.Serialize(config));
            foreach (string file in new[] { store.ConfigPath, store.ConfigPath + ".bak" })
                Assert.DoesNotContain(Marker, File.ReadAllText(file));
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData("")]
    [InlineData("expire=0")]
    [InlineData("expire=9223372036854775807")]
    public async Task MissingOrInvalidExpiryIsUnknownAfterRefresh(string header)
    {
        using LocalHttpServer panel = new((_, _) => (200, "OK",
            new() { ["Subscription-Userinfo"] = "total=123;" + header },
            "vless://11111111-1111-1111-1111-111111111111@example.com:443#test"u8.ToArray()));
        var old = new SubscriptionMeta { ExpireUnix = 1812123253, UpdatedAt = DateTimeOffset.UtcNow.AddDays(-2),
            UploadBytes = 183, DownloadBytes = 345, DeviceLimit = 3, ActiveDevices = 2,
            AnnounceText = "old", ProviderWebPageUrl = Cabinet, SupportUrl = Support, RefillUnix = 1812123253 };
        var (_, _, result) = await SubscriptionService.DownloadDetailedAsync(panel.Origin, null, old,
            null, null, null, CancellationToken.None);
        Assert.Equal(0, result.Meta.ExpireUnix);
        Assert.Equal(123, result.Meta.TotalBytes);
        Assert.Equal(0, result.Meta.UploadBytes);
        Assert.Equal(0, result.Meta.DownloadBytes);
        Assert.Null(result.Meta.DeviceLimit);
        Assert.Null(result.Meta.ActiveDevices);
        Assert.Null(result.Meta.ProviderWebPageUrl);
        Assert.Null(result.Meta.SupportUrl);
        Assert.Null(result.Meta.RefillUnix);
        Assert.Empty(result.Meta.AnnounceText);
        Assert.True(result.Meta.UpdatedAt > old.UpdatedAt);
        Assert.Equal(1812123253, old.ExpireUnix);
    }

    [Theory]
    [InlineData("tg://proxy?server=example.invalid")]
    [InlineData("tg://socks?server=example.invalid")]
    [InlineData("tg://login?token=bogus")]
    [InlineData("tg://resolve?domain=support&start=ok&proxy=other")]
    [InlineData("tg://resolve?domain=first&domain=second")]
    [InlineData("http://billing.example.invalid/")]
    [InlineData("https://169.254.1.1/")]
    [InlineData("https://192.168.10.1/")]
    [InlineData("https://[fc00::1]/")]
    [InlineData("https://[::]/")]
    [InlineData("https://0.0.0.0/")]
    [InlineData("https://example.invalid/%0Adata")]
    public void OnlyPublicHttpsAndSpecificTelegramSupportContactsCanBeOpened(string url)
    {
        Assert.Null(SubscriptionService.SanitizeExternalUrl(url, allowTelegram: true));
    }

    [Fact]
    public void SubscriptionTokensCannotBeReusedInProviderDestinations()
    {
        foreach (var url in new[] { Cabinet.ToUpperInvariant() + "/web", "https://other.invalid/?token=" + Marker,
            "https://other.invalid/?url=" + Uri.EscapeDataString(Uri.EscapeDataString(Cabinet)) })
        {
            var meta = new SubscriptionMeta { ProviderWebPageUrl = url, SupportUrl = url };
            foreach (var feed in new[] { Cabinet, "https://example.invalid/sub?key=" + Marker })
            {
                var view = ProviderLinks.ForView(meta, feed);
                Assert.Null(view.ProviderOrigin);
                Assert.Null(view.SupportOrigin);
            }
        }
    }

    [Fact]
    public void RepeatedFeedAndNestedLinksNeverOfferAnAccountPage()
    {
        var meta = new SubscriptionMeta { ProviderWebPageUrl = Cabinet + "#renew", SupportUrl = Support };
        var visible = ProviderLinks.ForView(meta, Cabinet);
        Assert.Null(visible.ProviderOrigin);
        Assert.Null(visible.SupportOrigin); // same secret in the start argument
        meta.SupportUrl = "tg://resolve?domain=real_help&start=support";
        Assert.Equal("Telegram (@real_help)", ProviderLinks.ForView(meta, Cabinet).SupportOrigin);
        meta.ProviderWebPageUrl = "https://example.net/?redirect=" + Uri.EscapeDataString(Cabinet);
        Assert.Null(ProviderLinks.ForView(meta, Cabinet).ProviderOrigin);
        meta.ProviderWebPageUrl = "https://pay.example.org:8443/token";
        Assert.Equal("https://pay.example.org:8443", ProviderLinks.ForView(meta, Cabinet).ProviderOrigin);
        meta.ProviderWebPageUrl = Support;
        Assert.Null(ProviderLinks.ForView(meta, Cabinet).ProviderOrigin);
    }
}
