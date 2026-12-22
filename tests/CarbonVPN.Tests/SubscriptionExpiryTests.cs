using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public class SubscriptionExpiryTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 31, 20, 59, 0, TimeSpan.Zero);

    private static CatalogEntry Entry(int days = 1, string? issue = null, bool enabled = true) =>
        new(new SubscriptionProfile
        {
            Enabled = enabled,
            Meta = new()
            {
                ExpireUnix = Now.AddDays(days).AddMinutes(2).ToUnixTimeSeconds(),
                ExpiryConfirmedAt = Now.AddDays(-1),
                AccessIssue = issue
            }
        }, new SourcePayload("https://panel.example.org/fixture", "fixture"), []);

    [Theory]
    [InlineData(-25, 1)]
    [InlineData(-1, 1)]
    [InlineData(0, 1)]
    [InlineData(1, 1)]
    [InlineData(2, 1)]
    [InlineData(3, 1)]
    [InlineData(4, 0)]
    public void UsesLocalCalendarAndLastConfirmedExpiryOnly(int days, int expected)
    {
        Assert.Equal(expected, ExpiryNotice.Collect([Entry(days)], Now, TimeZoneInfo.Utc)?.Count ?? 0);
        var zone = TimeZoneInfo.CreateCustomTimeZone("fixture", TimeSpan.FromHours(3), "test", "test");
        Assert.Null(ExpiryNotice.Collect([Entry(3)], Now, zone));
        Assert.NotNull(ExpiryNotice.Collect([Entry(3)], Now.AddMinutes(2), zone));
    }

    [Fact]
    public void GroupsOnlineAndOfflineWithoutBillingAssumptions()
    {
        var old = Entry();
        old.Profile.Meta.ExpiryConfirmedAt = null;
        var limit = Entry();
        limit.Profile.Meta.DeviceLimitReached = true;
        var entries = new[] { old, limit, Entry(enabled:false), Entry(issue:"SUBSCRIPTION_FORBIDDEN"),
            Entry(issue:"SUBSCRIPTION_NETWORK"), Entry(issue:"HWID_REJECTED"), Entry(-1) };
        var notice = ExpiryNotice.Collect(entries, Now, TimeZoneInfo.Utc);
        Assert.Equal(2, notice?.Count);
        Assert.Equal(Now.AddDays(-1).DateTime, notice?.OldestConfirmation);
    }

    [Theory]
    [InlineData("--start-on-launch --minimized", true)]
    [InlineData("--start-on-launch --after-update --parent-pid 123", true)]
    [InlineData("--after-update --parent-pid 123", false)]
    [InlineData("--start-on-launch --bypass-foreign-check", false)]
    [InlineData("--self-test --start-on-launch", false)]
    [InlineData("--minimized", false)]
    public void LogonReminderFollowsTheUpdateHandoffButNeverManualOrTestStarts(string command, bool expected)
    {
        var args = command.Split(' ');
        var options = CarbonVPN.App.App.ParseArgs(args);
        Assert.Equal(expected, CarbonVPN.App.App.IsAutomaticStart(options));
    }

    [Theory]
    [InlineData("SUBSCRIPTION_PROVIDER_ERROR")]
    [InlineData("SUBSCRIPTION_RATE_LIMIT")]
    [InlineData("SUBSCRIPTION_INCOMPLETE")]
    public void TemporaryPanelFailuresKeepTheLastConfirmedDate(string issue)
    {
        Assert.Equal(1, ExpiryNotice.Collect([Entry(issue: issue)], Now, TimeZoneInfo.Utc)?.Count);
        var withdrawn = Entry(issue: issue);
        Assert.Null(ExpiryNotice.Collect([withdrawn with { Profile = withdrawn.Profile with { AccessWithdrawn = true } }],
            Now, TimeZoneInfo.Utc));
    }

    [Fact]
    public void ScheduledRefreshSurvivesClockChangesAndHonorsServerBackoff()
    {
        var entry = Entry();
        entry = entry with { Profile = entry.Profile with { AutoUpdate = true } };
        entry.Profile.Meta.UpdatedAt = Now.AddDays(1);
        Assert.True(entry.IsDue(Now));
        entry.Profile.Meta.RetryAfter = Now.AddMinutes(2);
        Assert.False(entry.IsDue(Now));
        Assert.True(entry.IsDue(Now.AddMinutes(2)));
        entry.Profile.Meta.UpdatedAt = Now;
        Assert.False(entry.IsDue(Now.AddMinutes(3)));
    }

    [Fact]
    public void OneClaimPerBootAcrossConcurrentOpenAndRestart()
    {
        var dir = Directory.CreateTempSubdirectory("expiry-");
        try
        {
            Assert.False(ExpiryNotice.Claim(dir.FullName, 0));
            using (DataFileLock.Acquire(Path.Combine(dir.FullName, "expiry-reminder.boot")))
                Assert.False(ExpiryNotice.Claim(dir.FullName, 123));
            Assert.Single(Enumerable.Range(0, 4).AsParallel().Where(_ => ExpiryNotice.Claim(dir.FullName, 123)));
            Assert.False(ExpiryNotice.Claim(dir.FullName, 123));
            Assert.True(ExpiryNotice.Claim(dir.FullName, 456));
            Assert.False(ExpiryNotice.Claim(dir.FullName, 456));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task ConfirmedDateAndNewPreferenceSurviveRestart()
    {
        var dir = Directory.CreateTempSubdirectory("expiry-");
        using LocalHttpServer panel = new((_, _) => (200, "OK",
            new() { ["Subscription-Userinfo"] = "expire=2012123253" },
            "vless://11111111-1111-1111-1111-111111111111@example.com:443#test"u8.ToArray()));
        try
        {
            using (var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
                Assert.Equal(added.Subscription.UpdatedAt, added.Subscription.ExpiryConfirmedAt);
                Assert.True(added.ExpiryReminders);
                Assert.False((await app.SetExpiryRemindersAsync(false)).ExpiryReminders);
            }
            var restored = new ConfigStore(dir.FullName).Load();
            Assert.NotNull(Assert.Single(restored.Profiles!).Meta.ExpiryConfirmedAt);
            Assert.False(restored.ExpiryReminders);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task RepeatingOfflineRefreshSkipsIdleConfigWritesAndHonorsRetryAfterDelay()
    {
        var dir = Directory.CreateTempSubdirectory("expiry-offline-");
        bool fail = false;
        int statusCode = 200;
        Dictionary<string, string> responseHeaders = [];
        using LocalHttpServer panel = new((_, _) =>
            fail
                ? (statusCode, "Fail", responseHeaders, "<html>outage</html>"u8.ToArray())
                : (200, "OK", new(), "vless://11111111-1111-1111-1111-111111111111@example.com:443#test"u8.ToArray()));
        try
        {
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
            string profileId = Assert.Single(added.Subscriptions).Id;
            await app.ManageSubscriptionAsync(new("edit", Id: profileId, AutoUpdate: true, IntervalHours: 1));

            // First failing refresh persists SUBSCRIPTION_PROVIDER_ERROR once.
            fail = true;
            statusCode = 200;
            responseHeaders = [];
            var firstFail = await app.ManageSubscriptionAsync(new("refresh", Id: profileId));
            Assert.Equal("SUBSCRIPTION_PROVIDER_ERROR", Assert.Single(firstFail.Subscriptions).Meta.AccessIssue);

            string configPath = Path.Combine(dir.FullName, "config.json");
            DateTime firstWrite = File.GetLastWriteTimeUtc(configPath);
            await Task.Delay(50);

            // Second identical failure must NOT rewrite config.json on disk.
            await app.ManageSubscriptionAsync(new("refresh", Id: profileId));
            Assert.Equal(firstWrite, File.GetLastWriteTimeUtc(configPath));

            // 429 Retry-After: 3600 must be honored by ComputeNextAutoUpdateDelay instead of waking every 15 min.
            statusCode = 429;
            responseHeaders = new() { ["Retry-After"] = "3600" };
            var rateLimited = await app.ManageSubscriptionAsync(new("refresh", Id: profileId));
            var subMeta = Assert.Single(rateLimited.Subscriptions).Meta;
            Assert.Equal("SUBSCRIPTION_RATE_LIMIT", subMeta.AccessIssue);
            Assert.NotNull(subMeta.RetryAfter);

            // Force UpdatedAt overdue in saved state and verify delay respects the 1-hour RetryAfter.
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.AutoUpdateSubscriptionEnabled = true;
            cfg.Profiles![0].Meta.UpdatedAt = DateTimeOffset.UtcNow.AddHours(-5);
            store.Save(cfg);

            using var reloaded = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await reloaded.InitializeAsync();
            var coordinator = (SubscriptionCoordinator)typeof(VpnController)
                .GetField("_subscriptions", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                .GetValue(reloaded)!;
            coordinator.AutoUpdateCheckIntervalOverride = TimeSpan.FromMinutes(15);
            TimeSpan? delay = coordinator.ComputeNextAutoUpdateDelay(DateTimeOffset.UtcNow, first: false);
            Assert.NotNull(delay);
            Assert.True(delay.Value > TimeSpan.FromMinutes(55), $"Expected Retry-After (~60m) to dominate 15m poll, got {delay.Value}");
        }
        finally { dir.Delete(true); }
    }
}
