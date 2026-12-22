using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UpdateProfileTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("CarbonVPN-обновление 目录-");
    private const string Node = "vless://11111111-2222-4333-8444-555555555555@198.51.100.11:443?security=tls&type=tcp#demo";
    private static readonly PreparedAppUpdate Update = new(AppUpdateService.GetCurrentVersion(),
        "portable", null, "", ParentPid: 12345);

    private string Marker => Path.Combine(_root.FullName, UpdateProfileCheckpoint.FileName);
    private ConfigStore Store => new(_root.FullName);
    private VpnController Create() => new(_root.FullName, TestPaths.ResolveRuntimeDir())
    {
        IsSelfTestMode = true,
        ProbeAdaptersAsync = (_, _) => Task.FromResult(new List<AdapterCandidate>())
    };

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TrayIntentBelongsOnlyToTheVerifiedHandoff(bool minimized)
    {
        var gate = new UpdateProfileCheckpoint(_root.FullName);
        var config = new AppConfig();
        gate.Capture(Update.ParentPid, Update.Version, config, [], returnToTray: minimized);
        Assert.Throws<InvalidDataException>(() => gate.Verify(Update.ParentPid + 1, Update.Version, config, []));
        Assert.Equal(minimized, gate.Verify(Update.ParentPid, Update.Version, config, []));
        Assert.False(gate.Verify(0, Update.Version, config, []));
        Assert.False(File.Exists(Marker));
    }

    private async Task CaptureAsync()
    {
        using var before = Create();
        await before.InitializeAsync();
        await before.ManageSubscriptionAsync(new("add", Source: Node));
        await before.CaptureUpdateProfilesAsync(Update);
        Assert.True(File.Exists(Marker));
    }

    [Fact]
    public async Task PriorVersionReceiptWithOnlyTheProfileDigestStillWorks()
    {
        await CaptureAsync();
        byte[] data = ProtectedData.Unprotect(File.ReadAllBytes(Marker), null, DataProtectionScope.CurrentUser);
        var receipt = JsonNode.Parse(data)!.AsObject();
        Assert.True(receipt.Remove("PolicyDigest"));
        File.WriteAllBytes(Marker, ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(receipt),
            null, DataProtectionScope.CurrentUser));
        using var after = Create();
        await after.InitializeAfterUpdateAsync(Update.ParentPid);
        Assert.Single(after.GetSnapshot().Servers);
        Assert.False(File.Exists(Marker));
    }

    [Fact]
    public async Task UnacceptedUpgradeCannotRewriteTheLastCompatibleSettings()
    {
        await CaptureAsync();
        string file = Store.ConfigPath;
        // A previous client did not write the new maintenance option.
        var doc = JsonNode.Parse(await File.ReadAllTextAsync(file))!.AsObject();
        Assert.True(doc.Remove("appMaintenance"));
        doc["futureSetting"] = "untouched";
        byte[] existing = JsonSerializer.SerializeToUtf8Bytes(doc);
        await File.WriteAllBytesAsync(file, existing);
        using var after = Create();
        await Assert.ThrowsAsync<InvalidDataException>(() => after.InitializeAfterUpdateAsync(Update.ParentPid));
        Assert.Equal(existing, await File.ReadAllBytesAsync(file));
        Assert.True(File.Exists(Marker));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UpdateRequiresTheSameServerBindingsEvenIfPayloadAndCountAreUnchanged(bool beforeCapture)
    {
        using var before = Create();
        await before.InitializeAsync();
        var profile = Assert.Single((await before.ManageSubscriptionAsync(new("add", Source: Node))).Subscriptions);
        await before.ManageSubscriptionAsync(new("replace", profile.Id,
            Source: Node.Replace("198.51.100.11", "198.51.100.12")));
        var config = Store.Load();
        var slot = Assert.Single(config.Profiles!);
        var catalog = new SubscriptionCatalog(_root.FullName);
        var current = catalog.Load(slot);
        Assert.NotEmpty(current.BackupKeys!);
        var gate = new UpdateProfileCheckpoint(_root.FullName);
        gate.Capture(Update.ParentPid, Update.Version, config, [current]);
        gate.Verify(Update.ParentPid, Update.Version, config, [current]);
        gate.Capture(Update.ParentPid, Update.Version, config, [current]);

        var lost = current with { BackupKeys = null };
        if (beforeCapture)
            Assert.Throws<InvalidDataException>(() => gate.Capture(Update.ParentPid, Update.Version, config, [lost]));
        else
            Assert.Throws<InvalidDataException>(() => gate.Verify(Update.ParentPid, Update.Version, config, [lost]));
    }

    [Fact]
    public async Task HandoffComparesSavedPolicyAndRefusesConcurrentWritesUntilCancelled()
    {
        await CaptureAsync();
        var store = Store;
        var runtime = store.Load();
        runtime.AutostartEnabled = !runtime.AutostartEnabled;
        runtime.ConnectionMode = ConnectionModes.SystemProxy;
        store.Save(runtime);
        runtime.GuardEnabled = true;
        runtime.ConnectionMode = ConnectionModes.Tun;
        runtime.AutostartEnabled = !runtime.AutostartEnabled;
        var gate = new UpdateProfileCheckpoint(_root.FullName);
        CatalogEntry[] entries = [new SubscriptionCatalog(_root.FullName).Load(runtime.Profiles!.Single())];
        store.WithCurrentIndex(runtime, saved => gate.Capture(Update.ParentPid, Update.Version, saved, entries), Update.ParentPid);
        store.EndHandoff(Update.ParentPid + 1);
        Assert.Throws<ConfigConflictException>(() => store.Save(runtime));
        var next = Store;
        var reloaded = next.Load(false);
        reloaded.GuardEnabled = true;
        next.WithCurrentIndex(reloaded, saved => gate.Verify(Update.ParentPid, Update.Version, saved, entries));
        Assert.False(File.Exists(Marker));
        store.EndHandoff(Update.ParentPid);
        store.Save(runtime);
        Assert.Equal(ConnectionModes.Tun, Store.Load().ConnectionMode);
    }

    [Fact]
    public async Task VerifiedUpdateRetainsProfileAfterPrimaryRepairAndConsumesReceipt()
    {
        await CaptureAsync();
        var profile = Assert.Single(Store.Load().Profiles!);
        string file = Path.Combine(_root.FullName, "profiles", profile.Revision + ".dat");
        File.Delete(file);
        using var after = Create();
        await after.InitializeAfterUpdateAsync(Update.ParentPid);
        Assert.Equal(profile.Id, Assert.Single(after.GetSnapshot().Subscriptions).Id);
        Assert.Single(after.GetSnapshot().Servers);
        Assert.True(File.Exists(file));
        Assert.False(File.Exists(Marker));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UpdateChecksExistingProviderIdentityOfflineBeforeAnyRefresh(bool loseBothCopies)
    {
        List<string?> requests = [];
        using LocalHttpServer panel = new((_, headers) =>
        {
            requests.Add(headers.GetValueOrDefault("x-hwid"));
            return (200, "OK", [], Encoding.UTF8.GetBytes(Node));
        });
        string id;
        using (var before = Create())
        {
            await before.InitializeAsync();
            var state = await before.ManageSubscriptionAsync(new("add", Source: panel.Origin, HwidConsent: true));
            id = Assert.Single(state.Subscriptions).Id;
            await before.CaptureUpdateProfilesAsync(Update);
        }
        Assert.NotNull(Assert.Single(requests));
        string path = Path.Combine(_root.FullName, "hwid_seed.dat");
        File.Delete(path);
        if (loseBothCopies) File.Delete(path + ".bak");
        using var after = Create();
        if (loseBothCopies)
        {
            await Assert.ThrowsAsync<InvalidDataException>(() => after.InitializeAfterUpdateAsync(Update.ParentPid));
            Assert.False(File.Exists(path));
            Assert.True(File.Exists(Marker));
            Assert.Single(requests);
            return;
        }
        await after.InitializeAfterUpdateAsync(Update.ParentPid);
        Assert.Single(requests);
        Assert.Equal(id, Assert.Single(after.GetSnapshot().Subscriptions).Id);
        Assert.Single(after.GetSnapshot().Servers);
        Assert.True(File.Exists(path));
        await after.ManageSubscriptionAsync(new("refresh", Id: id));
        Assert.Equal(2, requests.Count);
        Assert.True(requests[0] == requests[1]);
    }

    [Theory]
    [InlineData("removed")]
    [InlineData("replaced")]
    [InlineData("disabled")]
    [InlineData("unlinked")]
    [InlineData("lost")]
    [InlineData("receipt")]
    [InlineData("otherPid")]
    [InlineData("wrongVersion")]
    [InlineData("changedId")]
    [InlineData("selection")]
    [InlineData("exception")]
    [InlineData("profileUpdate")]
    [InlineData("protection")]
    [InlineData("interface")]
    [InlineData("catalog")]
    [InlineData("initial")]
    [InlineData("maintenanceOffer")]
    [InlineData("autostart")]
    [InlineData("autoRefresh")]
    [InlineData("interval")]
    public async Task ChangedOrUnavailableProfileDataNeverReportsSuccessfulUpdate(string scenario)
    {
        await CaptureAsync();
        var config = Store.Load();
        var profile = Assert.Single(config.Profiles!);
        int pid = Update.ParentPid;
        switch (scenario)
        {
            case "catalog": config.ZapretCatalog = new(null, null, 2, false); break;
            case "initial": config.InitialSetupPending = !config.InitialSetupPending; break;
            case "maintenanceOffer": config.OfferAppMaintenance = !config.OfferAppMaintenance; break;
            case "autostart": config.AutostartEnabled = !config.AutostartEnabled; break;
            case "autoRefresh": config.AutoUpdateSubscriptionEnabled = !config.AutoUpdateSubscriptionEnabled; break;
            case "interval": config.AutoUpdateSubscriptionIntervalHours =
                config.AutoUpdateSubscriptionIntervalHours == 24 ? 6 : 24; break;
            case "selection": config.MainCountryCode = "CA"; break;
            case "exception":
                config.Tunnels = [new() { Id = "direct", Domains = ["demo.invalid"], RouteMode = TunnelRouteMode.Direct }];
                break;
            case "profileUpdate":
                config.Profiles = [profile with { AutoUpdate = !profile.AutoUpdate, IntervalHours = 24 }];
                break;
            case "protection": config.SubscriptionRequestsPaused = !config.SubscriptionRequestsPaused; break;
            case "interface": config.SimpleMode = !config.SimpleMode; break;
            case "removed": config.Profiles = []; break;
            case "replaced": config.Profiles = [profile with { Id = Guid.NewGuid().ToString("N") }]; break;
            case "disabled": config.Profiles = [profile with { Enabled = false }]; break;
            case "unlinked": config.Profiles = [profile with { Revision = null }]; break;
            case "lost":
                foreach (var file in _root.GetFiles("*.dat*", SearchOption.AllDirectories)) file.Delete();
                break;
            case "receipt": File.WriteAllBytes(Marker, [1, 2, 3]); break;
            case "otherPid": pid++; break;
            case "wrongVersion":
                using (var app = Create())
                {
                    await app.InitializeAsync();
                    await app.CaptureUpdateProfilesAsync(Update with { Version = "0.0.1" });
                }
                break;
            case "changedId":
                new HwidPrivacyStore(_root.FullName).BuildPseudonymHeaders(
                    "https://example.invalid", profile, false, false, out _);
                break;
        }
        Store.Save(config);
        using var after = Create();
        await Assert.ThrowsAsync<InvalidDataException>(() => after.InitializeAfterUpdateAsync(pid));
        Assert.True(File.Exists(Marker));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(12345)]
    public async Task AfterUpdateDoesNotInitializeAnUnrelatedEmptyDataFolder(int pid)
    {
        using var app = Create();
        await Assert.ThrowsAsync<InvalidDataException>(() => app.InitializeAfterUpdateAsync(pid));
        Assert.False(File.Exists(Store.ConfigPath));
    }

    [Fact]
    public async Task EmptyCatalogAndUnlinkedDisabledProfilesAreValidIfUnchanged()
    {
        foreach (bool empty in new[] { true, false })
        {
            Store.Save(new AppConfig { Profiles = empty ? [] : [new SubscriptionProfile { Enabled = false }] });
            using var before = Create();
            await before.InitializeAsync();
            await before.CaptureUpdateProfilesAsync(Update);
            using var after = Create();
            await after.InitializeAfterUpdateAsync(Update.ParentPid);
            Assert.Equal(empty ? 0 : 1, after.GetSnapshot().Subscriptions.Count);
            Assert.False(File.Exists(Marker));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RestoredClientRemovesOnlyTheMatchingEncryptedReceipt(bool own)
    {
        var config = Store.Load();
        Store.Save(config);
        var checkpoint = new UpdateProfileCheckpoint(_root.FullName);
        checkpoint.Capture(Update.ParentPid, Update.Version, config, []);
        var ciphertext = File.ReadAllBytes(Marker);
        using var restored = Create();
        await restored.InitializeAfterRollbackAsync(own ? Update.ParentPid : Update.ParentPid + 1);
        Assert.Equal(!own, File.Exists(Marker));
        if (!own) Assert.Equal(ciphertext, File.ReadAllBytes(Marker));
    }

    [Fact]
    public async Task CancelDiscardsOnlyOurReceiptAndAnotherWriterBlocksHandoff()
    {
        await CaptureAsync();
        using var app = Create();
        await app.InitializeAsync();
        app.DiscardUpdateProfiles(Update with { ParentPid = Update.ParentPid + 1 });
        Assert.True(File.Exists(Marker));
        app.DiscardUpdateProfiles(Update);
        Assert.False(File.Exists(Marker));
        var config = Store.Load();
        config.Profiles = [];
        Store.Save(config);
        await Assert.ThrowsAsync<ConfigConflictException>(() => app.CaptureUpdateProfilesAsync(Update));
        Assert.False(File.Exists(Marker));
    }

    [Fact]
    public async Task RechecksDiskBeforeHandoffAndLegacyUpdaterRejectsDamagedProfile()
    {
        await CaptureAsync();
        using var app = Create();
        await app.InitializeAsync();
        app.DiscardUpdateProfiles(Update);
        foreach (var file in _root.GetFiles("*.dat*", SearchOption.AllDirectories)) file.Delete();
        await Assert.ThrowsAsync<InvalidDataException>(() => app.CaptureUpdateProfilesAsync(Update));
        Assert.False(File.Exists(Marker));
        using var legacy = Create();
        await Assert.ThrowsAsync<InvalidDataException>(() => legacy.InitializeAfterUpdateAsync(0));
    }

    public void Dispose() => _root.Delete(true);
}
