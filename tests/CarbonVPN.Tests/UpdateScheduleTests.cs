using static CarbonVPN.App.WindowsStart;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UpdateScheduleTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("update-schedule-");
    private readonly DateTimeOffset _now = DateTimeOffset.UtcNow;
    private static readonly string Hash = new('a', 64);
    private UpdateSchedule Schedule => new(_root.FullName, Path.Combine(_root.FullName, "app"));

    private AppUpdateInfo Ready(string mode = "portable") => new()
    {
        CurrentVersion = "1.0.0", LatestVersion = "2.0.0", UpdateAvailable = true, ExpectedSha256 = Hash,
        ManifestExpiresAt = _now.AddDays(1), Status = "ready", AssetKind = mode
    };

    [Theory]
    [InlineData("portable")]
    [InlineData("installer")]
    public void ConsumedBeforeAttemptNeverRepeatsOnDenialOrAfterRollback(string mode)
    {
        var info = Ready(mode);
        Assert.False(Schedule.TryBegin(info, _now, _now.UtcTicks, true));
        Schedule.Change(info, true, "2.0.0", Hash, true, _now.AddHours(-2));
        Assert.True(info.Clone().InstallAtBoot);
        var restored = Ready(mode);
        Schedule.Inspect(restored, _now);
        Assert.True(restored.InstallAtBoot);
        Assert.False(Schedule.TryBegin(restored, _now, _now.AddSeconds(-20).UtcTicks, false));
        Assert.True(Schedule.TryBegin(restored, _now, _now.AddSeconds(-20).UtcTicks, true));
        Assert.False(restored.InstallAtBoot);
        Assert.True(restored.BootInstallAttempted);
        Assert.False(Schedule.TryBegin(Ready(mode), _now.AddHours(1), _now.AddHours(1).UtcTicks, true));
        Assert.Throws<InvalidOperationException>(() => Schedule.Change(info, true, "2.0.0", Hash, true, _now));
        Schedule.CancelPending();
        Schedule.Inspect(info, _now);
        Assert.True(info.BootInstallAttempted);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ManualHandoffConsumesAnyScheduleButAnExplicitRetryStillWorks(bool scheduled)
    {
        var info = Ready();
        if (scheduled) Schedule.Change(info, true, "2.0.0", Hash, true, _now.AddDays(-1));
        Schedule.BeginManual(info, _now);
        Assert.True(info.BootInstallAttempted);
        Assert.False(info.InstallAtBoot);
        var restored = Ready();
        Schedule.Inspect(restored, _now);
        Assert.True(restored.BootInstallAttempted);
        Assert.False(Schedule.TryBegin(restored, _now.AddHours(1), _now.AddHours(1).UtcTicks, true));
        Assert.Throws<InvalidOperationException>(() => Schedule.Change(restored, true, "2.0.0", Hash, true, _now));
        Schedule.BeginManual(restored, _now.AddHours(1));
        Assert.Throws<InvalidOperationException>(() => Schedule.BeginManual(restored, _now.AddDays(1)));
    }

    [Fact]
    public void ExpiredChangedCorruptOrWrongInstallNeverUsesPriorConsent()
    {
        var original = Ready();
        Schedule.Change(original, true, "2.0.0", Hash, true, _now.AddHours(-1));
        Assert.False(Schedule.TryBegin(Ready("installer"), _now, _now.UtcTicks, true));
        var other = new UpdateSchedule(_root.FullName, Path.Combine(_root.FullName, "copy"));
        Assert.False(other.TryBegin(Ready(), _now, _now.UtcTicks, true));
        var changed = Ready();
        changed.LatestVersion = "2.0.1";
        Assert.False(Schedule.TryBegin(changed, _now, _now.UtcTicks, true));
        changed = Ready();
        changed.ExpectedSha256 = new('c', 64);
        Assert.False(Schedule.TryBegin(changed, _now, _now.UtcTicks, true));
        changed = Ready();
        changed.Status = "verifying";
        Assert.False(Schedule.TryBegin(changed, _now, _now.UtcTicks, true));
        Assert.False(Schedule.TryBegin(original, _now.AddDays(1), _now.AddDays(1).UtcTicks, true));
        File.WriteAllBytes(Path.Combine(_root.FullName, "boot.dat"), [1, 2, 3]);
        Assert.False(Schedule.TryBegin(original, _now, _now.UtcTicks, true));
    }

    [Fact]
    public void ReopenResumeUnknownBootAndCancellationCannotTriggerInstallation()
    {
        var info = Ready();
        Assert.Throws<InvalidOperationException>(() => Schedule.Change(info, true, "2.0.0", Hash, false, _now));
        Assert.Throws<InvalidOperationException>(() => Schedule.Change(info, true, "2.0.1", Hash, true, _now));
        Assert.Throws<InvalidOperationException>(() => Schedule.Change(info, true, "2.0.0", "", true, _now));
        Schedule.Change(info, true, "2.0.0", Hash, true, _now.AddSeconds(-30));
        foreach (long boot in new[] { 0, _now.AddHours(-2).UtcTicks, _now.AddSeconds(-30).UtcTicks, _now.AddSeconds(1).UtcTicks })
            Assert.False(Schedule.TryBegin(info, _now, boot, true));
        Assert.False(Schedule.TryBegin(info, _now.AddSeconds(121), _now.UtcTicks, true));
        Schedule.Change(info, false, "2.0.0", Hash, false, _now);
        Assert.False(Schedule.TryBegin(Ready(), _now, _now.UtcTicks, true));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConsentIsRevokedOnlyAfterAutostartOrMaintenanceActuallyChanges(bool simple)
    {
        bool deny = false;
        var store = new ConfigStore(_root.FullName);
        store.Save(new AppConfig { AppMaintenance = "manual", AutoPingEnabled = false });
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true,
            TestStartupRegistration = (enabled, minimized) => deny
                ? throw new IOException("cancelled")
                : Task.FromResult(new AutostartRegistration(enabled ? "current" : "off", minimized))
        };
        await controller.InitializeAsync();
        await controller.ManageSubscriptionAsync(new("add",
            Source: "proxies:\n  - {name: Germany, type: socks5, server: 127.0.0.2, port: 34567}"));
        await controller.SetSimpleModeAsync(new(true, Autostart: true));
        await controller.SetAppMaintenanceAsync("boot");
        var schedule = new UpdateSchedule(Path.Combine(_root.FullName, "updates"), AppContext.BaseDirectory);
        var package = Ready();
        schedule.Change(package, true, "2.0.0", Hash, true, _now);
        if (simple)
        {
            deny = true;
            await Assert.ThrowsAsync<IOException>(() => controller.SetSimpleModeAsync(new(true, Autostart: false)));
            schedule.Inspect(package, _now);
            Assert.True(package.InstallAtBoot);
            Assert.Equal("boot", store.Load().AppMaintenance);
            deny = false;
            await controller.SetSimpleModeAsync(new(true, Autostart: false));
        }
        else
        {
            using (var file = File.OpenRead(store.ConfigPath))
            {
                var failure = await Record.ExceptionAsync(() => controller.SetAppMaintenanceAsync("prepare"));
                Assert.True(failure is UnauthorizedAccessException or IOException { HResult: unchecked((int)0x80070020) },
                    failure?.GetType().Name ?? "File replacement unexpectedly succeeded.");
            }
            schedule.Inspect(package, _now);
            Assert.True(package.InstallAtBoot);
            Assert.Equal("boot", store.Load().AppMaintenance);
            await controller.SetAppMaintenanceAsync("prepare");
        }
        schedule.Inspect(package, _now);
        Assert.False(package.InstallAtBoot);
        Assert.Equal("prepare", store.Load().AppMaintenance);
    }

    [Theory]
    [InlineData("cs2", false)]
    [InlineData("Discord", false)]
    [InlineData("MS-Teams", false)]
    [InlineData("Unknown", true)]
    [InlineData("Steam", false)]
    public void SensitiveSessionsAndVisibleAppsPreventReplacement(string name, bool visible) =>
        Assert.True(CarbonVPN.App.WindowsStart.Busy(name, visible));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BootIgnoresOnlyShellAndSystemTraffic(bool v6)
    {
        Owner[] owners = [new(1, 2, "CarbonVPN"), new(2, 0, "system"), new(3, 2, "explorer"),
            new(4, 2, "TextInputHost"), new(5, 2, "editor")];
        Window[] shell = [new(3, "Shell_TrayWnd"), new(3, "WorkerW"), new(4, "Windows.UI.Core.CoreWindow")];
        byte[] table = new byte[4 + (v6 ? 56 : 24)];
        table[0] = 1;
        table[v6 ? 52 : 4] = 5; // ESTABLISHED
        int address = v6 ? 28 : 16;
        table[address] = v6 ? (byte)32 : (byte)192;
        table[^4] = 2;
        Assert.Equal([2], ExternalOwners(table, v6));
        Assert.True(IsQuiet(1, 2, owners, shell, ExternalOwners(table, v6)));
        Assert.False(IsQuiet(1, 2, owners, [.. shell, new(3, "CabinetWClass")], []));
        Assert.False(IsQuiet(1, 2, owners, [.. shell, new(5, "EditorWindow")], []));
        Assert.False(IsQuiet(1, 2, [.. owners, new(6, 2, "discord")], shell, []));
        Assert.False(IsQuiet(1, 2, [.. owners, new(6, 3, "other")], shell, []));
        Assert.False(IsQuiet(1, 2, owners, shell, [99]));
        table[^4] = 5;
        Assert.False(IsQuiet(1, 2, owners, shell, ExternalOwners(table, v6)));
        table[address] = v6 ? (byte)0 : (byte)127;
        table[address + (v6 ? 15 : 3)] = 1;
        Assert.Empty(ExternalOwners(table, v6));
        table[0] = 2;
        Assert.Throws<InvalidDataException>(() => ExternalOwners(table, v6));
    }

    public void Dispose() => _root.Delete(true);
}
