using System.Windows;
using CarbonVPN.App;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class UiStartupTests
{
    [Fact]
    public void LocalBuildNeedsNoInventoryButOneMissingOrInvalidListFails()
    {
        var root = Directory.CreateTempSubdirectory("CarbonFiles-");
        try
        {
            PackageIntegrity.Verify(root.FullName, CancellationToken.None);
            File.WriteAllText(Path.Combine(root.FullName, "CarbonVPN.files"), "CarbonVPN.sha256\n");
            Assert.Throws<FileNotFoundException>(() => PackageIntegrity.Verify(root.FullName, CancellationToken.None));

            var path = Path.Combine(root.FullName, "CarbonVPN.sha256");
            foreach (var row in new[] { "", "bad digest", new string('0', 64) + "  ../outside" })
            {
                File.WriteAllText(path, row);
                Assert.Throws<InvalidDataException>(() => PackageIntegrity.Verify(root.FullName, CancellationToken.None));
            }
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task RejectedBootCannotBeRescuedByLateReadyAndRetryReplacesOnlyTheWindow()
    {
        var root = Directory.CreateTempSubdirectory("CarbonUi-");
        try
        {
            await StabilityAndAppTests.RunOnStaDispatcherAsync(async dispatcher =>
            {
                using var controller = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await controller.InitializeAsync();
                using var lifecycle = new WindowLifecycleManager(controller, dispatcher, _ => throw new InvalidOperationException(),
                    _ => throw new InvalidOperationException(), preferencesDataDir: root.FullName)
                    { SkipWebViewInitForTests = true, OffscreenForTests = true };
                var window = lifecycle.ShowWindow()!;
                var rejected = await window.HandleIpcMessageAsync("""{"id":"1","action":"uiReady","payload":{}}""");
                Assert.False(rejected.Ok);
                Assert.False(window.UiReadyReceived);
                Assert.True((await window.HandleIpcMessageAsync("""{"id":"2","action":"getState"}""")).Ok);
                Assert.True((await window.HandleIpcMessageAsync("""{"id":"3","action":"uiFailed"}""")).Ok);
                await window.HandleIpcMessageAsync("""{"id":"4","action":"uiReady","payload":{}}""");
                Assert.False(window.UiReadyReceived);
                Assert.False(window.GetLifecycleStateForTests().UiRevealed);
                Assert.Equal("uiFailed", window.UiFailureStage);
                var retry = Assert.IsType<System.Windows.Controls.Button>(window.FindName("RetryUiButton"));
                Assert.True(retry.IsVisible);
                retry.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
                Assert.NotNull(lifecycle.CurrentWindow);
                Assert.NotSame(window, lifecycle.CurrentWindow);
                Assert.False(controller.GetSnapshot().CoreRunning);
            });
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task EachSnapshotHasANewerSequenceEvenAcrossConcurrentRequests()
    {
        var root = Directory.CreateTempSubdirectory("CarbonOrder-");
        try
        {
            using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var snapshots = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(app.GetSnapshot)));
            var values = snapshots.Select(s => System.Text.Json.JsonSerializer.SerializeToElement(s)
                .GetProperty("Sequence").GetInt64()).Order().ToArray();
            Assert.True(values.Min() > 0);
            Assert.Equal(20, values.Distinct().Count());
        }
        finally { root.Delete(true); }
    }
}
