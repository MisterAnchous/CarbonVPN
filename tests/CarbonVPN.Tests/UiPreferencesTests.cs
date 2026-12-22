using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UiPreferencesTests
{
    [Fact]
    public void AnUnreadableFileCannotBeReplacedByOneChangedField()
    {
        var dir = Directory.CreateTempSubdirectory("carbon-ui-");
        try
        {
            var store = new UiPreferencesStore(dir.FullName);
            var path = Path.Combine(dir.FullName, "ui-preferences.json");
            var placement = new WindowPlacementPreferences(100, 100, 800, 600);
            store.Save(new("glacier", placement, ["one", "two"]));
            using (var locked = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Delete))
                Assert.ThrowsAny<IOException>(() => store.Update(p => p with { Accent = "sunset" }));
            var next = store.Update(p => p with { Accent = "sakura" });
            Assert.Equal(placement, next.Window);
            Assert.Equal(["one", "two"], next.TunnelOrder!);
            File.WriteAllText(path, "{");
            Assert.Throws<System.Text.Json.JsonException>(() => store.Update(p => p with { Accent = "sunset" }));
            Assert.Equal("{", File.ReadAllText(path));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task UpdateHoldsTheFileLockAcrossReadModifyAndWrite()
    {
        var dir = Directory.CreateTempSubdirectory("carbon-ui-");
        try
        {
            var store = new UiPreferencesStore(dir.FullName);
            var path = Path.Combine(dir.FullName, "ui-preferences.json");
            store.Update(p =>
            {
                Assert.ThrowsAny<IOException>(() => { using var other = File.Open(path + ".lock", FileMode.OpenOrCreate, FileAccess.Write, FileShare.None); });
                return p with { Accent = "arctic" };
            });
            var first = DataFileLock.Acquire(path);
            var pending = Task.Run(() => store.Update(p => p with { Accent = "glacier" }));
            try
            {
                await Task.Delay(260);
                Assert.False(pending.IsCompleted);
            }
            finally { first.Dispose(); }
            var updated = await pending.WaitAsync(TimeSpan.FromSeconds(4));
            Assert.Equal("glacier", updated.Accent);
            Assert.Equal("glacier", store.Read().Accent);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void DefaultsToCarbonAndPersistsOnlyPresentation()
    {
        var dir = Directory.CreateTempSubdirectory("carbon-ui-");
        try
        {
            var store = new UiPreferencesStore(dir.FullName);
            var path = Path.Combine(dir.FullName, "ui-preferences.json");
            Assert.Equal("carbon", store.Read().Accent);
            foreach (var old in new[] { "{", "{\"animationsEnabled\":false}", "{\"accent\":\"missing\"}", "{\"accent\":null}" })
            {
                File.WriteAllText(path, old);
                Assert.Equal("carbon", store.Read().Accent);
            }
            foreach (var key in new[] { "carbon", "glacier", "amethyst", "titanium", "arctic", "sakura", "sunset", "honey" })
            {
                store.Save(new(key));
                Assert.Equal(key, new UiPreferencesStore(dir.FullName).Read().Accent);
                Assert.DoesNotContain("animations", File.ReadAllText(path));
            }
            Assert.Equal(new[] { path, path + ".lock" }, Directory.GetFiles(dir.FullName).Order());
        }
        finally
        {
            dir.Delete(true);
        }
    }
}
