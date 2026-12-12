using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UiPreferencesTests
{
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
            Assert.Equal(path, Assert.Single(Directory.GetFiles(dir.FullName)));
        }
        finally
        {
            dir.Delete(true);
        }
    }
}
