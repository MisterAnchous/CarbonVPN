using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UpdateLifecycleTests
{
    [Theory]
    [InlineData("portable", true, "portable")]
    [InlineData("installer", false, "installer")]
    [InlineData("invalid", true, "installer")]
    [InlineData("", false, "portable")]
    public void PackagedModeTakesPrecedenceOverUnrelatedUninstaller(string mode, bool uninstaller, string expected)
    {
        var dir = Directory.CreateTempSubdirectory("CarbonVPN-mode-");
        try
        {
            if (uninstaller) File.WriteAllText(Path.Combine(dir.FullName, "unins001.exe"), "unrelated");
            File.WriteAllText(Path.Combine(dir.FullName, "CarbonVPN.mode"), mode);
            Assert.Equal(expected, AppUpdateService.DetectInstallMode(dir.FullName));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void AlternateUninstallerIsStillSetup()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "unins001.exe"), "");
            Assert.Equal("installer", AppUpdateService.DetectInstallMode(dir.FullName));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void MissingPackageNeverClaimsCurrent()
    {
        var info = AppUpdateService.ParseReleaseJson("""{"tag_name":"v2.1.2","assets":[]}""", "2.1.1", "installer");
        Assert.Equal("error", info.Status);
        Assert.NotEmpty(info.Error!);
    }

    [Fact]
    public void WrongChannelIsNotAnUpgrade()
    {
        GitHubReleaseAsset setup = new("CarbonVPN-Setup-2.1.2-win-x64.exe", "", 0, null);
        Assert.Null(AppUpdateService.SelectBestAsset([setup], "portable"));
    }

    [Fact]
    public void BothModesWaitForReadinessAndKeepForeignFiles()
    {
        var installer = AppUpdateService.BuildInstallerHelperScript("setup", "install", 1, false, "work");
        var portable = AppUpdateService.BuildPortableHelperScript("src", "install", 1, false, "work");
        foreach (var script in new[] { installer, portable })
        {
            Assert.Contains("CarbonVPN.Ready.", script);
            Assert.Contains("rollback-backup", script);
            Assert.DoesNotContain(" /MIR ", script);
        }
    }
}
