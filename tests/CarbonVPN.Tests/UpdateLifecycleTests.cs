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

    [Theory]
    [InlineData("  c:/Apps/Test/../CarbonVPN/  ", true)]
    [InlineData(@"C:\APPS\CarbonVPN", true)]
    [InlineData(@"Apps\CarbonVPN", false)]
    [InlineData(@"C:\Apps\CarbonVPN-old", false)]
    [InlineData("C:/Apps/CarbonVPN\0", false)]
    [InlineData(null, false)]
    public void OnlyACanonicalAbsoluteInstallLocationSelectsSetup(string? location, bool expected) =>
        Assert.Equal(expected, AppUpdateService.MatchesInstallLocation(@"C:\Apps\CarbonVPN", location));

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

    [Theory]
    [InlineData(true, false, "v2.2.0")]
    [InlineData(false, true, "v2.2.0")]
    [InlineData(false, false, "v2.2.0-rc.1")]
    public void DraftAndPreviewBuildsStayOutOfStableDiscovery(bool draft, bool prerelease, string tag)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(new { tag_name = tag, draft, prerelease });
        Assert.Throws<InvalidOperationException>(() => AppUpdateService.ParseReleaseJson(json, "2.1.6", "portable"));
    }

    [Theory]
    [InlineData("beta.2", "beta.10")]
    [InlineData("beta", "beta.1")]
    [InlineData("rc.1", "rc.alpha")]
    public void PreReleaseUsesNumericIdentifiers(string earlier, string later)
    {
        Assert.True(AppUpdateService.IsNewerVersion("2.0.0-" + earlier, "2.0.0-" + later));
        Assert.False(AppUpdateService.IsNewerVersion("2.0.0-" + later, "2.0.0-" + earlier));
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
            Assert.Contains("GetNamedPipeServerProcessId", script);
            Assert.Contains("Get-CarbonStartupResult $client.Id", script);
            Assert.DoesNotContain("EventWaitHandle", script);
            Assert.Contains("rollback-backup", script);
            Assert.Contains("Confirm-Tree $installDir $saved", script);
            Assert.Contains("Read-CarbonPayload -Root $installDir", script);
            Assert.Contains("Get-Service 'CarbonVPNGuard').Status -ne 'Running'", script);
            Assert.Contains("Recover-CarbonAndNotify", script);
            Assert.Contains("if (!$changed) { return }", script);
            Assert.Contains("CarbonVPN files are unchanged", script);
            Assert.Contains("Recovery could not be confirmed", script);
            Assert.DoesNotContain(" /MIR ", script);
        }
    }
}
