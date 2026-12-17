using Xunit;
using CarbonVPN.Core.Services;

namespace CarbonVPN.Tests;

public sealed class AutostartIdentityTests
{
    [Fact]
    public void TaskMustMatchExecutableAndUser()
    {
        string exe = @"C:\Apps\CarbonVPN.exe";
        string xml = AutostartService.BuildTaskXml(exe, true);
        Assert.True(AutostartService.TaskMatchesCurrentUserAndExecutable(xml, exe, out bool minimized));
        Assert.True(minimized);
        Assert.False(AutostartService.TaskMatchesCurrentUserAndExecutable(xml, @"C:\Other\CarbonVPN.exe", out _));
        Assert.False(AutostartService.TaskMatchesCurrentUserAndExecutable(xml.Replace("<UserId>", "<UserId>other", StringComparison.Ordinal), exe, out _));
    }

    [Fact]
    public void RunEntryMustMatchExecutableAndStartArgument()
    {
        string exe = @"C:\Apps\CarbonVPN.exe";
        Assert.True(AutostartService.RunEntryMatchesExecutable($"\"{exe}\" --start-on-launch --minimized", exe, out bool minimized));
        Assert.True(minimized);
        Assert.False(AutostartService.RunEntryMatchesExecutable($"\"{exe}\" --minimized", exe, out _));
        Assert.False(AutostartService.RunEntryMatchesExecutable("\"C:\\Other\\CarbonVPN.exe\" --start-on-launch", exe, out _));
    }
}
