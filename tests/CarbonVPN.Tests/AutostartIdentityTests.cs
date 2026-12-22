using Xunit;
using CarbonVPN.Core.Services;

namespace CarbonVPN.Tests;

public sealed class AutostartIdentityTests
{
    [Theory]
    [InlineData("write")]
    [InlineData("delete")]
    [InlineData("ok")]
    public void TransitionToRunDoesNotLoseStartupOnWriteOrTaskFailure(string fail)
    {
        bool task = true;
        string? value = null;
        void Switch() => AutostartService.SetServiceStartup("startup", true, next =>
        {
            if (fail == "write") throw new IOException("write");
            value = next;
        }, () => value = null, () =>
        {
            Assert.Equal("startup", value);
            if (fail == "delete") throw new IOException("delete");
            task = false;
        });
        if (fail == "ok") Switch();
        else Assert.Equal(fail, Assert.Throws<IOException>(Switch).Message);
        Assert.Equal(fail != "ok", task);
        Assert.Equal(fail == "ok" ? "startup" : null, value);
    }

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

    private const string OldExe = @"C:\Старое приложение\CarbonVPN.exe";
    private const string CurrentExe = @"C:\Program Files\CarbonVPN\CarbonVPN.exe";
    private static string? KnownCopy(string exe) => exe == OldExe ? "2.1.3" : null;

    [Fact]
    public void RefuseAmbiguousForeignAndWrongUserEntries()
    {
        string run = AutostartService.BuildRunCommandLine(OldExe, true);
        string task = AutostartService.BuildTaskXml(OldExe, true, elevated: false);
        Assert.Equal("off", AutostartService.Describe(CurrentExe, null, null, KnownCopy).Status);
        Assert.Equal("otherRun", AutostartService.Describe(CurrentExe, run, null, KnownCopy).Status);
        Assert.Equal("otherTask", AutostartService.Describe(CurrentExe, null, task, KnownCopy).Status);
        Assert.Equal("conflict", AutostartService.Describe(CurrentExe, run, task, KnownCopy).Status);
        Assert.Equal("conflict", AutostartService.Describe(CurrentExe, run, null, _ => null).Status);
        Assert.Equal("conflict", AutostartService.Describe(CurrentExe, run + " --other", null, KnownCopy).Status);
        Assert.Equal("conflict", AutostartService.Describe(CurrentExe, null,
            task.Replace("<UserId>", "<UserId>other"), KnownCopy).Status);
        Assert.Equal("conflict", AutostartService.Describe(CurrentExe, null,
            task.Replace("</Actions>", "<ComHandler /></Actions>"), KnownCopy).Status);
        Assert.Equal("conflict", AutostartService.Describe(CurrentExe, null,
            task.Replace("CarbonVPN background TUN autostart", "different"), KnownCopy).Status);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public void ConfirmedMigrationMovesOnlyTheObservedEntry(bool fromTask, bool minimized)
    {
        string? run = fromTask ? null : AutostartService.BuildRunCommandLine(OldExe, minimized);
        string? task = fromTask ? AutostartService.BuildTaskXml(OldExe, minimized) : null;
        AutostartRegistration Read() => AutostartService.Describe(CurrentExe, run, task, KnownCopy);
        var previous = Read();
        Assert.True(previous.IsOther);
        AutostartService.MoveVerified(previous, CurrentExe, Read, () => run, cmd => run = cmd,
            () => run = null, () => { Assert.True(fromTask); task = null; });
        Assert.Equal(AutostartService.BuildRunCommandLine(CurrentExe, minimized), run);
        Assert.Null(task);
        Assert.True(Read().IsCurrent);
        Assert.Throws<InvalidOperationException>(() => AutostartService.MoveVerified(previous,
            CurrentExe, Read, () => run, _ => Assert.Fail(), () => Assert.Fail(), () => Assert.Fail()));
    }

    [Fact]
    public void CancelledMigrationLeavesTheOldTaskAndNoDuplicateRunEntry()
    {
        string? run = null;
        string task = AutostartService.BuildTaskXml(OldExe, true);
        AutostartRegistration Read() => AutostartService.Describe(CurrentExe, run, task, KnownCopy);
        var expected = Read();
        Assert.Throws<OperationCanceledException>(() => AutostartService.MoveVerified(expected,
            CurrentExe, Read, () => run, cmd => run = cmd, () => run = null,
            () => throw new OperationCanceledException()));
        Assert.Equal(expected, Read());
        Assert.Null(run);
    }

    [Fact]
    public void MigrationDoesNotOverwriteAnInterveningForeignEntry()
    {
        string run = AutostartService.BuildRunCommandLine(OldExe, true);
        AutostartRegistration Read() => AutostartService.Describe(CurrentExe, run, null, KnownCopy);
        Assert.Throws<InvalidOperationException>(() => AutostartService.MoveVerified(Read(), CurrentExe, Read,
            () => run, cmd => run = "other", () => Assert.Fail(), () => Assert.Fail()));
        Assert.Equal("other", run);
    }
}
