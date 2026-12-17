using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UpdatePayloadTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("CarbonVPN-обновление O'Neil-");
    private readonly string _install;
    private readonly string _source;
    private readonly string _work;
    private const string OldAsset = @"wwwroot\assets\index-A.js";
    private const string NewAsset = @"wwwroot\assets\index-B.js";
    private const string LegacyList = "CarbonVPN.files";
    private const string Inventory = "CarbonVPN.sha256";

    private static readonly string[] PersonalFiles = ["config.json", "config.json.bak", "config.json.sha256",
        "hwid_seed.dat", "hwid_seed.dat.bak", "hwid_seed.dat.renewed", "hwid_seed.dat.unreadable.abc",
        "ui-preferences.json", "webdav.dat", "update-profiles.check", @"profiles\mine.dat.bak",
        @"updates\prior\cached.zip"];

    public UpdatePayloadTests()
    {
        _install = _root.CreateSubdirectory("install").FullName;
        _work = _root.CreateSubdirectory("work").FullName;
        _source = Directory.CreateDirectory(Path.Combine(_work, "extracted")).FullName;
        Seed(_install, "old", OldAsset);
        Seed(_source, "new", NewAsset);
        Write(_install, "notes.txt", "keep");
        Write(_install, @"profiles\mine.dat", "keep");
        foreach (string file in PersonalFiles) Write(_install, file, "keep");
        Write(_install, @"wwwroot\assets\personal.js", "keep");
    }

    [Fact]
    public async Task PreservesLocallyModifiedRetiredAsset()
    {
        Write(_install, OldAsset, "personal");
        var result = await RunAsync();
        Assert.Equal(0, result.ExitCode);
        Assert.Equal("personal", File.ReadAllText(Path.Combine(_install, OldAsset)));
    }

    [Fact]
    public async Task ReplacesEqualSizeEqualTimeFilesAndRemovesOnlyRetiredPayloadFiles()
    {
        var payload = Snapshot(_source);
        var result = await RunAsync();
        Assert.True(result.ExitCode == 0, result.Log);
        Assert.False(File.Exists(Path.Combine(_install, OldAsset)));
        foreach (var (rel, bytes) in payload)
            Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(_install, rel)));
        foreach (var name in new[] { "notes.txt", @"profiles\mine.dat", "config.json", @"wwwroot\assets\personal.js" }.Concat(PersonalFiles))
            Assert.Equal("keep", File.ReadAllText(Path.Combine(_install, name)));
    }

    [Theory]
    [InlineData(NewAsset)]
    [InlineData("Shared.dll")]
    [InlineData(LegacyList)]
    public async Task ModifiedStagingFileRejectedBeforeBackup(string name)
    {
        var expected = Snapshot(_install);
        Write(_source, name, "bad");
        var result = await RunAsync();
        Assert.True(result.ExitCode != 0, result.Log);
        Assert.False(Directory.Exists(Path.Combine(_work, "rollback-backup")));
        AssertSnapshot(expected);
    }

    [Fact]
    public async Task MissingReferencedPreloadInOtherwiseConsistentPackageRejected()
    {
        File.Delete(Path.Combine(_source, @"wwwroot\assets\motion.js"));
        WriteInventory(_source);
        var expected = Snapshot(_install);
        var result = await RunAsync();
        Assert.True(result.ExitCode != 0, result.Log);
        Assert.False(Directory.Exists(Path.Combine(_work, "rollback-backup")));
        AssertSnapshot(expected);
    }

    [Fact]
    public async Task ExtraUnlistedStagingFileDoesNotOverwritePersonalFile()
    {
        Write(_source, "notes.txt", "changed");
        var expected = Snapshot(_install);
        var result = await RunAsync();
        Assert.True(result.ExitCode != 0, result.Log);
        AssertSnapshot(expected);
    }

    [Fact]
    public async Task InterruptedCopyRestoresAllFilesAndLeavesLocalDataAlone()
    {
        var expected = Snapshot(_install);
        var result = await RunAsync(interruptCopy: true);
        Assert.True(result.ExitCode != 0, result.Log);
        Assert.Contains("Interrupted payload copy", result.Log);
        Assert.Contains("Previous files restored.", result.Log);
        AssertSnapshot(expected);
    }

    [Theory]
    [InlineData("Ui")]
    [InlineData("Profiles")]
    public async Task ReportedStartupFailureOverridesReadyAndRestoresRetiredFiles(string category)
    {
        var expected = Snapshot(_install);
        var result = await RunAsync(failStartup: true, category);
        Assert.True(result.ExitCode != 0, result.Log);
        Assert.Contains("Previous files restored.", result.Log);
        AssertSnapshot(expected);
    }

    private static void Seed(string root, string value, string asset)
    {
        foreach (var name in new[]
        {
            "CarbonVPN.exe", "CarbonVPN.dll", "CarbonVPN.Core.dll", "CarbonVPN.runtimeconfig.json",
            "CarbonVPN.Guard.dll", @"guard\CarbonVPN.Guard.exe", "CarbonVPN.Guard.runtimeconfig.json",
            @"runtime\mihomo.exe", @"runtime\mihomo-LICENSE.txt", "Unlock-CarbonVPN.bat", "Shared.dll",
            "WebView2Loader.dll", "Microsoft.Web.WebView2.Core.dll", "Microsoft.Web.WebView2.Wpf.dll",
            asset, @"wwwroot\assets\motion.js", @"wwwroot\assets\index.css"
        }) Write(root, name, value);
        foreach (var deps in new[] { "CarbonVPN.deps.json", "CarbonVPN.Guard.deps.json" })
            Write(root, deps, """{"runtimeTarget":{"name":"win"},"targets":{"win":{"app":{"runtime":{"Shared.dll":{}}}}}}""");
        Write(root, @"wwwroot\index.html",
            $"""<script src="./assets/{Path.GetFileName(asset)}"></script><link href="./assets/index.css"><link rel="modulepreload" href="./assets/motion.js">""");
        WriteInventory(root);
    }

    private static void WriteInventory(string root)
    {
        var files = Snapshot(root);
        files.Remove(Inventory);
        files.Remove(LegacyList);
        Write(root, LegacyList, string.Join('\n', files.Keys.Append(Inventory).Order(StringComparer.Ordinal)) + "\n");
        files[LegacyList] = File.ReadAllBytes(Path.Combine(root, LegacyList));
        Write(root, Inventory, string.Concat(files.OrderBy(f => f.Key, StringComparer.Ordinal).Select(f =>
            $"{Convert.ToHexStringLower(SHA256.HashData(f.Value))}  {f.Key.Replace('\\', '/')}\n")));
    }

    private static void Write(string root, string name, string content)
    {
        string path = Path.Combine(root, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        File.SetLastWriteTimeUtc(path, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));
    }

    private static Dictionary<string, byte[]> Snapshot(string root) =>
        Directory.GetFiles(root, "*", SearchOption.AllDirectories)
            .ToDictionary(file => Path.GetRelativePath(root, file), File.ReadAllBytes);

    private void AssertSnapshot(Dictionary<string, byte[]> expected)
    {
        var actual = Snapshot(_install);
        Assert.Equal(expected.Keys.Order(), actual.Keys.Order());
        foreach (var (rel, bytes) in expected) Assert.Equal(bytes, actual[rel]);
    }

    private async Task<(int ExitCode, string Log)> RunAsync(bool failStartup = false, string category = "Ui",
        bool interruptCopy = false)
    {
        // Isolate the shell, service and client. Exercise the real on-disk transaction
        // and real named readiness/failure signals in a private helper process.
        string script = AppUpdateService.BuildPortableHelperScript(_source, _install, 0, false, _work)
            .Replace("function Start-CarbonDeElevated(", "function DisabledLaunch(", StringComparison.Ordinal);
        if (interruptCopy)
        {
            const string copy = "[IO.File]::Copy((Join-Path $sourceDir $rel), $destination, $true)";
            script = script.Replace(copy, copy + "\nif ((++$script:copies) -eq 3) { throw 'Interrupted payload copy' }",
                StringComparison.Ordinal);
        }
        string startup = $$"""
            $script:copies = 0
            $script:started = $false
            $script:polls = 0
            function Get-Service { throw 'Unexpected SCM access.' }
            function Get-Process($Name, $Id) {
                if ($Id -eq $PID) { return [pscustomobject]@{ SessionId = 99 } }
                if ($Name -eq 'CarbonVPN' -and $script:started) {
                    if ($script:failed -and (++$script:polls -ge 2)) { $script:started = $false }
                    [pscustomobject]@{ Path = $exePath; Id = $PID; SessionId = 99 }
                }
            }
            function Start-CarbonDeElevated {
                $script:started = $true
                $script:ready = [Threading.EventWaitHandle]::new($true, 'ManualReset', "Local\CarbonVPN.Ready.$PID")
                if ({{(failStartup ? "$true" : "$false")}}) {
                    $script:failed = [Threading.EventWaitHandle]::new($true, 'ManualReset', "Local\CarbonVPN.StartFailed.$PID.{{category}}")
                }
            }
            """ + "\n";
        string file = Path.Combine(_root.FullName, "apply.ps1");
        File.WriteAllText(file, startup + script, new UTF8Encoding(true));
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true,
            WorkingDirectory = _root.FullName
        };
        foreach (var arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file })
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start)!;
        var error = process.StandardError.ReadToEndAsync();
        try { await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(35)); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        string log = Path.Combine(_work, "CarbonVPN-SelfUpdate.log");
        string stderr = await error;
        Assert.True(string.IsNullOrEmpty(stderr), stderr);
        return (process.ExitCode, File.Exists(log) ? File.ReadAllText(log) : "");
    }

    public void Dispose() => _root.Delete(true);
}
