using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UpdatePayloadTests : IDisposable
{
    [Theory]
    [InlineData(1, "Ready")]
    [InlineData(3, "Profiles")]
    public async Task StartupReplyIsBoundToClientProcess(byte result, string expected)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var serving = CarbonVPN.App.App.ServeStartupResultAsync(result, limit.Token);
        try
        {
            using var reader = new StreamReader(typeof(AppUpdateService).Assembly.GetManifestResourceStream("Update-Service.ps1")!);
            var file = Path.Combine(_root.FullName, "check.ps1");
            File.WriteAllText(file, reader.ReadToEnd() + $$"""
                $ErrorActionPreference = 'Stop'
                $own = [IO.Pipes.NamedPipeServerStream]::new('CarbonVPN.Ready.2147483646', 'Out', 1, 'Byte', 'Asynchronous')
                try {
                    $pending = $own.WaitForConnectionAsync()
                    if (Get-CarbonStartupResult 2147483646) { exit 2 }
                    if (!$pending.Wait(1000)) { exit 3 }
                } finally { $own.Dispose() }
                if ((Get-CarbonStartupResult {{Environment.ProcessId}}) -ne '{{expected}}') { exit 4 }
                """, new UTF8Encoding(true));
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
            { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true };
            foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file })
                start.ArgumentList.Add(arg);
            using var process = Process.Start(start)!;
            var error = process.StandardError.ReadToEndAsync();
            try { await process.WaitForExitAsync(limit.Token); }
            finally { if (!process.HasExited) process.Kill(true); }
            Assert.True(process.ExitCode == 0, $"{process.ExitCode}: {await error}");
        }
        finally { limit.Cancel(); await serving; }
    }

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

    [Theory]
    [InlineData("same", "SAME", 10)]
    [InlineData("folder", "folder/x", 10)]
    [InlineData("x/y", "x", 10)]
    [InlineData("normal", "normal:stream", 10)]
    [InlineData("one", "con.txt", 10)]
    [InlineData("first", "bad./dot", 10)]
    [InlineData("first", "a/../dot", 10)]
    [InlineData("first", @"\root", 10)]
    [InlineData("first", "second", 1)]
    public void AmbiguousOrOversizedZipIsRejectedBeforeWritingAnyEntry(string first, string second, int limit)
    {
        string path = Path.Combine(_work, "bad.zip");
        using (var zip = System.IO.Compression.ZipFile.Open(path, System.IO.Compression.ZipArchiveMode.Create))
            foreach (string file in new[] { first, second })
            {
                using var output = zip.CreateEntry(file).Open();
                output.WriteByte(1);
            }
        var dir = _root.CreateSubdirectory("safe");
        Assert.Throws<InvalidDataException>(() => AppUpdateService.ExtractZipSafely(path, dir.FullName, limit));
        Assert.Empty(dir.EnumerateFileSystemInfos());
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

    [Theory]
    [InlineData("missing", true)]
    [InlineData("Running", true)]
    [InlineData("StartPending", false)]
    [InlineData("StopPending", false)]
    [InlineData("Stopped", true)]
    [InlineData("desktop", true)]
    [InlineData("locked", false)]
    public async Task RollbackVerifiesTheOldGuardBeforeUseAndDistinguishesAUiFailure(string state, bool installer)
    {
        var before = Snapshot(_install);
        var result = await RunAsync(failStartup: true, service: state, installer: installer);
        Assert.True(result.ExitCode != 0, result.Log);
        Assert.Contains("Updated client failed: Ui", result.Log);
        if (state != "missing") Assert.Contains("simulated restart blocked", result.Log);
        if (state == "locked")
        {
            Assert.Contains("[ROLLBACK ERROR]", result.Log);
            Assert.DoesNotContain("Previous files restored.", result.Log);
            Assert.Contains("simulated previous guard", result.Log);
            Assert.Equal("old", File.ReadAllText(Path.Combine(_install, "CarbonVPN.dll")));
            Assert.True(File.Exists(Path.Combine(_work, "rollback-backup", "CarbonVPN.dll")));
            return;
        }
        Assert.Contains("simulated previous guard", result.Log);
        Assert.Contains("Previous files restored.", result.Log);
        Assert.DoesNotContain("[ROLLBACK ERROR]", result.Log);
        Assert.Contains("restored client arguments --after-rollback --parent-pid 2000000001", result.Log);
        if (state == "desktop") Assert.Contains("Manual client restart required.", result.Log);
        AssertSnapshot(before);
    }

    [Fact]
    public async Task SingleTopDirectoryUsesItsOwnSignedInventory()
    {
        var result = await RunAsync(nested: true);
        Assert.True(result.ExitCode == 0, result.Log);
        Assert.Equal("new", File.ReadAllText(Path.Combine(_install, "CarbonVPN.dll")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InstallerHelperVerifiesSetupHashAndSizeAndHandlesAlreadyStoppedServiceRace(bool tamperHash)
    {
        string setupPath = Path.Combine(_work, "CarbonVPN-Setup-99.0.0-win-x64.exe");
        byte[] setupBytes = Encoding.UTF8.GetBytes("synthetic-setup-payload-bytes");
        File.WriteAllBytes(setupPath, setupBytes);
        string expectedHash = tamperHash
            ? new string('0', 64)
            : Convert.ToHexStringLower(SHA256.HashData(setupBytes));

        var result = await RunAsync(
            failStartup: false,
            service: "StopRace",
            installer: true,
            setupPath: setupPath,
            expectedSetupSha256: expectedHash,
            expectedSetupSize: setupBytes.Length);

        if (tamperHash)
        {
            Assert.True(result.ExitCode != 0, result.Log);
            Assert.Contains("Installer SHA-256 verification failed before launch.", result.Log);
            Assert.Equal("old", File.ReadAllText(Path.Combine(_install, "CarbonVPN.dll")));
        }
        else
        {
            Assert.True(result.ExitCode == 0, result.Log);
            Assert.Equal("new", File.ReadAllText(Path.Combine(_install, "CarbonVPN.dll")));
        }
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
        bool interruptCopy = false, string? service = null, bool installer = false, bool nested = false,
        string? setupPath = null, string? expectedSetupSha256 = null, long expectedSetupSize = 0)
    {
        // Isolate the shell, service and client. Exercise the real on-disk transaction
        // and real named readiness/failure signals in a private helper process.
        string source = _source;
        if (nested)
        {
            source = Path.Combine(_source, "pkg");
            Directory.Move(_source, _source + "-tmp");
            Directory.CreateDirectory(_source);
            Directory.Move(_source + "-tmp", source);
        }
        bool verified = service != null || nested;
        string? archive = null;
        if (verified)
        {
            archive = Path.Combine(_work, "verified.zip");
            System.IO.Compression.ZipFile.CreateFromDirectory(_source, archive);
        }
        string? version = verified ? "99.0.0" : null;
        string effectiveSetup = setupPath ?? "simulated-setup";
        string script = installer
            ? AppUpdateService.BuildInstallerHelperScript(effectiveSetup, _install, 2000000001, false, _work,
                expectedSha256: expectedSetupSha256, expectedSize: expectedSetupSize, expectedVersion: version)
            : AppUpdateService.BuildPortableHelperScript(source, _install, 2000000001, false, _work, archive,
                archive == null ? null : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(archive))),
                expectedVersion: version);
        script = script.Replace("function Start-CarbonDeElevated(", "function DisabledLaunch(", StringComparison.Ordinal)
            .Replace("function Get-CarbonStartupResult(", "function DisabledStatus(", StringComparison.Ordinal)
            .Replace("$shell = New-Object -ComObject WScript.Shell", "throw 'Popup suppressed'", StringComparison.Ordinal)
            .Replace("[Diagnostics.FileVersionInfo]::GetVersionInfo($exePath).ProductVersion", "'99.0.0'", StringComparison.Ordinal);
        if (service != null)
            script = script.Replace("$hadService = $managedInstall -and", "$managedInstall = $true\n$hadService = $managedInstall -and",
                StringComparison.Ordinal);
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
            $script:scenario = '{{service}}'
            $script:serviceState = 'Running'
            $script:suspended = $false
            $script:reinstalled = $false
            function Get-Service {
                if (!$script:scenario) { throw 'Unexpected SCM access.' }
                if (!$script:reinstalled -and $script:startedOnce -and $script:scenario -eq 'missing') { return }
                $mock = [pscustomobject]@{ Status = $script:serviceState }
                $mock | Add-Member ScriptMethod Stop {
                    if (!$script:suspended) { throw 'Unsafe service stop.' }
                    if ($script:scenario -eq 'StopRace') {
                        $script:serviceState = 'Stopped'
                        throw [InvalidOperationException]::new('Cannot stop CarbonVPNGuard service (already stopped, 1062).')
                    }
                    $script:serviceState = 'Stopped'
                }
                if ($script:serviceState -eq 'StartPending') { $script:serviceState = 'Running' }
                if ($script:serviceState -eq 'StopPending') { $script:serviceState = 'Stopped' }
                return $mock
            }
            function Get-CimInstance {
                if ($script:scenario -eq 'missing') { return }
                [pscustomobject]@{ PathName = '"' + (Join-Path $installDir 'guard\CarbonVPN.Guard.exe') + '" --service'; StartName = 'LocalSystem' }
            }
            function Set-Service($Name, $StartupType) {
                if ($Name -ne 'CarbonVPNGuard' -or $StartupType -ne 'Disabled') { throw 'Unexpected service action.' }
                Write-Log 'simulated restart blocked'
                $script:suspended = $true
            }
            function Start-Process($FilePath, $ArgumentList) {
                if ($FilePath -eq '{{effectiveSetup.Replace("'", "''")}}') {
                    Copy-CarbonTree (Join-Path $workDir 'extracted') $installDir
                } else {
                    if ($ArgumentList -ne '--install-service' -or [IO.File]::ReadAllText($FilePath) -ne 'old' -or
                        ($script:scenario -ne 'missing' -and (!$script:suspended -or $script:serviceState -ne 'Stopped'))) {
                        throw 'Attempt to execute an unverified Guard or restart a busy service.'
                    }
                    $script:serviceState = 'Running'
                    $script:reinstalled = $true
                    Write-Log 'simulated previous guard'
                }
                [pscustomobject]@{ ExitCode = 0 }
            }
            function Get-Process($Name, $Id) {
                if ($Id -eq $PID) { return [pscustomobject]@{ SessionId = 99 } }
                if ($Name -eq 'CarbonVPN' -and $script:started) {
                    if ($script:failed -and (++$script:polls -ge 2)) { $script:started = $false }
                    [pscustomobject]@{ Path = $exePath; Id = $PID; SessionId = 99 }
                }
            }
            function Get-CarbonStartupResult($ClientId) {
                if ($ClientId -ne $PID) { throw 'Wrong client' }
                if ($script:failed) { return '{{category}}' }
                if ($script:started) { return 'Ready' }
            }
            function Start-CarbonDeElevated {
                if ($script:startedOnce) {
                    Write-Log ("restored client arguments " + ($args[1] -join ' '))
                    if ($script:scenario -eq 'desktop') { throw 'No shell' }
                    return
                }
                $script:startedOnce = $true
                if ($script:scenario -in 'StartPending','StopPending','Stopped') { $script:serviceState = $script:scenario }
                if ($script:scenario -eq 'locked') {
                    $script:lock = [IO.File]::Open((Join-Path $installDir 'wwwroot\assets\index-B.js'), 'Open', 'Read', 'None')
                }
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
