using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class AutostartServiceTests
{
    private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier AuthenticatedUsersSid = new(WellKnownSidType.AuthenticatedUserSid, null);
    private static readonly SecurityIdentifier EveryoneSid = new(WellKnownSidType.WorldSid, null);
    private const string TrustedInstallerSddlSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    private static DirectorySecurity BuildProtectedProgramFilesAcl()
    {
        // Mirrors real Windows C:\Program Files\CarbonVPN + inherit-only CREATOR OWNER GA ACE.
        DirectorySecurity sec = new();
        sec.SetSecurityDescriptorSddlForm(
            $"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICIIO;GA;;;CO)");
        return sec;
    }

    [Fact]
    public void SetAutostart_UserWritablePortableDirectory_ThrowsClearRussianErrorWithoutTouchingScheduler()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"cvpn_autostart_lpe_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string fakeExe = Path.Combine(tempDir, "CarbonVPN.exe");
            File.WriteAllBytes(fakeExe, [0x4D, 0x5A]);

            InvalidOperationException ex = Assert.Throws<InvalidOperationException>(
                () => AutostartService.SetAutostart(enabled: true, startMinimized: true, executablePath: fakeExe));

            Assert.Equal(AutostartService.UnsafePathErrorMessage, ex.Message);
            Assert.Contains("Program Files", ex.Message, StringComparison.Ordinal);
            Assert.Contains("portable", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("relative\\CarbonVPN.exe")]
    [InlineData(@"\\fileserver\share\CarbonVPN\CarbonVPN.exe")]
    [InlineData(@"\\?\UNC\fileserver\share\CarbonVPN.exe")]
    [InlineData(@"C:\Path\That\Does\Not\Exist\CarbonVPN.exe")]
    public void SetAutostart_InvalidMissingOrUncPath_ThrowsClearRussianError(string badPath)
    {
        InvalidOperationException ex = Assert.Throws<InvalidOperationException>(
            () => AutostartService.SetAutostart(enabled: true, startMinimized: true, executablePath: badPath));

        Assert.Equal(AutostartService.InvalidPathErrorMessage, ex.Message);
    }

    [Fact]
    public void ValidateElevatedExecutablePath_SystemProtectedBinary_ReturnsTrue()
    {
        // System32\cmd.exe is guaranteed to exist on Windows 10/11 and CI runners with TrustedInstaller/Admin-only write ACLs.
        string protectedExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        bool valid = AutostartService.ValidateElevatedExecutablePath(protectedExe, out string error);

        Assert.True(valid, error);
        Assert.Equal(string.Empty, error);
    }

    [Fact]
    public void ValidateElevatedExecutablePath_DirectoryJunction_IsRejected()
    {
        string root = Path.Combine(Path.GetTempPath(), $"cvpn_junc_{Guid.NewGuid():N}");
        string target = Path.Combine(root, "target");
        string junction = Path.Combine(root, "link");
        Directory.CreateDirectory(target);
        try
        {
            string exeInTarget = Path.Combine(target, "CarbonVPN.exe");
            File.WriteAllBytes(exeInTarget, [0x4D, 0x5A]);

            using Process? mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{target}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            Assert.NotNull(mklink);
            mklink.WaitForExit(5000);
            Assert.Equal(0, mklink.ExitCode);

            string exeViaJunction = Path.Combine(junction, "CarbonVPN.exe");
            bool valid = AutostartService.ValidateElevatedExecutablePath(exeViaJunction, out string error);
            Assert.False(valid);
            Assert.Equal(AutostartService.UnsafePathErrorMessage, error);
        }
        finally
        {
            try
            {
                if (Directory.Exists(junction)) Directory.Delete(junction, recursive: false);
                if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
            }
            catch { }
        }
    }

    [Fact]
    public void IsSecurityDescriptorSafeForElevation_ProtectedProgramFilesAcl_ReturnsTrue()
    {
        DirectorySecurity sec = BuildProtectedProgramFilesAcl();

        bool safe = AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out string? reason);

        Assert.True(safe, reason);
        Assert.Null(reason);
    }

    [Fact]
    public void IsSecurityDescriptorSafeForElevation_WindowsDriveRootDefaultAcl_AllowedOnlyForDriveRoot()
    {
        // Mirrors real Windows C:\ ACL: TrustedInstaller owner, Authenticated Users CreateDirectories (0x4)
        // plus inherit-only generic R/W/X (0xE0000000), Users ReadAndExecute.
        DirectorySecurity sec = new();
        sec.SetSecurityDescriptorSddlForm(
            $"O:{TrustedInstallerSddlSid}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;;0x4;;;AU)(A;OICIIO;0xe0000000;;;AU)");

        Assert.True(AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: true, out _));
        Assert.False(AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out _));
    }

    [Fact]
    public void IsSecurityDescriptorSafeForElevation_NonAdminOwnerEvenWithRestrictedDacl_IsRejected()
    {
        DirectorySecurity sec = BuildProtectedProgramFilesAcl();
        sec.SetOwner(UsersSid);

        bool safe = AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out string? reason);

        Assert.False(safe);
        Assert.Contains("owner", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(FileSystemRights.WriteData)]
    [InlineData(FileSystemRights.AppendData)]
    [InlineData(FileSystemRights.Delete)]
    [InlineData(FileSystemRights.DeleteSubdirectoriesAndFiles)]
    [InlineData(FileSystemRights.ChangePermissions)]
    [InlineData(FileSystemRights.TakeOwnership)]
    [InlineData(FileSystemRights.Modify)]
    [InlineData(FileSystemRights.FullControl)]
    public void IsSecurityDescriptorSafeForElevation_UnprivilegedWriteRights_AreRejected(FileSystemRights dangerousRight)
    {
        foreach (SecurityIdentifier unprivileged in new[] { UsersSid, AuthenticatedUsersSid, EveryoneSid })
        {
            DirectorySecurity sec = BuildProtectedProgramFilesAcl();
            sec.AddAccessRule(new FileSystemAccessRule(unprivileged, dangerousRight,
                InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));

            bool safe = AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out string? reason);

            Assert.False(safe);
            Assert.NotNull(reason);
        }
    }

    [Theory]
    [InlineData("GW", "BU")]
    [InlineData("GA", "BU")]
    [InlineData("GW", "AU")]
    [InlineData("GA", "WD")]
    public void IsSecurityDescriptorSafeForElevation_UnprivilegedGenericWriteRights_AreRejected(string genericRight, string trustee)
    {
        DirectorySecurity sec = new();
        sec.SetSecurityDescriptorSddlForm(
            $"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;{genericRight};;;{trustee})");

        bool safe = AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out string? reason);

        Assert.False(safe);
        Assert.NotNull(reason);
    }

    [Fact]
    public void IsSecurityDescriptorSafeForElevation_EmptyDacl_FailsClosed()
    {
        DirectorySecurity sec = new();
        sec.SetOwner(AdminsSid);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        bool safe = AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out string? reason);

        Assert.False(safe);
        Assert.Contains("DACL", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void IsSecurityDescriptorSafeForElevation_DenyAceForUsers_DoesNotCauseFalseRejection()
    {
        DirectorySecurity sec = BuildProtectedProgramFilesAcl();
        sec.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.Write,
            InheritanceFlags.None, PropagationFlags.None, AccessControlType.Deny));

        Assert.True(AutostartService.IsSecurityDescriptorSafeForElevation(sec, isDriveRoot: false, out _));
    }

    [Fact]
    public void SchtasksPathIsQualifiedUnderSystemDirectory()
    {
        string path = AutostartService.SchtasksPath;
        Assert.True(Path.IsPathFullyQualified(path));
        Assert.StartsWith(Environment.SystemDirectory, path, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("schtasks.exe", Path.GetFileName(path), ignoreCase: true);
        Assert.True(File.Exists(path));

        // Unprivileged call to elevated self-helper must fail closed with ERROR_ELEVATION_REQUIRED (740) or ACCESS_DENIED (5).
        int rc = AutostartService.ApplyElevatedTaskFromTrustedSelf(startMinimized: true);
        Assert.True(rc is 740 or 5, $"Expected 740 or 5 for untrusted/unprivileged self-apply, got {rc}");
    }

    [Fact]
    public void SchtasksQueryClassificationDistinguishesNotFoundFromAccessDeniedAndDecodesConsoleBytes()
    {
        Assert.Equal(AutostartService.TaskQueryStatus.Found,
            AutostartService.ClassifyTaskQuery(0, xml: true, "<Task></Task>", ""));
        Assert.Equal(AutostartService.TaskQueryStatus.Failed,
            AutostartService.ClassifyTaskQuery(0, xml: true, "not xml", ""));
        Assert.Equal(AutostartService.TaskQueryStatus.NotFound,
            AutostartService.ClassifyTaskQuery(1, xml: false, "", "ERROR: The system cannot find the file specified."));
        Assert.Equal(AutostartService.TaskQueryStatus.Failed,
            AutostartService.ClassifyTaskQuery(1, xml: false, "", "ERROR: Access is denied."));
        Assert.Equal(AutostartService.TaskQueryStatus.Failed,
            AutostartService.ClassifyTaskQuery(1, xml: false, "", "ERROR: Task Scheduler service is not available."));

        // UTF-8 BOM, UTF-16 LE BOM, and raw UTF-8 decode cleanly without replacement chars.
        byte[] utf16 = [0xFF, 0xFE, .. System.Text.Encoding.Unicode.GetBytes("<Task>Тест</Task>")];
        Assert.Equal("<Task>Тест</Task>", AutostartService.DecodeConsoleBytes(utf16));
        byte[] utf8 = System.Text.Encoding.UTF8.GetBytes("Ошибка доступа");
        Assert.Equal("Ошибка доступа", AutostartService.DecodeConsoleBytes(utf8));
    }
}
