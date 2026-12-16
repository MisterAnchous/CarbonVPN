using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;
using CarbonVPN.Core.Localization;
using CarbonVPN.Protection;
using Microsoft.Win32;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Manages CarbonVPN's elevated Windows Task Scheduler logon task ("CarbonVPN")
/// so TUN starts silently without UAC prompts at sign-in, while cleaning up any legacy HKCU Run entry.
/// </summary>
public static class AutostartService
{
    private const string TaskName = "CarbonVPN";
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "CarbonVPN";

    internal static string SchtasksPath => Path.Combine(Environment.SystemDirectory, "schtasks.exe");

    internal static string UnsafePathErrorMessage => AppLocalization.T("autostart.portableNotSupported");

    internal static string InvalidPathErrorMessage => AppLocalization.T("autostart.exeInvalid");

    private static readonly SecurityIdentifier LocalSystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier BuiltinAdministratorsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier TrustedInstallerSid = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private const uint GenericAllMask = 0x10000000u;
    private const uint GenericWriteMask = 0x40000000u;

    private const uint FullWriteRightsMask =
        (uint)(FileSystemRights.WriteData
               | FileSystemRights.AppendData
               | FileSystemRights.WriteExtendedAttributes
               | FileSystemRights.WriteAttributes
               | FileSystemRights.DeleteSubdirectoriesAndFiles
               | FileSystemRights.Delete
               | FileSystemRights.ChangePermissions
               | FileSystemRights.TakeOwnership)
        | GenericWriteMask
        | GenericAllMask;

    // Standard Windows drive roots (e.g. C:\) grant Authenticated Users AppendData (CreateDirectories)
    // for creating new top-level folders, which cannot modify, rename, or replace protected directories.
    private const uint DriveRootWriteRightsMask =
        (uint)(FileSystemRights.WriteData
               | FileSystemRights.WriteExtendedAttributes
               | FileSystemRights.WriteAttributes
               | FileSystemRights.DeleteSubdirectoriesAndFiles
               | FileSystemRights.Delete
               | FileSystemRights.ChangePermissions
               | FileSystemRights.TakeOwnership)
        | GenericWriteMask
        | GenericAllMask;

    public static (bool Enabled, bool StartMinimized) GetStatus()
    {
        try
        {
            if (TryQueryTaskXml(out string xml))
            {
                XDocument doc = XDocument.Parse(xml);
                XElement? taskEnabled = doc.Descendants()
                    .FirstOrDefault(e => e.Name.LocalName == "Settings")
                    ?.Elements()
                    .FirstOrDefault(e => e.Name.LocalName == "Enabled");
                if (taskEnabled is not null &&
                    string.Equals(taskEnabled.Value.Trim(), "false", StringComparison.OrdinalIgnoreCase))
                {
                    return (false, true);
                }

                XElement? triggerEnabled = doc.Descendants()
                    .FirstOrDefault(e => e.Name.LocalName == "LogonTrigger")
                    ?.Elements()
                    .FirstOrDefault(e => e.Name.LocalName == "Enabled");
                if (triggerEnabled is not null &&
                    string.Equals(triggerEnabled.Value.Trim(), "false", StringComparison.OrdinalIgnoreCase))
                {
                    return (false, true);
                }

                string args = doc.Descendants()
                    .FirstOrDefault(e => e.Name.LocalName == "Arguments")
                    ?.Value ?? string.Empty;
                bool minimized = args.Contains("--minimized", StringComparison.OrdinalIgnoreCase);
                return (true, minimized);
            }
        }
        catch
        {
            // Fall through to legacy HKCU Run check.
        }

        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            string? val = key?.GetValue(ValueName) as string;
            if (string.IsNullOrWhiteSpace(val))
            {
                return (false, true);
            }

            bool minimized = val.Contains("--minimized", StringComparison.OrdinalIgnoreCase);
            return (true, minimized);
        }
        catch
        {
            return (false, true);
        }
    }

    public static void SetAutostart(
        bool enabled,
        bool startMinimized,
        string? executablePath = null,
        bool useServiceMode = false,
        bool unprivilegedUserMode = false)
    {
        if (!enabled)
        {
            RemoveLegacyRunEntry();
            if (!unprivilegedUserMode && TaskExists())
            {
                RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            }
            return;
        }

        string exePath = executablePath
            ?? Environment.ProcessPath
            ?? throw new InvalidOperationException(InvalidPathErrorMessage);

        if (unprivilegedUserMode)
        {
            if (!ValidateBasicLocalExecutablePath(exePath, out string basicError))
            {
                throw new InvalidOperationException(basicError);
            }

            // System Proxy mode never elevates and never touches a privileged service,
            // so a standard per-user HKCU\Run entry has zero privilege-escalation surface.
            WriteUserRunEntry(BuildRunCommandLine(Path.GetFullPath(exePath), startMinimized));
            return;
        }

        if (!ValidateElevatedExecutablePath(exePath, out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        string normalizedExePath = Path.GetFullPath(exePath);

        if (useServiceMode)
        {
            // With the CarbonVPN Windows service running at boot, the UI starts silently
            // as a standard user via HKCU\Run — zero UAC prompts and no elevated WebView2.
            WriteUserRunEntry(BuildRunCommandLine(normalizedExePath, startMinimized));
            if (TaskExists())
            {
                RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            }
            return;
        }

        RemoveLegacyRunEntry();

        if (!IsAdministrator())
        {
            // Eliminate TOCTOU between writing a task XML in %TEMP% and invoking schtasks.exe via UAC:
            // elevate the validated protected CarbonVPN.exe itself so the XML is written inside an
            // Admins/SYSTEM-only directory after elevation.
            RunElevatedAutostartHelper(normalizedExePath, startMinimized);
            return;
        }

        string xml = BuildTaskXml(normalizedExePath, startMinimized, elevated: true);
        string protectedDir = CreateProtectedAutostartTempDirectory();
        string protectedXml = Path.Combine(protectedDir, "task.xml");
        try
        {
            File.WriteAllText(protectedXml, xml, new UnicodeEncoding(bigEndian: false, byteOrderMark: true));
            RunSchtasks($"/Create /TN \"{TaskName}\" /XML \"{protectedXml}\" /F");
        }
        finally
        {
            try
            {
                if (Directory.Exists(protectedDir))
                {
                    Directory.Delete(protectedDir, recursive: true);
                }
            }
            catch
            {
                // Best-effort protected temp XML cleanup.
            }
        }
    }

    public static int ApplyElevatedTaskFromTrustedSelf(bool startMinimized)
    {
        if (!IsAdministrator())
        {
            return 740;
        }

        string? selfPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(selfPath) || !ValidateElevatedExecutablePath(selfPath, out _))
        {
            return 5;
        }

        SetAutostart(
            enabled: true,
            startMinimized: startMinimized,
            executablePath: selfPath,
            useServiceMode: false,
            unprivilegedUserMode: false);
        return 0;
    }

    private static void RunElevatedAutostartHelper(string trustedExePath, bool startMinimized)
    {
        string args = startMinimized ? "--set-autostart-task --minimized" : "--set-autostart-task";
        try
        {
            using Process? proc = Process.Start(new ProcessStartInfo(trustedExePath, args)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Environment.SystemDirectory,
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException(AppLocalization.T("autostart.schedulerLaunchFailed"));

            if (!proc.WaitForExit(15000))
            {
                throw new TimeoutException(AppLocalization.T("autostart.schedulerLaunchFailed"));
            }

            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException(
                    AppLocalization.F("autostart.taskFailedCode", proc.ExitCode));
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException(
                AppLocalization.T("autostart.uacCancelled"),
                ex);
        }
    }

    private static string CreateProtectedAutostartTempDirectory()
    {
        string dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            $"CarbonVPN-task-{Guid.NewGuid():N}");
        DirectorySecurity sec = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
        FileSystemAclExtensions.CreateDirectory(sec, dir);
        DirectorySecurity actual = new DirectoryInfo(dir).GetAccessControl();
        if (!CorePipeSecurity.IsProtectedDirectorySecurityTrusted(actual, out string? reason))
        {
            try { Directory.Delete(dir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Trace.TraceWarning("Temporary file cleanup failed ({0})", ex.GetType().Name);
            }
            throw new UnauthorizedAccessException($"Protected autostart directory failed ACL check: {reason}");
        }
        return dir;
    }

    internal static string BuildRunCommandLine(string exePath, bool startMinimized)
    {
        string args = startMinimized ? "--start-on-launch --minimized" : "--start-on-launch";
        return $"\"{exePath}\" {args}";
    }

    internal static bool ValidateBasicLocalExecutablePath(string? exePath, out string errorMessage)
    {
        errorMessage = string.Empty;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        string trimmed = exePath.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
            !Path.IsPathFullyQualified(trimmed))
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        string fullExePath;
        try
        {
            fullExePath = Path.GetFullPath(trimmed);
        }
        catch
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        if (fullExePath.Length < 4 ||
            !char.IsAsciiLetter(fullExePath[0]) ||
            fullExePath[1] != ':' ||
            fullExePath[2] != '\\' ||
            !File.Exists(fullExePath))
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        return true;
    }

    /// <summary>
    /// Verifies that an executable intended for a HighestAvailable scheduled task resides
    /// on a local NTFS path whose file, install directory, companion runtime assets, and
    /// ancestor directories cannot be modified or redirected by unprivileged users.
    /// </summary>
    internal static bool ValidateElevatedExecutablePath(string? exePath, out string errorMessage)
    {
        errorMessage = string.Empty;
        if (string.IsNullOrWhiteSpace(exePath))
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        string trimmed = exePath.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal) ||
            trimmed.StartsWith("//", StringComparison.Ordinal) ||
            !Path.IsPathFullyQualified(trimmed))
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        string fullExePath;
        try
        {
            fullExePath = Path.GetFullPath(trimmed);
        }
        catch
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        if (fullExePath.Length < 4 ||
            !char.IsAsciiLetter(fullExePath[0]) ||
            fullExePath[1] != ':' ||
            fullExePath[2] != '\\')
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        string? installDir = Path.GetDirectoryName(fullExePath);
        if (string.IsNullOrWhiteSpace(installDir) ||
            !File.Exists(fullExePath) ||
            !Directory.Exists(installDir))
        {
            errorMessage = InvalidPathErrorMessage;
            return false;
        }

        try
        {
            if (!IsFileSafeForElevation(fullExePath))
            {
                errorMessage = UnsafePathErrorMessage;
                return false;
            }

            DirectoryInfo? current = new(installDir);
            while (current is not null)
            {
                if ((current.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    errorMessage = UnsafePathErrorMessage;
                    return false;
                }

                bool isDriveRoot = current.Parent is null;
                DirectorySecurity dirSecurity = current.GetAccessControl();
                if (!IsSecurityDescriptorSafeForElevation(dirSecurity, isDriveRoot, out _))
                {
                    errorMessage = UnsafePathErrorMessage;
                    return false;
                }

                current = current.Parent;
            }

            foreach (string subDirName in new[] { "runtime", "guard", "wwwroot" })
            {
                string subDirPath = Path.Combine(installDir, subDirName);
                if (!Directory.Exists(subDirPath))
                {
                    continue;
                }

                DirectoryInfo subDir = new(subDirPath);
                if ((subDir.Attributes & FileAttributes.ReparsePoint) != 0 ||
                    !IsSecurityDescriptorSafeForElevation(subDir.GetAccessControl(), isDriveRoot: false, out _))
                {
                    errorMessage = UnsafePathErrorMessage;
                    return false;
                }
            }

            foreach (string companionFile in new[]
                     {
                         Path.Combine(installDir, "runtime", "mihomo.exe"),
                         Path.Combine(installDir, "guard", "CarbonVPN.Guard.exe"),
                         Path.Combine(installDir, "CarbonVPN.Guard.dll")
                     })
            {
                if (File.Exists(companionFile) && !IsFileSafeForElevation(companionFile))
                {
                    errorMessage = UnsafePathErrorMessage;
                    return false;
                }
            }

            return true;
        }
        catch
        {
            errorMessage = UnsafePathErrorMessage;
            return false;
        }
    }

    private static bool IsFileSafeForElevation(string filePath)
    {
        FileInfo fileInfo = new(filePath);
        if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            return false;
        }

        FileSecurity fileSecurity = fileInfo.GetAccessControl();
        return IsSecurityDescriptorSafeForElevation(fileSecurity, isDriveRoot: false, out _);
    }

    internal static bool IsSecurityDescriptorSafeForElevation(
        FileSystemSecurity security,
        bool isDriveRoot,
        out string? reason)
    {
        reason = null;
        SecurityIdentifier? owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (!IsTrustedPrivilegedSid(owner))
        {
            reason = $"untrusted owner: {owner?.Value ?? "<null>"}";
            return false;
        }

        AuthorizationRuleCollection rules = security.GetAccessRules(
            includeExplicit: true,
            includeInherited: true,
            typeof(SecurityIdentifier));

        // Fail closed on an empty/null DACL (a null DACL in Windows grants Everyone full access).
        if (rules.Count == 0)
        {
            reason = "empty DACL";
            return false;
        }

        uint forbiddenMask = isDriveRoot ? DriveRootWriteRightsMask : FullWriteRightsMask;

        foreach (AuthorizationRule rule in rules)
        {
            if (rule is not FileSystemAccessRule fsRule ||
                fsRule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if ((fsRule.PropagationFlags & PropagationFlags.InheritOnly) != 0)
            {
                continue;
            }

            uint rights = unchecked((uint)(int)fsRule.FileSystemRights);
            if ((rights & forbiddenMask) == 0)
            {
                continue;
            }

            SecurityIdentifier? sid = fsRule.IdentityReference as SecurityIdentifier;
            if (!IsTrustedPrivilegedSid(sid))
            {
                reason = $"unprivileged write access for {sid?.Value ?? fsRule.IdentityReference.Value} (0x{rights:X8})";
                return false;
            }
        }

        return true;
    }

    private static bool IsTrustedPrivilegedSid(SecurityIdentifier? sid) =>
        sid is not null &&
        (sid.Equals(LocalSystemSid) ||
         sid.Equals(BuiltinAdministratorsSid) ||
         sid.Equals(TrustedInstallerSid));

    internal static string BuildTaskXml(string exePath, bool startMinimized, bool elevated = true)
    {
        string workDir = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory;
        string args = startMinimized ? "--start-on-launch --minimized" : "--start-on-launch";
        string runLevel = elevated ? "HighestAvailable" : "LeastPrivilege";

        string userId;
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            userId = identity.User?.Value ?? identity.Name;
        }
        catch
        {
            userId = Environment.UserName;
        }

        string escapedUser = SecurityElement.Escape(userId) ?? string.Empty;
        string escapedExe = SecurityElement.Escape(exePath) ?? string.Empty;
        string escapedArgs = SecurityElement.Escape(args) ?? string.Empty;
        string escapedWorkDir = SecurityElement.Escape(workDir) ?? string.Empty;

        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>CarbonVPN background TUN autostart</Description>
                <URI>\{TaskName}</URI>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                  <UserId>{escapedUser}</UserId>
                </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>{escapedUser}</UserId>
                  <LogonType>InteractiveToken</LogonType>
                  <RunLevel>{runLevel}</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>true</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <IdleSettings>
                  <StopOnIdleEnd>false</StopOnIdleEnd>
                  <RestartOnIdle>false</RestartOnIdle>
                </IdleSettings>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <RunOnlyIfIdle>false</RunOnlyIfIdle>
                <WakeToRun>false</WakeToRun>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>7</Priority>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>{escapedExe}</Command>
                  <Arguments>{escapedArgs}</Arguments>
                  <WorkingDirectory>{escapedWorkDir}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    private static void WriteUserRunEntry(string commandLine)
    {
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true)
            ?? throw new InvalidOperationException(AppLocalization.T("autostart.regOpenFailed"));
        key.SetValue(ValueName, commandLine, RegistryValueKind.String);
    }

    private static void RemoveLegacyRunEntry()
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
            key?.DeleteValue(ValueName, throwOnMissingValue: false);
        }
        catch
        {
            // Best-effort cleanup of legacy Run entry.
        }
    }

    private static bool TaskExists()
    {
        try
        {
            using Process proc = new()
            {
                StartInfo = new ProcessStartInfo(SchtasksPath, $"/Query /TN \"{TaskName}\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = Environment.SystemDirectory,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                }
            };
            proc.Start();
            proc.WaitForExit(5000);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryQueryTaskXml(out string xml)
    {
        xml = string.Empty;
        using Process proc = new()
        {
            StartInfo = new ProcessStartInfo(SchtasksPath, $"/Query /TN \"{TaskName}\" /XML")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Environment.SystemDirectory,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }
        };
        proc.Start();
        string output = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit(5000);
        if (proc.ExitCode == 0 && output.Contains("<Task", StringComparison.OrdinalIgnoreCase))
        {
            xml = output;
            return true;
        }

        return false;
    }

    private static void RunSchtasks(string arguments)
    {
        if (IsAdministrator())
        {
            using Process proc = new()
            {
                StartInfo = new ProcessStartInfo(SchtasksPath, arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = Environment.SystemDirectory,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                }
            };
            proc.Start();
            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(15000);
            if (proc.ExitCode != 0)
            {
                string detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
                throw new InvalidOperationException(
                    AppLocalization.F("autostart.taskFailedDetail", proc.ExitCode, detail.Trim()));
            }

            return;
        }

        try
        {
            using Process? proc = Process.Start(new ProcessStartInfo(SchtasksPath, arguments)
            {
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = Environment.SystemDirectory,
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException(AppLocalization.T("autostart.schedulerLaunchFailed"));

            proc.WaitForExit(15000);
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException(
                    AppLocalization.F("autostart.taskFailedCode", proc.ExitCode));
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException(
                AppLocalization.T("autostart.uacCancelled"),
                ex);
        }
    }

    private static bool IsAdministrator()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}
