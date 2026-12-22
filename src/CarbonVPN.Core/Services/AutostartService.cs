using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;
using CarbonVPN.Core.Localization;
using CarbonVPN.Protection;
using Microsoft.Win32;

namespace CarbonVPN.Core.Services;

internal sealed record AutostartRegistration(string Status, bool Minimized = true,
    string? PreviousPath = null, string? PreviousVersion = null)
{
    internal bool IsCurrent => Status == "current";
    internal bool IsOther => Status is "otherRun" or "otherTask";
}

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

    internal static bool RunEntryMatchesExecutable(string? command, string exe, out bool minimized)
    {
        minimized = false;
        if (string.IsNullOrWhiteSpace(command)) return false;
        minimized = string.Equals(command, BuildRunCommandLine(exe, true), StringComparison.OrdinalIgnoreCase);
        return minimized || string.Equals(command, BuildRunCommandLine(exe, false), StringComparison.OrdinalIgnoreCase);
    }

    internal static bool TaskMatchesCurrentUserAndExecutable(string xml, string exe, out bool minimized)
    {
        minimized = false;
        try
        {
            XDocument doc = XDocument.Parse(xml);
            if (doc.Root?.Name.LocalName != "Task" ||
                doc.Descendants().SingleOrDefault(e => e.Name.LocalName == "Actions")?.Elements().SingleOrDefault()?.Name.LocalName != "Exec" ||
                doc.Descendants().SingleOrDefault(e => e.Name.LocalName == "Triggers")?.Elements().SingleOrDefault()?.Name.LocalName != "LogonTrigger")
                return false;
            XElement? trigger = doc.Descendants().SingleOrDefault(e => e.Name.LocalName == "LogonTrigger");
            XElement? principal = doc.Descendants().SingleOrDefault(e => e.Name.LocalName == "Principal");
            XElement? action = doc.Descendants().SingleOrDefault(e => e.Name.LocalName == "Exec");
            if (trigger is null || principal is null || action is null) return false;
            string? Child(XElement element, string name) => element.Elements().SingleOrDefault(e => e.Name.LocalName == name)?.Value.Trim();
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            string? sid = identity.User?.Value;
            bool UserMatches(string? value)
            {
                if (string.IsNullOrWhiteSpace(value) || sid is null) return false;
                try { return ((SecurityIdentifier)new NTAccount(value).Translate(typeof(SecurityIdentifier))).Value == sid; }
                catch { return string.Equals(value, sid, StringComparison.OrdinalIgnoreCase); }
            }
            if (!UserMatches(Child(trigger, "UserId")) || !UserMatches(Child(principal, "UserId"))) return false;
            if (!string.Equals(Child(action, "Command")?.Trim('"'), exe, StringComparison.OrdinalIgnoreCase)) return false;
            if (string.Equals(Child(trigger, "Enabled"), "false", StringComparison.OrdinalIgnoreCase)) return false;
            XElement? settings = doc.Descendants().SingleOrDefault(e => e.Name.LocalName == "Settings");
            if (settings is null || string.Equals(Child(settings, "Enabled"), "false", StringComparison.OrdinalIgnoreCase)) return false;
            string args = Child(action, "Arguments") ?? string.Empty;
            return RunEntryMatchesExecutable($"\"{exe}\" {args}", exe, out minimized);
        }
        catch { return false; }
    }

    internal static AutostartRegistration ReadRegistration()
    {
        if (string.IsNullOrEmpty(Environment.ProcessPath)) return new("unavailable");
        try
        {
            using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            object? run = key?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (run != null && (run is not string || key!.GetValueKind(ValueName) != RegistryValueKind.String))
                return new("conflict");
            bool task = TryQueryTaskXml(out string xml);
            if (!task && TaskExists()) return new("unavailable");
            return Describe(Environment.ProcessPath, run as string, task ? xml : null, OtherVersion);
        }
        catch { return new("unavailable"); }
    }

    internal static AutostartRegistration Describe(string exe, string? run, string? taskXml,
        Func<string, string?> otherVersion)
    {
        if (taskXml == null && run == null) return new("off");
        if (taskXml != null && run != null) return new("conflict");
        string path;
        bool minimized;
        if (taskXml != null)
        {
            if (TaskMatchesCurrentUserAndExecutable(taskXml, exe, out minimized)) return new("current", minimized);
            try
            {
                var xml = XDocument.Parse(taskXml);
                string? Field(string name) => xml.Descendants().SingleOrDefault(e => e.Name.LocalName == name)?.Value.Trim();
                path = Field("Command")?.Trim('"') ?? "";
                if (Field("Description") != "CarbonVPN background TUN autostart" ||
                    !TaskMatchesCurrentUserAndExecutable(taskXml, path, out minimized) ||
                    !string.Equals(Path.GetDirectoryName(path), Field("WorkingDirectory"), StringComparison.OrdinalIgnoreCase))
                    return new("conflict");
            }
            catch { return new("conflict"); }
        }
        else
        {
            if (RunEntryMatchesExecutable(run, exe, out minimized)) return new("current", minimized);
            int end = run!.IndexOf('"', Math.Min(1, run.Length));
            if (end < 2) return new("conflict");
            path = run[1..end];
            if (!RunEntryMatchesExecutable(run, path, out minimized)) return new("conflict");
        }
        if (!Path.IsPathFullyQualified(path) || path.StartsWith(@"\\", StringComparison.Ordinal) ||
            !string.Equals(Path.GetFileName(path), "CarbonVPN.exe", StringComparison.OrdinalIgnoreCase) ||
            otherVersion(path) is not { } version)
            return new("conflict");
        return new(taskXml == null ? "otherRun" : "otherTask", minimized, path, version);
    }

    internal static string? OtherVersion(string path)
    {
        // Inspect only version resources in a local installation. Never execute
        // another copy or load assemblies from it to decide ownership.
        if (!ValidateBasicLocalExecutablePath(path, out _) ||
            !string.Equals(path, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase) ||
            new DriveInfo(Path.GetPathRoot(path)!).DriveType != DriveType.Fixed ||
            (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return null;
        string folder = Path.GetDirectoryName(path)!;
        if (!File.Exists(Path.Combine(folder, "CarbonVPN.Core.dll")) ||
            !File.Exists(Path.Combine(folder, "wwwroot", "index.html"))) return null;
        var info = FileVersionInfo.GetVersionInfo(path);
        var app = FileVersionInfo.GetVersionInfo(Path.Combine(folder, "CarbonVPN.dll"));
        if (info.ProductName != "CarbonVPN" || info.CompanyName != "MisterAnchous" ||
            info.OriginalFilename != "CarbonVPN.dll" || app.CompanyName != info.CompanyName ||
            app.ProductName != info.ProductName || app.FileVersion != info.FileVersion) return null;
        return $"{info.FileMajorPart}.{info.FileMinorPart}.{info.FileBuildPart}";
    }

    // Migrations only target a normal, current-user Run entry. Neither the old
    // path nor any executable name is accepted from the WebView.
    internal static void MoveToCurrent(AutostartRegistration expected, bool useServiceMode, bool systemProxy)
    {
        string? exe = Environment.ProcessPath;
        if (!expected.IsOther || exe == null || !ValidateBasicLocalExecutablePath(exe, out _) ||
            !systemProxy && (!useServiceMode || !ValidateElevatedExecutablePath(exe, out _)) ||
            systemProxy && expected.Status == "otherTask")
            throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
        string? ReadRun()
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
            return key?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        }
        MoveVerified(expected, exe, ReadRegistration, ReadRun, WriteUserRunEntry, RemoveLegacyRunEntry, () =>
        {
            if (!TryQueryTaskXml(out string xml) || Describe(exe, null, xml, OtherVersion) != expected)
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
            RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
        });
    }

    internal static void MoveVerified(AutostartRegistration expected, string exe, Func<AutostartRegistration> read,
        Func<string?> readRun, Action<string> write, Action clearRun, Action removeTask)
    {
        if (!expected.IsOther || expected.PreviousPath == null || read() != expected)
            throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));

        string command = BuildRunCommandLine(exe, expected.Minimized);
        write(command);
        try
        {
            if (readRun() != command)
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
            if (expected.Status == "otherTask") removeTask();
            var result = read();
            if (!result.IsCurrent || result.Minimized != expected.Minimized)
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
        }
        catch
        {
            // Do not roll back over someone else's concurrent change. If the
            // previous task was already removed, keep the verified Run entry.
            if (readRun() != command) throw;
            if (expected.Status == "otherRun") write(BuildRunCommandLine(expected.PreviousPath, expected.Minimized));
            else if (read().Status == "conflict") clearRun();
            else throw new InvalidOperationException(AppLocalization.T("autostart.rollbackFailed"));
            if (read() != expected)
                throw new InvalidOperationException(AppLocalization.T("autostart.rollbackFailed"));
            throw;
        }
    }

    public static void SetAutostart(
        bool enabled,
        bool startMinimized,
        string? executablePath = null,
        bool useServiceMode = false,
        bool unprivilegedUserMode = false)
    {
        string? currentExe = executablePath ?? Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe)) throw new InvalidOperationException(InvalidPathErrorMessage);
        if (!enabled)
        {
            EnsureEntriesOwned(currentExe);
            if (unprivilegedUserMode && TaskExists())
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
            if (!unprivilegedUserMode && TaskExists())
            {
                RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            }
            RemoveLegacyRunEntry();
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

            EnsureEntriesOwned(exePath);
            if (TaskExists()) throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));

            // System Proxy mode never elevates and never touches a privileged service,
            // so a standard per-user HKCU\Run entry has zero privilege-escalation surface.
            WriteUserRunEntry(BuildRunCommandLine(Path.GetFullPath(exePath), startMinimized));
            return;
        }

        if (!ValidateElevatedExecutablePath(exePath, out string validationError))
        {
            throw new InvalidOperationException(validationError);
        }

        EnsureEntriesOwned(exePath);
        string normalizedExePath = Path.GetFullPath(exePath);

        if (useServiceMode)
        {
            // With the CarbonVPN Windows service running at boot, the UI starts silently
            // as a standard user via HKCU\Run — zero UAC prompts and no elevated WebView2.
            SetServiceStartup(BuildRunCommandLine(normalizedExePath, startMinimized), TaskExists(),
                WriteUserRunEntry, RemoveLegacyRunEntry, () => RunSchtasks($"/Delete /TN \"{TaskName}\" /F"));
            return;
        }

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
            RemoveLegacyRunEntry();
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

    internal static void SetServiceStartup(string command, bool replacingTask, Action<string> writeRun,
        Action removeRun, Action deleteTask)
    {
        writeRun(command);
        if (!replacingTask) return;
        try { deleteTask(); }
        catch (Exception failure)
        {
            try { removeRun(); }
            catch (Exception rollback)
            {
                throw new InvalidOperationException(AppLocalization.T("autostart.rollbackFailed"),
                    new AggregateException(failure, rollback));
            }
            throw;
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
                         Path.Combine(installDir, "CarbonVPN.Guard.dll"),
                         Path.Combine(installDir, "CarbonVPN.dll"),
                         Path.Combine(installDir, "CarbonVPN.Core.dll"),
                         Path.Combine(installDir, "CarbonVPN.deps.json"),
                         Path.Combine(installDir, "CarbonVPN.runtimeconfig.json")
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

    private static void EnsureEntriesOwned(string exe)
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
        object? value = key?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is not null && (key!.GetValueKind(ValueName) != RegistryValueKind.String ||
            !RunEntryMatchesExecutable(value as string, exe, out _)))
            throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
        if (TaskExists())
        {
            if (!TryQueryTaskXml(out string xml) || !TaskMatchesCurrentUserAndExecutable(xml, exe, out _))
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
        }
    }

    private static void WriteUserRunEntry(string commandLine)
    {
        using RegistryKey key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true)
            ?? throw new InvalidOperationException(AppLocalization.T("autostart.regOpenFailed"));
        key.SetValue(ValueName, commandLine, RegistryValueKind.String);
    }

    private static void RemoveLegacyRunEntry()
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
        key?.DeleteValue(ValueName, throwOnMissingValue: false);
    }

    internal enum TaskQueryStatus { Found, NotFound, Failed }

    private static bool TaskExists()
    {
        return QueryTask(xml: false, out _) switch
        {
            TaskQueryStatus.Found => true,
            TaskQueryStatus.NotFound => false,
            _ => throw new InvalidOperationException(AppLocalization.T("autostart.schedulerLaunchFailed"))
        };
    }

    private static bool TryQueryTaskXml(out string xml)
    {
        return QueryTask(xml: true, out xml) switch
        {
            TaskQueryStatus.Found => true,
            TaskQueryStatus.NotFound => false,
            _ => throw new InvalidOperationException(AppLocalization.T("autostart.schedulerLaunchFailed"))
        };
    }

    private static TaskQueryStatus QueryTask(bool xml, out string output)
    {
        string arguments = $"/Query /TN \"{TaskName}\"" + (xml ? " /XML" : "");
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
        var stdoutTask = ReadAllBytesAsync(proc.StandardOutput.BaseStream);
        var stderrTask = ReadAllBytesAsync(proc.StandardError.BaseStream);
        if (!proc.WaitForExit(5000) || !Task.WaitAll([stdoutTask, stderrTask], 1000))
        {
            if (!proc.HasExited) proc.Kill();
            throw new TimeoutException(AppLocalization.T("autostart.schedulerLaunchFailed"));
        }
        output = DecodeConsoleBytes(stdoutTask.GetAwaiter().GetResult());
        string stderr = DecodeConsoleBytes(stderrTask.GetAwaiter().GetResult());
        return ClassifyTaskQuery(proc.ExitCode, xml, output, stderr);
    }

    internal static TaskQueryStatus ClassifyTaskQuery(int exitCode, bool xml, string stdout, string stderr)
    {
        if (exitCode == 0)
        {
            return !xml || stdout.Contains("<Task", StringComparison.OrdinalIgnoreCase)
                ? TaskQueryStatus.Found
                : TaskQueryStatus.Failed;
        }

        string detail = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
        if (ContainsAny(detail, AccessDeniedHints()))
        {
            return TaskQueryStatus.Failed;
        }

        return ContainsAny(detail, NotFoundHints())
            ? TaskQueryStatus.NotFound
            : TaskQueryStatus.Failed;
    }

    private static string[] AccessDeniedHints() =>
    [
        "access is denied",
        "0x80070005",
        new Win32Exception(5).Message.TrimEnd('.')
    ];

    private static string[] NotFoundHints() =>
    [
        "cannot find the file",
        "cannot find the path",
        "does not exist",
        "0x80070002",
        "0x80070003",
        new Win32Exception(2).Message.TrimEnd('.'),
        new Win32Exception(3).Message.TrimEnd('.')
    ];

    private static bool ContainsAny(string text, IEnumerable<string> needles)
    {
        foreach (string needle in needles)
        {
            if (!string.IsNullOrWhiteSpace(needle) &&
                text.Contains(needle, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static async Task<byte[]> ReadAllBytesAsync(Stream stream)
    {
        using MemoryStream ms = new();
        await stream.CopyToAsync(ms).ConfigureAwait(false);
        return ms.ToArray();
    }

    internal static string DecodeConsoleBytes(byte[] bytes)
    {
        if (bytes.Length == 0) return string.Empty;
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        try
        {
            return new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            // Windows console utilities (schtasks.exe) write redirected pipes using the OEM code page.
            int chars = MultiByteToWideChar(1 /* CP_OEMCP */, 0, bytes, bytes.Length, null, 0);
            if (chars > 0)
            {
                char[] buffer = new char[chars];
                if (MultiByteToWideChar(1 /* CP_OEMCP */, 0, bytes, bytes.Length, buffer, chars) > 0)
                    return new string(buffer);
            }
            return Encoding.UTF8.GetString(bytes);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int MultiByteToWideChar(
        uint codePage,
        uint flags,
        byte[] multiByteStr,
        int cbMultiByte,
        [Out] char[]? wideCharStr,
        int cchWideChar);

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
            var output = ReadAllBytesAsync(proc.StandardOutput.BaseStream);
            var error = ReadAllBytesAsync(proc.StandardError.BaseStream);
            if (!proc.WaitForExit(15000) || !Task.WaitAll([output, error], 1000))
                throw new TimeoutException(AppLocalization.T("autostart.schedulerLaunchFailed"));
            string stdout = DecodeConsoleBytes(output.GetAwaiter().GetResult());
            string stderr = DecodeConsoleBytes(error.GetAwaiter().GetResult());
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

            if (!proc.WaitForExit(15000)) throw new TimeoutException(AppLocalization.T("autostart.schedulerLaunchFailed"));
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
