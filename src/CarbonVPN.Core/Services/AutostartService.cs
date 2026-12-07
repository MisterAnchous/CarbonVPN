using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;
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

    public static void SetAutostart(bool enabled, bool startMinimized, string? executablePath = null)
    {
        RemoveLegacyRunEntry();

        if (!enabled)
        {
            if (TaskExists())
            {
                RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            }
            return;
        }

        string exePath = string.IsNullOrWhiteSpace(executablePath)
            ? (Environment.ProcessPath ?? throw new InvalidOperationException("Cannot determine executable path for autostart."))
            : executablePath;

        string xml = BuildTaskXml(exePath, startMinimized);
        string tempXml = Path.Combine(Path.GetTempPath(), $"CarbonVPN_Task_{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(tempXml, xml, new UnicodeEncoding(bigEndian: false, byteOrderMark: true));
            RunSchtasks($"/Create /TN \"{TaskName}\" /XML \"{tempXml}\" /F");
        }
        finally
        {
            try
            {
                if (File.Exists(tempXml))
                {
                    File.Delete(tempXml);
                }
            }
            catch
            {
                // Best-effort temp XML cleanup.
            }
        }
    }

    internal static string BuildTaskXml(string exePath, bool startMinimized)
    {
        string workDir = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory;
        string args = startMinimized ? "--start-on-launch --minimized" : "--start-on-launch";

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
                  <RunLevel>HighestAvailable</RunLevel>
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
                StartInfo = new ProcessStartInfo("schtasks.exe", $"/Query /TN \"{TaskName}\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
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
            StartInfo = new ProcessStartInfo("schtasks.exe", $"/Query /TN \"{TaskName}\" /XML")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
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
                StartInfo = new ProcessStartInfo("schtasks.exe", arguments)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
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
                    $"Не удалось настроить задачу автозапуска (код {proc.ExitCode}): {detail.Trim()}");
            }

            return;
        }

        try
        {
            using Process? proc = Process.Start(new ProcessStartInfo("schtasks.exe", arguments)
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            }) ?? throw new InvalidOperationException("Не удалось запустить планировщик задач Windows.");

            proc.WaitForExit(15000);
            if (proc.ExitCode != 0)
            {
                throw new InvalidOperationException(
                    $"Настройка задачи автозапуска завершилась с кодом {proc.ExitCode}.");
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            throw new InvalidOperationException(
                "Для настройки тихого автозапуска без UAC требуются права администратора (запрос отменён).",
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
