using CarbonVPN.Core.Localization;
using Microsoft.Win32;

namespace CarbonVPN.Core.Services;

public sealed record ProtocolRegistrationStatus(
    bool CarbonVpnRegistered,
    bool ClashRegistered,
    bool ClashClaimedByOther,
    string? ClashCurrentHandler);

/// <summary>
/// Manages per-user (HKCU\Software\Classes) Windows URL protocol registrations for
/// carbonvpn:// and clash:// deep-links without requiring administrator privileges.
/// </summary>
public static class ProtocolRegistrationService
{
    public const string DefaultClassesSubKey = @"Software\Classes";
    public const string CarbonVpnScheme = "carbonvpn";
    public const string ClashScheme = "clash";

    public static ProtocolRegistrationStatus GetStatus(string? exePath, string? classesSubKey = null)
    {
        if (!OperatingSystem.IsWindows() || !IsSafeExecutablePath(exePath))
        {
            return new ProtocolRegistrationStatus(false, false, false, null);
        }

        string normalizedExe = Path.GetFullPath(exePath!);
        string root = NormalizeClassesRoot(classesSubKey);

        bool carbonOk = IsSchemePointingToExe(root, CarbonVpnScheme, normalizedExe, out _, out _);
        bool clashOk = IsSchemePointingToExe(root, ClashScheme, normalizedExe, out string? clashExe, out bool clashHasOther);

        // Also check HKLM fallback for clash:// when not overridden in HKCU.
        if (!clashOk && !clashHasOther && string.IsNullOrWhiteSpace(classesSubKey))
        {
            clashOk = IsSchemePointingToExeInHive(Registry.LocalMachine, DefaultClassesSubKey, ClashScheme, normalizedExe, out clashExe, out clashHasOther);
        }

        string? handlerName = clashHasOther && !string.IsNullOrWhiteSpace(clashExe)
            ? Path.GetFileNameWithoutExtension(clashExe)
            : null;

        return new ProtocolRegistrationStatus(carbonOk, clashOk, clashHasOther, handlerName);
    }

    /// <summary>
    /// Ensures carbonvpn:// always points to the current executable, and claims clash://
    /// automatically when unclaimed or pointing to a missing/CarbonVPN executable.
    /// </summary>
    public static ProtocolRegistrationStatus EnsureDefaultRegistrations(string? exePath, string? classesSubKey = null)
    {
        if (!OperatingSystem.IsWindows() || !IsSafeExecutablePath(exePath))
        {
            return new ProtocolRegistrationStatus(false, false, false, null);
        }

        string normalizedExe = Path.GetFullPath(exePath!);
        string root = NormalizeClassesRoot(classesSubKey);

        WriteScheme(root, CarbonVpnScheme, "URL:CarbonVPN Protocol", normalizedExe);

        bool clashPointsToUs = IsSchemePointingToExe(root, ClashScheme, normalizedExe, out string? otherExe, out bool claimedByOther);
        if (!clashPointsToUs && (!claimedByOther || string.IsNullOrWhiteSpace(otherExe) || !File.Exists(otherExe)))
        {
            WriteScheme(root, ClashScheme, "URL:Clash Protocol", normalizedExe);
        }

        return GetStatus(normalizedExe, classesSubKey);
    }

    public static ProtocolRegistrationStatus RegisterSchemes(string? exePath, bool includeClash, string? classesSubKey = null)
    {
        if (!OperatingSystem.IsWindows() || !IsSafeExecutablePath(exePath))
        {
            throw new InvalidOperationException(AppLocalization.T("protocol.exePathNotFound"));
        }

        string normalizedExe = Path.GetFullPath(exePath!);
        string root = NormalizeClassesRoot(classesSubKey);

        WriteScheme(root, CarbonVpnScheme, "URL:CarbonVPN Protocol", normalizedExe);
        if (includeClash)
        {
            WriteScheme(root, ClashScheme, "URL:Clash Protocol", normalizedExe);
        }

        return GetStatus(normalizedExe, classesSubKey);
    }

    public static bool IsSafeExecutablePath(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return false;
        }

        string trimmed = exePath.Trim();
        if (trimmed.Length > 1024 ||
            trimmed.Any(char.IsControl) ||
            trimmed.Contains('"') ||
            !Path.IsPathRooted(trimmed) ||
            !trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    internal static string? ExtractExecutableFromCommand(string? command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return null;
        }

        string trimmed = command.Trim();
        if (trimmed.StartsWith('"'))
        {
            int endQuote = trimmed.IndexOf('"', 1);
            return endQuote > 1 ? trimmed[1..endQuote] : null;
        }

        int space = trimmed.IndexOf(' ');
        return space > 0 ? trimmed[..space] : trimmed;
    }

    private static string NormalizeClassesRoot(string? classesSubKey) =>
        string.IsNullOrWhiteSpace(classesSubKey) ? DefaultClassesSubKey : classesSubKey.Trim().Trim('\\');

    private static bool IsSchemePointingToExe(
        string root,
        string scheme,
        string expectedExe,
        out string? currentExe,
        out bool claimedByOther) =>
        IsSchemePointingToExeInHive(Registry.CurrentUser, root, scheme, expectedExe, out currentExe, out claimedByOther);

    private static bool IsSchemePointingToExeInHive(
        RegistryKey hive,
        string root,
        string scheme,
        string expectedExe,
        out string? currentExe,
        out bool claimedByOther)
    {
        currentExe = null;
        claimedByOther = false;
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using RegistryKey? cmdKey = hive.OpenSubKey($@"{root}\{scheme}\shell\open\command", writable: false);
            string? command = cmdKey?.GetValue(null) as string;
            currentExe = ExtractExecutableFromCommand(command);
            if (string.IsNullOrWhiteSpace(currentExe))
            {
                return false;
            }

            string fullCurrent = Path.GetFullPath(currentExe);
            if (string.Equals(fullCurrent, expectedExe, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Treat another CarbonVPN.exe path (e.g. old portable location) as ours rather than a third-party app.
            if (string.Equals(Path.GetFileName(fullCurrent), "CarbonVPN.exe", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            claimedByOther = true;
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static void WriteScheme(string root, string scheme, string description, string exePath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string schemePath = $@"{root}\{scheme}";
        using RegistryKey schemeKey = Registry.CurrentUser.CreateSubKey(schemePath)
            ?? throw new InvalidOperationException(AppLocalization.F("protocol.registerFailed", scheme));
        schemeKey.SetValue(null, description, RegistryValueKind.String);
        schemeKey.SetValue("URL Protocol", string.Empty, RegistryValueKind.String);

        using (RegistryKey iconKey = schemeKey.CreateSubKey("DefaultIcon"))
        {
            iconKey?.SetValue(null, $"\"{exePath}\",0", RegistryValueKind.String);
        }

        using (RegistryKey cmdKey = schemeKey.CreateSubKey(@"shell\open\command"))
        {
            cmdKey?.SetValue(null, $"\"{exePath}\" \"%1\"", RegistryValueKind.String);
        }
    }
}
