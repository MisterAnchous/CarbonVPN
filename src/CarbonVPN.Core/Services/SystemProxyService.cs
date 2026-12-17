using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using Microsoft.Win32;

namespace CarbonVPN.Core.Services;

public sealed record SystemProxyState(
    bool ProxyEnable,
    string? ProxyServer,
    string? ProxyOverride,
    string? AutoConfigUrl);

public sealed record SystemProxyBackupRecord(
    int Version,
    int OwnerPid,
    DateTimeOffset AppliedAtUtc,
    string AppliedProxyServer,
    string AppliedProxyOverride,
    SystemProxyState PreviousState);

public interface ISystemProxyBackend
{
    SystemProxyState ReadCurrent();
    void Write(SystemProxyState state);
    void NotifySettingsChanged();
}

/// <summary>
/// Reads and writes per-user Windows Internet Settings (HKCU) without admin rights
/// and broadcasts WinINet refresh notifications so browsers and apps switch immediately.
/// </summary>
public sealed class WindowsSystemProxyBackend : ISystemProxyBackend
{
    private const string InternetSettingsKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const int InternetOptionRefresh = 37;
    private const int InternetOptionSettingsChanged = 39;

    public SystemProxyState ReadCurrent()
    {
        using RegistryKey? key = Registry.CurrentUser.OpenSubKey(InternetSettingsKeyPath, writable: false);
        if (key is null)
        {
            return new SystemProxyState(false, null, null, null);
        }

        bool proxyEnable = key.GetValue("ProxyEnable") switch
        {
            int i => i != 0,
            long l => l != 0,
            string s when int.TryParse(s, out int parsed) => parsed != 0,
            _ => false
        };

        string? proxyServer = key.GetValue("ProxyServer") as string;
        string? proxyOverride = key.GetValue("ProxyOverride") as string;
        string? autoConfigUrl = key.GetValue("AutoConfigURL") as string;
        return new SystemProxyState(proxyEnable, proxyServer, proxyOverride, autoConfigUrl);
    }

    public void Write(SystemProxyState state)
    {
        ArgumentNullException.ThrowIfNull(state);

        using RegistryKey key = Registry.CurrentUser.CreateSubKey(InternetSettingsKeyPath, writable: true)
            ?? throw new InvalidOperationException(AppLocalization.T("proxy.hkcuOpenFailed"));

        key.SetValue("ProxyEnable", state.ProxyEnable ? 1 : 0, RegistryValueKind.DWord);
        WriteOrDeleteString(key, "ProxyServer", state.ProxyServer);
        WriteOrDeleteString(key, "ProxyOverride", state.ProxyOverride);
        WriteOrDeleteString(key, "AutoConfigURL", state.AutoConfigUrl);
    }

    public void NotifySettingsChanged()
    {
        if (!InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0) ||
            !InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
    }

    private static void WriteOrDeleteString(RegistryKey key, string valueName, string? value)
    {
        if (value is null)
        {
            key.DeleteValue(valueName, throwOnMissingValue: false);
        }
        else
        {
            key.SetValue(valueName, value, RegistryValueKind.String);
        }
    }

    [DllImport("wininet.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InternetSetOption(
        IntPtr hInternet,
        int dwOption,
        IntPtr lpBuffer,
        int dwBufferLength);
}

/// <summary>
/// Isolated in-memory backend used in preview/self-test modes so real Windows HKCU settings are never modified.
/// </summary>
public sealed class NoOpSystemProxyBackend : ISystemProxyBackend
{
    private SystemProxyState _state = new(false, null, null, null);

    public SystemProxyState ReadCurrent() => _state;
    public void Write(SystemProxyState state) => _state = state;
    public void NotifySettingsChanged() { }
}

/// <summary>
/// Save the user's proxy settings before changing them so recovery can retry on startup.
/// </summary>
public sealed class SystemProxyManager
{
    public const string BackupFileName = "system-proxy-backup.json";

    public const string DefaultBypassList =
        "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;169.254.*;[::1];*.local;<local>";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly object _gate = new();
    private readonly string _dataDir;
    private readonly string _backupPath;
    private ISystemProxyBackend _backend;
    private SystemProxyBackupRecord? _activeBackup;
    private int? _appliedPort;

    public SystemProxyManager(string baseDataDir, ISystemProxyBackend? backend = null)
    {
        if (string.IsNullOrWhiteSpace(baseDataDir))
        {
            throw new ArgumentException("Base data directory must not be empty.", nameof(baseDataDir));
        }

        _dataDir = baseDataDir;
        _backupPath = Path.Combine(_dataDir, BackupFileName);
        _backend = backend ?? new WindowsSystemProxyBackend();
    }

    public string BackupFilePath => _backupPath;

    public bool IsApplied
    {
        get
        {
            lock (_gate)
            {
                return _activeBackup is not null && _appliedPort.HasValue;
            }
        }
    }

    public int? AppliedPort
    {
        get
        {
            lock (_gate)
            {
                return _appliedPort;
            }
        }
    }

    internal void SetBackend(ISystemProxyBackend backend)
    {
        ArgumentNullException.ThrowIfNull(backend);
        lock (_gate)
        {
            _backend = backend;
        }
    }

    public void Enable(int mixedPort)
    {
        if (mixedPort is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(mixedPort), AppLocalization.T("proxy.invalidPort"));
        }

        lock (_gate)
        {
            SystemProxyState previousState = ResolveOriginalUserStateLocked();
            string proxyServer = $"127.0.0.1:{mixedPort}";
            SystemProxyBackupRecord record = new(
                Version: 1,
                OwnerPid: Environment.ProcessId,
                AppliedAtUtc: DateTimeOffset.UtcNow,
                AppliedProxyServer: proxyServer,
                AppliedProxyOverride: DefaultBypassList,
                PreviousState: previousState);

            // Persist the user's original settings atomically BEFORE changing Windows registry.
            WriteBackupAtomicLocked(record);

            try
            {
                // Clear AutoConfigURL while active so PAC scripts don't override CarbonVPN's manual proxy;
                // the original AutoConfigURL is preserved in PreviousState and restored on disable.
                WriteAndVerifyLocked(new SystemProxyState(
                    ProxyEnable: true,
                    ProxyServer: proxyServer,
                    ProxyOverride: DefaultBypassList,
                    AutoConfigUrl: null), AppLocalization.T("proxy.applyFailed"));

                _activeBackup = record;
                _appliedPort = mixedPort;
            }
            catch (Exception failure)
            {
                try
                {
                    WriteAndVerifyLocked(previousState, AppLocalization.T("proxy.restoreFailed"));
                    DeleteBackupFileLocked();
                    _activeBackup = null;
                    _appliedPort = null;
                }
                catch (Exception rollbackFailure)
                {
                    _activeBackup = record;
                    _appliedPort = mixedPort;
                    throw new InvalidOperationException(AppLocalization.T("proxy.restoreFailed"),
                        new AggregateException(failure, rollbackFailure));
                }

                throw;
            }
        }
    }

    public bool RecoverStaleOnStartup()
    {
        lock (_gate)
        {
            if (_activeBackup is not null)
            {
                return false;
            }

            if (!TryReadBackupFileLocked(out SystemProxyBackupRecord? backup) || backup is null)
            {
                return false;
            }

            return RestoreFromBackupLocked(backup);
        }
    }

    public bool RestoreIfApplied()
    {
        lock (_gate)
        {
            SystemProxyBackupRecord? backup = _activeBackup;
            if (backup is null && !TryReadBackupFileLocked(out backup))
            {
                _appliedPort = null;
                return false;
            }

            if (backup is null)
            {
                _appliedPort = null;
                return false;
            }

            return RestoreFromBackupLocked(backup);
        }
    }

    public bool RestoreBestEffort()
    {
        try
        {
            return RestoreIfApplied();
        }
        catch
        {
            return false;
        }
    }

    private SystemProxyState ResolveOriginalUserStateLocked()
    {
        // Never overwrite an already saved pre-CarbonVPN user state with CarbonVPN's own loopback proxy.
        if (_activeBackup is not null)
        {
            return _activeBackup.PreviousState;
        }

        if (TryReadBackupFileLocked(out SystemProxyBackupRecord? existingBackup) && existingBackup is not null)
        {
            return existingBackup.PreviousState;
        }

        return _backend.ReadCurrent();
    }

    private bool RestoreFromBackupLocked(SystemProxyBackupRecord backup)
    {
        bool restored = false;
        SystemProxyState current = _backend.ReadCurrent();

        // Only overwrite the registry if our applied proxy server is still the configured one.
        // If the user manually set a different proxy server or PAC URL while crashed, respect their choice.
        bool stillMatchesOurProxy =
            string.Equals(current.ProxyServer?.Trim(), backup.AppliedProxyServer, StringComparison.OrdinalIgnoreCase) &&
            string.IsNullOrWhiteSpace(current.AutoConfigUrl);

        if (stillMatchesOurProxy)
        {
            SystemProxyState stateToRestore = current.ProxyEnable
                ? backup.PreviousState
                : backup.PreviousState with { ProxyEnable = false };
            WriteAndVerifyLocked(stateToRestore, AppLocalization.T("proxy.restoreFailed"));
            restored = true;
        }
        else if (current == backup.PreviousState || current == (backup.PreviousState with { ProxyEnable = false }))
        {
            // A previous attempt may have restored the registry but failed to notify WinINet.
            _backend.NotifySettingsChanged();
            restored = true;
        }

        DeleteBackupFileLocked();
        _activeBackup = null;
        _appliedPort = null;
        return restored;
    }

    private void WriteAndVerifyLocked(SystemProxyState state, string error)
    {
        _backend.Write(state);
        if (_backend.ReadCurrent() != state) throw new InvalidOperationException(error);
        _backend.NotifySettingsChanged();
    }

    private void WriteBackupAtomicLocked(SystemProxyBackupRecord record)
    {
        Directory.CreateDirectory(_dataDir);
        string json = JsonSerializer.Serialize(record, JsonOptions);
        string tempPath = Path.Combine(_dataDir, $"{BackupFileName}.tmp.{Guid.NewGuid():N}");
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _backupPath, overwrite: true);
    }

    private bool TryReadBackupFileLocked(out SystemProxyBackupRecord? record)
    {
        record = null;
        if (!File.Exists(_backupPath))
        {
            return false;
        }

        try
        {
            string json = File.ReadAllText(_backupPath, Encoding.UTF8);
            SystemProxyBackupRecord? parsed = JsonSerializer.Deserialize<SystemProxyBackupRecord>(json, JsonOptions);
            if (parsed is null || parsed.PreviousState is null || string.IsNullOrWhiteSpace(parsed.AppliedProxyServer))
            {
                return false;
            }

            record = parsed;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private void DeleteBackupFileLocked()
    {
        try
        {
            if (File.Exists(_backupPath))
            {
                File.Delete(_backupPath);
            }
        }
        catch
        {
            // Best-effort cleanup of backup file.
        }
    }
}
