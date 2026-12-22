using System.Runtime.InteropServices;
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

    internal bool IsActive
    {
        get
        {
            lock (_gate)
            {
                if (_activeBackup == null || !_appliedPort.HasValue) return false;
                try
                {
                    var current = _backend.ReadCurrent();
                    return current.ProxyEnable && current.ProxyServer == _activeBackup.AppliedProxyServer &&
                        current.ProxyOverride == _activeBackup.AppliedProxyOverride && string.IsNullOrWhiteSpace(current.AutoConfigUrl);
                }
                catch (Exception) { return false; }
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

    public void Enable(int mixedPort) => EnableWhileRunning(mixedPort, static () => true);

    internal void EnableWhileRunning(int mixedPort, Func<bool> isCoreRunning)
    {
        if (mixedPort is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(mixedPort), AppLocalization.T("proxy.invalidPort"));
        }

        lock (_gate)
        {
            if (!isCoreRunning()) throw new InvalidOperationException(AppLocalization.T("proxy.applyFailed"));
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

                // An exit callback can run before Enable acquires the gate or wait
                // behind this write. Never leave a newly dead proxy in either race.
                if (!isCoreRunning()) throw new InvalidOperationException(AppLocalization.T("proxy.applyFailed"));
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

        var current = _backend.ReadCurrent();
        if (OurEndpoint(current.ProxyServer) && current.ProxyOverride == DefaultBypassList &&
            string.IsNullOrWhiteSpace(current.AutoConfigUrl))
            throw new InvalidDataException(AppLocalization.T("proxy.restoreFailed"));
        return current;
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
        var bytes = JsonSerializer.SerializeToUtf8Bytes(record, JsonOptions);
        PendingFile.Write(_backupPath + ".bak", bytes);
        PendingFile.Write(_backupPath, bytes);
    }

    private static bool OurEndpoint(string? server) => server != null &&
        server.StartsWith("127.0.0.1:", StringComparison.Ordinal) && ushort.TryParse(server.AsSpan(10),
            System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var port) && port > 0;

    private bool TryReadBackupFileLocked(out SystemProxyBackupRecord? record)
    {
        record = null;
        bool unreadable = false;
        foreach (var path in new[] { _backupPath, _backupPath + ".bak" })
        {
            if (!File.Exists(path)) continue;
            try
            {
                if (new FileInfo(path) is { Length: > 0 and <= 1024 * 1024 } file &&
                    !file.Attributes.HasFlag(FileAttributes.ReparsePoint) &&
                    JsonSerializer.Deserialize<SystemProxyBackupRecord>(File.ReadAllBytes(path), JsonOptions)
                        is { Version: 1, PreviousState: not null } parsed && OurEndpoint(parsed.AppliedProxyServer))
                {
                    record = parsed;
                    return true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
            unreadable = true;
        }

        // A stale local listener must never become the next "original" user proxy.
        // Leave both files untouched if no verified restore is possible.
        if (unreadable)
        {
            var current = _backend.ReadCurrent();
            if (OurEndpoint(current.ProxyServer)) throw new InvalidDataException(AppLocalization.T("proxy.restoreFailed"));
            // A user who has already changed the system proxy can recover.
            // Retain damaged evidence separately instead of overwriting it.
            foreach (var path in new[] { _backupPath, _backupPath + ".bak" })
                if (File.Exists(path)) File.Move(path, path + ".unreadable." + Guid.NewGuid().ToString("N"));
        }
        return false;
    }

    private void DeleteBackupFileLocked()
    {
        try
        {
            File.Delete(_backupPath + ".bak");
            File.Delete(_backupPath);
        }
        catch
        {
            // Best-effort cleanup of backup file.
        }
    }
}
