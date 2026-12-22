using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed record WebDavStoredConfig(
    int Version,
    string Provider,
    string ServerUrl,
    string RemotePath,
    string Username,
    string Password,
    string EncryptionPassword,
    DateTimeOffset? LastSyncAt = null,
    string? LastSyncAction = null,
    bool? LastSyncOk = null,
    DateTimeOffset? LastBackupCreatedAt = null,
    string? RemoteETag = null);

/// <summary>
/// Persists WebDAV configuration and credentials exclusively in DPAPI-encrypted storage
/// bound to the current Windows user account. Nothing is written in plaintext.
/// </summary>
internal sealed class WebDavSecretStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("CarbonVPN.WebDav.v1");
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    private readonly string _baseDataDir;
    private readonly string _filePath;
    private readonly object _gate = new();

    public WebDavSecretStore(string baseDataDir)
    {
        _baseDataDir = baseDataDir;
        _filePath = Path.Combine(baseDataDir, "webdav.dat");
    }

    public string FilePath => _filePath;

    public (WebDavStoredConfig? Config, string? LoadError) Load() => Load(out _);

    public (WebDavStoredConfig? Config, string? LoadError) Load(out string? revision)
    {
        lock (_gate)
        {
            revision = null;
            try
            {
                using var lease = DataFileLock.Acquire(_filePath);
                byte[] protectedBytes = File.ReadAllBytes(_filePath);
                revision = Convert.ToHexString(SHA256.HashData(protectedBytes));
                if (protectedBytes.Length == 0)
                    return (null, AppLocalization.T("webdav.storeCorrupted"));

                byte[] plainBytes = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
                try
                {
                    WebDavStoredConfig? stored = JsonSerializer.Deserialize<WebDavStoredConfig>(plainBytes, JsonOptions);
                    if (stored is null || stored.Version != 1 ||
                        string.IsNullOrWhiteSpace(stored.ServerUrl) ||
                        string.IsNullOrWhiteSpace(stored.Username) ||
                        string.IsNullOrWhiteSpace(stored.Password) ||
                        string.IsNullOrWhiteSpace(stored.EncryptionPassword))
                    {
                        return (null, AppLocalization.T("webdav.storeCorrupted"));
                    }

                    return (stored, null);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                return (null, null);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return (null, AppLocalization.T("config.busy"));
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Never delete an unreadable DPAPI blob automatically; let the user re-enter or reset explicitly.
                return (null, AppLocalization.T("webdav.storeDpapiFailed"));
            }
        }
    }

    public void Save(WebDavStoredConfig config)
    {
        using var lease = DataFileLock.Acquire(_filePath);
        Write(config);
    }

    // Do not hold a file lock across WebDAV I/O. Compare the exact protected
    // file read at the beginning of the operation under the writer lock.
    public bool SaveIfUnchanged(WebDavStoredConfig config, string? revision)
    {
        using var lease = DataFileLock.Acquire(_filePath);
        string? actual;
        try { actual = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(_filePath))); }
        catch (FileNotFoundException) { actual = null; }
        if (revision != actual) return false;
        Write(config);
        return true;
    }

    private void Write(WebDavStoredConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        lock (_gate)
        {
            Directory.CreateDirectory(_baseDataDir);
            byte[] plainBytes = JsonSerializer.SerializeToUtf8Bytes(config, JsonOptions);
            byte[] protectedBytes;
            try
            {
                protectedBytes = ProtectedData.Protect(plainBytes, Entropy, DataProtectionScope.CurrentUser);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }

            string tempPath = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var fs = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(protectedBytes);
                    fs.Flush(true);
                }

                File.Move(tempPath, _filePath, overwrite: true);
            }
            finally
            {
                try { File.Delete(tempPath); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    public void Delete()
    {
        using var lease = DataFileLock.Acquire(_filePath);
        lock (_gate) File.Delete(_filePath);
    }

    public static CloudBackupStatus ToPublicStatus(WebDavStoredConfig? config, string? loadError)
    {
        if (config is null)
        {
            return new CloudBackupStatus
            {
                Configured = false,
                Provider = CloudBackupProviders.Yandex,
                ServerUrl = string.Empty,
                RemotePath = CloudBackupProviders.DefaultRemotePath,
                LoadError = loadError
            };
        }

        return new CloudBackupStatus
        {
            Configured = true,
            Provider = CloudBackupProviders.Normalize(config.Provider),
            ServerUrl = config.ServerUrl,
            RemotePath = config.RemotePath,
            HasUsername = !string.IsNullOrEmpty(config.Username),
            MaskedUsername = MaskUsername(config.Username),
            HasPassword = !string.IsNullOrEmpty(config.Password),
            HasEncryptionPassword = !string.IsNullOrEmpty(config.EncryptionPassword),
            LastSyncAt = config.LastSyncAt,
            LastSyncAction = config.LastSyncAction is "test" or "upload" or "restore" ? config.LastSyncAction : null,
            LastSyncOk = config.LastSyncOk,
            // Older files could contain exception text. Only publish locally
            // generated details for a known outcome, never the stored string.
            LastSyncMessage = (config.LastSyncOk, config.LastSyncAction) switch
            {
                (false, _) => AppLocalization.T("webdav.operationFailed"),
                (true, "upload") => AppLocalization.T("webdav.uploaded"),
                (true, "restore") => AppLocalization.T("webdav.restored"),
                (true, "test") => AppLocalization.T("webdav.testOk"),
                _ => null
            },
            LastBackupCreatedAt = config.LastBackupCreatedAt,
            LoadError = loadError
        };
    }

    public static string MaskUsername(string? username)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return string.Empty;
        }

        string trimmed = username.Trim();
        int at = trimmed.IndexOf('@');
        if (at > 0 && at < trimmed.Length - 1)
        {
            string local = trimmed[..at];
            string domain = trimmed[(at + 1)..];
            return MaskSegment(local) + "@" + domain;
        }

        return MaskSegment(trimmed);
    }

    private static string MaskSegment(string segment)
    {
        if (segment.Length <= 2)
        {
            return "***";
        }

        if (segment.Length <= 5)
        {
            return $"{segment[0]}***{segment[^1]}";
        }

        return $"{segment[..2]}***{segment[^1]}";
    }
}
