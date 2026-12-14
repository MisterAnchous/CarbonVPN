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
    string? LastSyncMessage = null,
    DateTimeOffset? LastBackupCreatedAt = null);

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

    public (WebDavStoredConfig? Config, string? LoadError) Load()
    {
        lock (_gate)
        {
            if (!File.Exists(_filePath))
            {
                return (null, null);
            }

            try
            {
                byte[] protectedBytes = File.ReadAllBytes(_filePath);
                if (protectedBytes.Length == 0)
                {
                    return (null, null);
                }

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
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Never delete an unreadable DPAPI blob automatically; let the user re-enter or reset explicitly.
                return (null, AppLocalization.T("webdav.storeDpapiFailed"));
            }
        }
    }

    public void Save(WebDavStoredConfig config)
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
        lock (_gate)
        {
            if (File.Exists(_filePath))
            {
                File.Delete(_filePath);
            }
        }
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
            LastSyncAction = config.LastSyncAction,
            LastSyncOk = config.LastSyncOk,
            LastSyncMessage = config.LastSyncMessage,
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
