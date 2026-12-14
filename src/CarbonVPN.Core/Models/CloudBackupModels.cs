namespace CarbonVPN.Core.Models;

public static class CloudBackupProviders
{
    public const string Yandex = "yandex";
    public const string Nextcloud = "nextcloud";
    public const string Koofr = "koofr";
    public const string Custom = "custom";

    public const string DefaultRemotePath = "CarbonVPN";
    public const string DefaultBackupFileName = "carbonvpn-backup.enc";

    public static string Normalize(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        Yandex => Yandex,
        Nextcloud => Nextcloud,
        Koofr => Koofr,
        _ => Custom
    };
}

/// <summary>
/// Public, secret-free cloud backup status safe to expose in AppStateSnapshot and WebView2 IPC.
/// Never contains raw WebDAV usernames, passwords, encryption keys, or authorization headers.
/// </summary>
public sealed class CloudBackupStatus
{
    public bool Configured { get; set; }
    public string Provider { get; set; } = CloudBackupProviders.Yandex;
    public string ServerUrl { get; set; } = string.Empty;
    public string RemotePath { get; set; } = CloudBackupProviders.DefaultRemotePath;
    public bool HasUsername { get; set; }
    public string MaskedUsername { get; set; } = string.Empty;
    public bool HasPassword { get; set; }
    public bool HasEncryptionPassword { get; set; }
    public DateTimeOffset? LastSyncAt { get; set; }
    public string? LastSyncAction { get; set; } // "upload" | "restore" | "test"
    public bool? LastSyncOk { get; set; }
    public string? LastSyncMessage { get; set; }
    public DateTimeOffset? LastBackupCreatedAt { get; set; }
    public string? LoadError { get; set; }

    public CloudBackupStatus Clone() => new()
    {
        Configured = Configured,
        Provider = Provider,
        ServerUrl = ServerUrl,
        RemotePath = RemotePath,
        HasUsername = HasUsername,
        MaskedUsername = MaskedUsername,
        HasPassword = HasPassword,
        HasEncryptionPassword = HasEncryptionPassword,
        LastSyncAt = LastSyncAt,
        LastSyncAction = LastSyncAction,
        LastSyncOk = LastSyncOk,
        LastSyncMessage = LastSyncMessage,
        LastBackupCreatedAt = LastBackupCreatedAt,
        LoadError = LoadError
    };
}

/// <summary>
/// Input payload from UI/IPC when saving or testing WebDAV settings.
/// Omitted or empty secret fields preserve previously saved DPAPI secrets for the same server origin.
/// </summary>
public sealed record CloudBackupSaveRequest(
    string? Provider,
    string ServerUrl,
    string? RemotePath,
    string? Username = null,
    string? Password = null,
    string? EncryptionPassword = null);

public sealed record CloudBackupTestResult(
    bool Ok,
    bool RemoteBackupExists,
    long? RemoteBackupSizeBytes,
    DateTimeOffset? RemoteBackupModifiedAt,
    string Message);
