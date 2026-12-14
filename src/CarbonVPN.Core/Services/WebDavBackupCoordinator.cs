using System.Security.Cryptography;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class WebDavBackupCoordinatorHost
{
    public required Func<bool> IsPreviewMode { get; init; }
    public required Func<int?> GetRunningMixedPort { get; init; }
    public required Func<AppStateSnapshot> EmitState { get; init; }
}

/// <summary>
/// Coordinates encrypted WebDAV cloud backup configuration, connection testing,
/// encrypted upload, and two-step restore inspection with DPAPI credential storage.
/// </summary>
internal sealed class WebDavBackupCoordinator : IDisposable
{
    private readonly WebDavSecretStore _store;
    private readonly SettingsBackupCoordinator _backup;
    private readonly WebDavBackupCoordinatorHost _host;
    private readonly WebDavClient _client;
    private readonly SemaphoreSlim _syncLock = new(1, 1);
    private readonly object _statusLock = new();

    private CloudBackupStatus _cachedStatus = new();
    private bool _disposed;

    public WebDavBackupCoordinator(
        string baseDataDir,
        SettingsBackupCoordinator backup,
        WebDavBackupCoordinatorHost host,
        WebDavClient? client = null)
    {
        _store = new WebDavSecretStore(baseDataDir);
        _backup = backup;
        _host = host;
        _client = client ?? new WebDavClient();
    }

    public string SecretStorePath => _store.FilePath;

    public void LoadStatus()
    {
        if (_host.IsPreviewMode())
        {
            UpdateCachedStatus(new CloudBackupStatus());
            return;
        }

        (WebDavStoredConfig? config, string? loadError) = _store.Load();
        UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(config, loadError));
    }

    public CloudBackupStatus GetStatus()
    {
        lock (_statusLock)
        {
            return _cachedStatus.Clone();
        }
    }

    public async Task<AppStateSnapshot> SaveConfigAsync(CloudBackupSaveRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        EnsureInteractiveAllowed();
        await AcquireSyncLockAsync(ct).ConfigureAwait(false);
        try
        {
            WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(request.ServerUrl, request.RemotePath);
            (WebDavStoredConfig? existing, _) = _store.Load();

            bool sameOrigin = IsSameOrigin(existing?.ServerUrl, endpoint.OriginKey);
            string username = ResolveSecretField(
                request.Username?.Trim(),
                existing?.Username,
                allowReuse: sameOrigin,
                changedOriginMessage: AppLocalization.T("webdav.originChangedCredentials"));
            string password = ResolveSecretField(
                request.Password,
                existing?.Password,
                allowReuse: sameOrigin,
                changedOriginMessage: AppLocalization.T("webdav.originChangedCredentials"));
            string encryptionPassword = !string.IsNullOrEmpty(request.EncryptionPassword)
                ? request.EncryptionPassword
                : (existing?.EncryptionPassword ?? string.Empty);

            WebDavClient.ValidateCredentials(username, password);
            CloudBackupCrypto.ValidatePassword(encryptionPassword);

            string provider = CloudBackupProviders.Normalize(request.Provider);
            bool sameTarget = existing is not null &&
                string.Equals(existing.ServerUrl, endpoint.NormalizedServerUrl, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(existing.RemotePath, endpoint.NormalizedRemotePath, StringComparison.Ordinal);

            WebDavStoredConfig next = new(
                Version: 1,
                Provider: provider,
                ServerUrl: endpoint.NormalizedServerUrl,
                RemotePath: endpoint.NormalizedRemotePath,
                Username: username,
                Password: password,
                EncryptionPassword: encryptionPassword,
                LastSyncAt: sameTarget ? existing!.LastSyncAt : null,
                LastSyncAction: sameTarget ? existing!.LastSyncAction : null,
                LastSyncOk: sameTarget ? existing!.LastSyncOk : null,
                LastSyncMessage: sameTarget ? existing!.LastSyncMessage : null,
                LastBackupCreatedAt: sameTarget ? existing!.LastBackupCreatedAt : null);

            _store.Save(next);
            UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(next, loadError: null));
            return _host.EmitState();
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ClearConfigAsync(CancellationToken ct = default)
    {
        EnsureInteractiveAllowed();
        await AcquireSyncLockAsync(ct).ConfigureAwait(false);
        try
        {
            _store.Delete();
            UpdateCachedStatus(new CloudBackupStatus());
            return _host.EmitState();
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public async Task<CloudBackupTestResult> TestConnectionAsync(
        CloudBackupSaveRequest? draft = null,
        CancellationToken ct = default)
    {
        EnsureInteractiveAllowed();
        await AcquireSyncLockAsync(ct).ConfigureAwait(false);
        try
        {
            (WebDavStoredConfig? existing, string? loadError) = _store.Load();
            WebDavEndpoint endpoint;
            WebDavCredentials credentials;
            bool matchesSaved;

            if (draft is not null)
            {
                endpoint = WebDavClient.ValidateEndpoint(draft.ServerUrl, draft.RemotePath);
                bool sameOrigin = IsSameOrigin(existing?.ServerUrl, endpoint.OriginKey);
                string username = ResolveSecretField(
                    draft.Username?.Trim(),
                    existing?.Username,
                    allowReuse: sameOrigin,
                    changedOriginMessage: AppLocalization.T("webdav.originChangedCredentials"));
                string password = ResolveSecretField(
                    draft.Password,
                    existing?.Password,
                    allowReuse: sameOrigin,
                    changedOriginMessage: AppLocalization.T("webdav.originChangedCredentials"));
                WebDavClient.ValidateCredentials(username, password);
                credentials = new WebDavCredentials(username, password);
                matchesSaved = existing is not null &&
                    string.Equals(existing.ServerUrl, endpoint.NormalizedServerUrl, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(existing.RemotePath, endpoint.NormalizedRemotePath, StringComparison.Ordinal);
            }
            else
            {
                WebDavStoredConfig saved = RequireSavedConfig(existing, loadError);
                endpoint = WebDavClient.ValidateEndpoint(saved.ServerUrl, saved.RemotePath);
                WebDavClient.ValidateCredentials(saved.Username, saved.Password);
                credentials = new WebDavCredentials(saved.Username, saved.Password);
                matchesSaved = true;
            }

            try
            {
                CloudBackupTestResult result = await _client
                    .TestConnectionAsync(endpoint, credentials, _host.GetRunningMixedPort(), ct)
                    .ConfigureAwait(false);

                if (matchesSaved && existing is not null)
                {
                    PersistSyncMetadata(existing, "test", ok: true, result.Message, existing.LastBackupCreatedAt);
                }

                return result;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (matchesSaved && existing is not null)
                {
                    PersistSyncMetadata(existing, "test", ok: false, SanitizeStatusMessage(ex.Message), existing.LastBackupCreatedAt);
                }

                throw;
            }
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public async Task<AppStateSnapshot> UploadBackupAsync(CancellationToken ct = default)
    {
        EnsureInteractiveAllowed();
        await AcquireSyncLockAsync(ct).ConfigureAwait(false);
        try
        {
            (WebDavStoredConfig? existing, string? loadError) = _store.Load();
            WebDavStoredConfig saved = RequireSavedConfig(existing, loadError);
            WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(saved.ServerUrl, saved.RemotePath);
            WebDavClient.ValidateCredentials(saved.Username, saved.Password);
            CloudBackupCrypto.ValidatePassword(saved.EncryptionPassword);

            try
            {
                SettingsBackup backup = await _backup.CaptureBackupAsync(ct).ConfigureAwait(false);
                byte[] plainBytes = backup.SerializeToUtf8Bytes();
                byte[] encryptedBytes;
                try
                {
                    encryptedBytes = await Task.Run(
                        () => CloudBackupCrypto.Encrypt(plainBytes, saved.EncryptionPassword),
                        ct).ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }

                await _client.UploadAsync(
                    endpoint,
                    new WebDavCredentials(saved.Username, saved.Password),
                    encryptedBytes,
                    _host.GetRunningMixedPort(),
                    ct).ConfigureAwait(false);

                PersistSyncMetadata(
                    saved,
                    action: "upload",
                    ok: true,
                    message: AppLocalization.T("webdav.uploaded"),
                    backupCreatedAt: backup.CreatedAt);
                return _host.EmitState();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                PersistSyncMetadata(saved, "upload", ok: false, SanitizeStatusMessage(ex.Message), saved.LastBackupCreatedAt);
                throw;
            }
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public async Task<(SettingsBackup Backup, BackupSummary Summary)> InspectCloudBackupAsync(CancellationToken ct = default)
    {
        EnsureInteractiveAllowed();
        await AcquireSyncLockAsync(ct).ConfigureAwait(false);
        try
        {
            (WebDavStoredConfig? existing, string? loadError) = _store.Load();
            WebDavStoredConfig saved = RequireSavedConfig(existing, loadError);
            WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(saved.ServerUrl, saved.RemotePath);
            WebDavClient.ValidateCredentials(saved.Username, saved.Password);
            CloudBackupCrypto.ValidatePassword(saved.EncryptionPassword);

            try
            {
                byte[] encryptedBytes = await _client.DownloadAsync(
                    endpoint,
                    new WebDavCredentials(saved.Username, saved.Password),
                    _host.GetRunningMixedPort(),
                    ct).ConfigureAwait(false);

                byte[] plainBytes = await Task.Run(
                    () => CloudBackupCrypto.Decrypt(encryptedBytes, saved.EncryptionPassword),
                    ct).ConfigureAwait(false);
                SettingsBackup backup;
                try
                {
                    backup = SettingsBackup.ReadBytes(plainBytes);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plainBytes);
                }

                BackupSummary summary = _backup.BuildSummary(backup, undo: false, source: "cloud");
                return (backup, summary);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                PersistSyncMetadata(saved, "restore", ok: false, SanitizeStatusMessage(ex.Message), saved.LastBackupCreatedAt);
                throw;
            }
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public void RecordRestoreCompleted(DateTimeOffset backupCreatedAt)
    {
        if (_disposed || _host.IsPreviewMode())
        {
            return;
        }

        (WebDavStoredConfig? existing, _) = _store.Load();
        if (existing is null)
        {
            return;
        }

        WebDavStoredConfig updated = existing with
        {
            LastSyncAt = DateTimeOffset.UtcNow,
            LastSyncAction = "restore",
            LastSyncOk = true,
            LastSyncMessage = AppLocalization.T("webdav.restored"),
            LastBackupCreatedAt = backupCreatedAt
        };
        _store.Save(updated);
        UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(updated, loadError: null));
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _syncLock.Dispose();
    }

    private void EnsureInteractiveAllowed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_host.IsPreviewMode())
        {
            throw new InvalidOperationException(AppLocalization.T("webdav.unavailablePreview"));
        }
    }

    private async Task AcquireSyncLockAsync(CancellationToken ct)
    {
        if (!await _syncLock.WaitAsync(0, ct).ConfigureAwait(false))
        {
            throw new InvalidOperationException(AppLocalization.T("webdav.syncInProgress"));
        }
    }

    private void PersistSyncMetadata(
        WebDavStoredConfig current,
        string action,
        bool ok,
        string? message,
        DateTimeOffset? backupCreatedAt)
    {
        WebDavStoredConfig updated = current with
        {
            LastSyncAt = DateTimeOffset.UtcNow,
            LastSyncAction = action,
            LastSyncOk = ok,
            LastSyncMessage = message,
            LastBackupCreatedAt = backupCreatedAt
        };
        _store.Save(updated);
        UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(updated, loadError: null));
        _host.EmitState();
    }

    private void UpdateCachedStatus(CloudBackupStatus status)
    {
        lock (_statusLock)
        {
            _cachedStatus = status;
        }
    }

    private static WebDavStoredConfig RequireSavedConfig(WebDavStoredConfig? existing, string? loadError)
    {
        if (existing is not null)
        {
            return existing;
        }

        if (!string.IsNullOrWhiteSpace(loadError))
        {
            throw new InvalidOperationException(loadError);
        }

        throw new InvalidOperationException(AppLocalization.T("webdav.configureFirst"));
    }

    private static bool IsSameOrigin(string? existingServerUrl, string nextOriginKey)
    {
        if (string.IsNullOrWhiteSpace(existingServerUrl) ||
            !Uri.TryCreate(existingServerUrl, UriKind.Absolute, out Uri? existingUri))
        {
            return false;
        }

        return string.Equals(WebDavClient.GetOriginKey(existingUri), nextOriginKey, StringComparison.Ordinal);
    }

    private static string ResolveSecretField(
        string? provided,
        string? existing,
        bool allowReuse,
        string changedOriginMessage)
    {
        if (!string.IsNullOrEmpty(provided))
        {
            return provided;
        }

        if (allowReuse && !string.IsNullOrEmpty(existing))
        {
            return existing;
        }

        if (!allowReuse && !string.IsNullOrEmpty(existing))
        {
            throw new InvalidDataException(changedOriginMessage);
        }

        return string.Empty;
    }

    private static string SanitizeStatusMessage(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return AppLocalization.T("webdav.operationFailed");
        }

        string singleLine = message.Replace('\r', ' ').Replace('\n', ' ').Trim();
        return singleLine.Length <= 240 ? singleLine : singleLine[..240];
    }
}
