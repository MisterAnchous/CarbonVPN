using System.Security.Cryptography;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class WebDavBackupCoordinatorHost
{
    public required Func<bool> IsSelfTestMode { get; init; }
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
    private (WeakReference<SettingsBackup> Backup, string Revision, string? ETag)? _reviewed;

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
            WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(request.ServerUrl, request.RemotePath, _host.IsSelfTestMode());
            (WebDavStoredConfig? existing, string? loadError) = _store.Load(out var revision);
            if (revision is null && !string.IsNullOrWhiteSpace(loadError))
                throw new InvalidOperationException(loadError);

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
                LastBackupCreatedAt: sameTarget ? existing!.LastBackupCreatedAt : null,
                RemoteETag: sameTarget && username == existing!.Username ? existing.RemoteETag : null);

            if (!_store.SaveIfUnchanged(next, revision))
                throw new InvalidOperationException(AppLocalization.T("webdav.syncInProgress"));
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
            (WebDavStoredConfig? existing, string? loadError) = _store.Load(out var revision);
            WebDavEndpoint endpoint;
            WebDavCredentials credentials;
            bool matchesSaved;

            if (draft is not null)
            {
                endpoint = WebDavClient.ValidateEndpoint(draft.ServerUrl, draft.RemotePath, _host.IsSelfTestMode());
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
                endpoint = WebDavClient.ValidateEndpoint(saved.ServerUrl, saved.RemotePath, _host.IsSelfTestMode());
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
                    PersistSyncMetadata(existing, revision!, "test", ok: true, existing.LastBackupCreatedAt);
                }

                return result;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (matchesSaved && existing is not null)
                {
                    PersistSyncMetadata(existing, revision!, "test", ok: false, existing.LastBackupCreatedAt);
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
            (WebDavStoredConfig? existing, string? loadError) = _store.Load(out var revision);
            WebDavStoredConfig saved = RequireSavedConfig(existing, loadError);
            WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(saved.ServerUrl, saved.RemotePath, _host.IsSelfTestMode());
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

                var tag = await _client.UploadAsync(
                    endpoint,
                    new WebDavCredentials(saved.Username, saved.Password),
                    encryptedBytes,
                    _host.GetRunningMixedPort(),
                    ct, saved.RemoteETag).ConfigureAwait(false);

                PersistSyncMetadata(
                    saved with { RemoteETag = tag }, revision!,
                    action: "upload",
                    ok: true,
                    backupCreatedAt: backup.CreatedAt);
                return _host.EmitState();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                PersistSyncMetadata(saved, revision!, "upload", ok: false, saved.LastBackupCreatedAt);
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
            (WebDavStoredConfig? existing, string? loadError) = _store.Load(out var revision);
            WebDavStoredConfig saved = RequireSavedConfig(existing, loadError);
            WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(saved.ServerUrl, saved.RemotePath, _host.IsSelfTestMode());
            WebDavClient.ValidateCredentials(saved.Username, saved.Password);
            CloudBackupCrypto.ValidatePassword(saved.EncryptionPassword);

            try
            {
                var (encryptedBytes, tag) = await _client.DownloadAsync(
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
                _reviewed = (new(backup), revision!, tag);
                return (backup, summary with { Older = summary.Older || backup.CreatedAt < saved.LastBackupCreatedAt });
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                PersistSyncMetadata(saved, revision!, "restore", ok: false, saved.LastBackupCreatedAt);
                throw;
            }
        }
        finally
        {
            _syncLock.Release();
        }
    }

    public void RecordRestoreCompleted(SettingsBackup backup)
    {
        // Restoration has already committed. A later account edit or a busy
        // sync takes precedence over this advisory status update.
        if (_disposed || _host.IsPreviewMode() || !_syncLock.Wait(0)) return;
        try
        {
            var review = _reviewed;
            _reviewed = null;
            if (review is not { } item || !item.Backup.TryGetTarget(out var preview) ||
                !ReferenceEquals(backup, preview)) return;
            var (current, error) = _store.Load(out var revision);
            if (current == null || revision != item.Revision)
            {
                UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(current, error));
                return;
            }
            PersistSyncMetadata(current with { RemoteETag = item.ETag }, item.Revision, "restore", true, backup.CreatedAt);
        }
        finally { _syncLock.Release(); }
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
        string revision,
        string action,
        bool ok,
        DateTimeOffset? backupCreatedAt)
    {
        WebDavStoredConfig updated = current with
        {
            LastSyncAt = DateTimeOffset.UtcNow,
            LastSyncAction = action,
            LastSyncOk = ok,
            LastBackupCreatedAt = backupCreatedAt
        };
        try
        {
            if (!_store.SaveIfUnchanged(updated, revision))
            {
                LoadStatus();
                return;
            }
            UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(updated, loadError: null));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            // The remote operation has already completed. Do not mask its
            // original failure or repeat it just because the status was lost.
            UpdateCachedStatus(WebDavSecretStore.ToPublicStatus(updated, AppLocalization.T("webdav.statusNotSaved")));
        }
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
}
