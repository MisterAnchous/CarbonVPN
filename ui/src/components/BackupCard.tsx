import { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArchiveRestore,
  ArrowDownToLine,
  ArrowUpFromLine,
  CheckCircle2,
  Cloud,
  CloudDownload,
  CloudUpload,
  Eye,
  EyeOff,
  Link2,
  Lock,
  SlidersHorizontal,
  Trash2,
  Undo2,
} from 'lucide-react';
import { SettingsFold } from './SettingsFold';
import { bridge } from '../bridge';
import {
  LANGUAGE_META,
  tryNormalizeLanguage,
  useI18n,
  type TranslationKey,
} from '../i18n';
import { accents, useDeepSleepBlocker, type Accent } from '../motion';
import type {
  AppStateSnapshot,
  BackupSummary,
  CloudBackupProvider,
  CloudBackupStatus,
} from '../types';
import { Confirm, Dialog } from './Controls';

const PROVIDERS: Record<
  CloudBackupProvider,
  {
    labelKey: TranslationKey;
    defaultUrl: string;
    placeholderUrl?: string;
    placeholderUrlKey?: TranslationKey;
    hintKey: TranslationKey;
  }
> = {
  yandex: {
    labelKey: 'backup.providerYandex',
    defaultUrl: 'https://webdav.yandex.ru',
    placeholderUrl: 'https://webdav.yandex.ru',
    hintKey: 'backup.providerYandexHint',
  },
  nextcloud: {
    labelKey: 'backup.providerNextcloud',
    defaultUrl: '',
    placeholderUrlKey: 'backup.providerNextcloudPlaceholder',
    hintKey: 'backup.providerNextcloudHint',
  },
  koofr: {
    labelKey: 'backup.providerKoofr',
    defaultUrl: 'https://app.koofr.net/dav/Koofr',
    placeholderUrl: 'https://app.koofr.net/dav/Koofr',
    hintKey: 'backup.providerKoofrHint',
  },
  custom: {
    labelKey: 'backup.providerCustom',
    defaultUrl: '',
    placeholderUrl: 'https://dav.example.com/path/',
    hintKey: 'backup.providerCustomHint',
  },
};

const PROVIDER_ORDER: CloudBackupProvider[] = ['yandex', 'nextcloud', 'koofr', 'custom'];

const EMPTY_CLOUD: CloudBackupStatus = {
  configured: false,
  provider: 'yandex',
  serverUrl: '',
  remotePath: 'CarbonVPN',
  hasUsername: false,
  maskedUsername: '',
  hasPassword: false,
  hasEncryptionPassword: false,
  lastSyncAt: null,
  lastSyncAction: null,
  lastSyncOk: null,
  lastSyncMessage: null,
  lastBackupCreatedAt: null,
  loadError: null,
};

function normalizeProvider(value?: string | null): CloudBackupProvider {
  if (value === 'yandex' || value === 'nextcloud' || value === 'koofr' || value === 'custom') {
    return value;
  }
  return 'custom';
}

function tryGetOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl.trim());
    return `${parsed.protocol.toLowerCase()}//${parsed.host.toLowerCase()}`;
  } catch {
    return null;
  }
}

export function BackupCard({
  state,
  onSnapshot,
}: {
  state: AppStateSnapshot;
  onSnapshot: (state: AppStateSnapshot) => void;
}) {
  const { t, locale } = useI18n();
  const syncDateFormatter = useMemo(
    () => new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short' }),
    [locale],
  );
  const cloud = state.cloudBackup ?? EMPTY_CLOUD;
  const isPreview = Boolean(state.isPreviewMode);

  const displayServerBadge = (info: CloudBackupStatus): string => {
    const providerKey = normalizeProvider(info.provider);
    if (providerKey !== 'custom') {
      return t(PROVIDERS[providerKey].labelKey);
    }
    try {
      return new URL(info.serverUrl).host;
    } catch {
      return 'WebDAV';
    }
  };

  const formatLastSyncSummary = (
    info: CloudBackupStatus,
    hideErrorDetail: boolean,
  ): { text: string; tone: 'muted' | 'accent' | 'warn' } => {
    if (info.loadError) {
      return { text: info.loadError, tone: 'warn' };
    }
    if (!info.configured) {
      return { text: t('backup.cloudNotConfigured'), tone: 'muted' };
    }
    if (!info.lastSyncAt) {
      return { text: t('backup.cloudReadyNoSync'), tone: 'muted' };
    }
    const timeText = syncDateFormatter.format(new Date(info.lastSyncAt));
    if (info.lastSyncOk === false) {
      const detail = !hideErrorDetail && info.lastSyncMessage ? ` · ${info.lastSyncMessage}` : '';
      return { text: t('backup.cloudSyncFailed', { time: timeText, detail }), tone: 'warn' };
    }
    if (info.lastSyncAction === 'upload') {
      return { text: t('backup.cloudUploadedAt', { time: timeText }), tone: 'accent' };
    }
    if (info.lastSyncAction === 'restore') {
      return { text: t('backup.cloudRestoredAt', { time: timeText }), tone: 'accent' };
    }
    return { text: t('backup.cloudTestedAt', { time: timeText }), tone: 'accent' };
  };

  // Local backup state
  const [backup, setBackup] = useState<BackupSummary | null>(null);
  const [canUndo, setUndo] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  // Cloud WebDAV state
  const [configOpen, setConfigOpen] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  useDeepSleepBlocker(configOpen || backup !== null || confirmClear);
  const [cloudBusy, setCloudBusy] = useState<'save' | 'test' | 'upload' | 'restore' | 'clear' | null>(null);
  const [cloudMessage, setCloudMessage] = useState('');
  const [cloudError, setCloudError] = useState('');

  // Form fields (secrets stay empty unless the user types new values)
  const [provider, setProvider] = useState<CloudBackupProvider>(() => normalizeProvider(cloud.provider));
  const [serverUrl, setServerUrl] = useState(cloud.serverUrl || PROVIDERS.yandex.defaultUrl);
  const [remotePath, setRemotePath] = useState(cloud.remotePath || 'CarbonVPN');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [encryptionPassword, setEncryptionPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showEncPassword, setShowEncPassword] = useState(false);

  useEffect(() => {
    if (bridge.isNativeHost) void bridge.canUndoBackup().then(setUndo).catch(() => {});
  }, []);

  useEffect(() => {
    if (configOpen) return;
    const nextProvider = normalizeProvider(cloud.provider);
    setProvider(nextProvider);
    setServerUrl(cloud.serverUrl || PROVIDERS[nextProvider].defaultUrl);
    setRemotePath(cloud.remotePath || 'CarbonVPN');
  }, [configOpen, cloud.configured, cloud.provider, cloud.serverUrl, cloud.remotePath]);

  const anyBusy = busy || cloudBusy !== null;

  const sameOriginAsSaved =
    cloud.configured &&
    tryGetOrigin(serverUrl) !== null &&
    tryGetOrigin(serverUrl) === tryGetOrigin(cloud.serverUrl);

  const selectProvider = (next: CloudBackupProvider) => {
    setProvider(next);
    setCloudError('');
    setCloudMessage('');
    const currentTrimmed = serverUrl.trim();
    const matchesKnownDefault =
      currentTrimmed === '' ||
      PROVIDER_ORDER.some((key) => PROVIDERS[key].defaultUrl && PROVIDERS[key].defaultUrl === currentTrimmed);
    if (matchesKnownDefault) {
      setServerUrl(PROVIDERS[next].defaultUrl);
    }
  };

  const toggleConfig = () => {
    setCloudError('');
    setCloudMessage('');
    if (configOpen) {
      setUsername('');
      setPassword('');
      setEncryptionPassword('');
      setShowPassword(false);
      setShowEncPassword(false);
      setConfigOpen(false);
    } else {
      const nextProvider = normalizeProvider(cloud.provider);
      setProvider(nextProvider);
      setServerUrl(cloud.serverUrl || PROVIDERS[nextProvider].defaultUrl);
      setRemotePath(cloud.remotePath || 'CarbonVPN');
      setConfigOpen(true);
    }
  };

  const runLocal = async (action: 'export' | 'open' | 'restore' | 'undo') => {
    setError('');
    setMessage('');
    setCloudError('');
    setBusy(true);
    try {
      if (!bridge.isNativeHost) throw new Error(t('backup.desktopOnlyFiles'));
      if (action === 'export') {
        if (await bridge.exportBackup()) setMessage(t('backup.savedMsg'));
      } else if (action === 'restore') {
        const wasCloud = backup?.source === 'cloud';
        const missing = backup?.missingSources ?? 0;
        onSnapshot(await bridge.restoreBackup());
        setUndo(true);
        setBackup(null);
        const restoredMsg = missing
          ? t('backup.restoredMissingSources')
          : wasCloud
            ? t('backup.restoredCloud')
            : t('backup.restoredLocal');
        if (wasCloud) {
          setCloudMessage(restoredMsg);
        } else {
          setMessage(restoredMsg);
        }
      } else {
        setBackup(await bridge.previewBackup(action === 'undo'));
      }
    } catch (ex) {
      setBackup(null);
      setError(ex instanceof Error ? ex.message : t('backup.fileError'));
    } finally {
      setBusy(false);
    }
  };

  const cancel = () => {
    if (anyBusy) return;
    setBackup(null);
    void bridge.cancelRestore().catch(() => {});
  };

  const ensureCloudAvailable = () => {
    if (!bridge.isNativeHost) {
      throw new Error(t('backup.cloudDesktopOnly'));
    }
    if (isPreview) {
      throw new Error(t('backup.cloudPreviewUnavailable'));
    }
  };

  const buildDraftPayload = () => ({
    provider,
    serverUrl: serverUrl.trim(),
    remotePath: remotePath.trim(),
    ...(username.trim() ? { username: username.trim() } : {}),
    ...(password ? { password } : {}),
    ...(encryptionPassword ? { encryptionPassword } : {}),
  });

  const handleSaveCloud = async () => {
    setCloudError('');
    setCloudMessage('');
    setCloudBusy('save');
    try {
      ensureCloudAvailable();
      const nextState = await bridge.saveCloudBackupConfig(buildDraftPayload());
      onSnapshot(nextState);
      setUsername('');
      setPassword('');
      setEncryptionPassword('');
      setShowPassword(false);
      setShowEncPassword(false);
      setConfigOpen(false);
      setCloudMessage(t('backup.cloudSavedOk'));
    } catch (ex) {
      setCloudError(ex instanceof Error ? ex.message : t('backup.cloudSaveFailed'));
    } finally {
      setCloudBusy(null);
    }
  };

  const handleTestCloud = async (useDraft: boolean) => {
    setCloudError('');
    setCloudMessage('');
    setCloudBusy('test');
    try {
      ensureCloudAvailable();
      const result = await bridge.testCloudBackup(useDraft ? buildDraftPayload() : undefined);
      setCloudMessage(result.message);
    } catch (ex) {
      setCloudError(ex instanceof Error ? ex.message : t('backup.cloudTestFailed'));
    } finally {
      setCloudBusy(null);
    }
  };

  const handleUploadCloud = async () => {
    setCloudError('');
    setCloudMessage('');
    setCloudBusy('upload');
    try {
      ensureCloudAvailable();
      const nextState = await bridge.uploadCloudBackup();
      onSnapshot(nextState);
      setCloudMessage(t('backup.cloudUploadOk'));
    } catch (ex) {
      setCloudError(ex instanceof Error ? ex.message : t('backup.cloudUploadFailed'));
    } finally {
      setCloudBusy(null);
    }
  };

  const handlePreviewCloudRestore = async () => {
    setCloudError('');
    setCloudMessage('');
    setError('');
    setCloudBusy('restore');
    try {
      ensureCloudAvailable();
      const summary = await bridge.previewCloudBackup();
      setBackup(summary);
    } catch (ex) {
      setBackup(null);
      setCloudError(ex instanceof Error ? ex.message : t('backup.cloudDownloadFailed'));
    } finally {
      setCloudBusy(null);
    }
  };

  const handleClearCloud = async () => {
    setCloudError('');
    setCloudMessage('');
    setCloudBusy('clear');
    try {
      ensureCloudAvailable();
      const nextState = await bridge.clearCloudBackupConfig();
      onSnapshot(nextState);
      setUsername('');
      setPassword('');
      setEncryptionPassword('');
      setConfigOpen(false);
      setCloudMessage(t('backup.cloudClearedOk'));
    } catch (ex) {
      setCloudError(ex instanceof Error ? ex.message : t('backup.cloudClearFailed'));
    } finally {
      setCloudBusy(null);
    }
  };

  const syncLine = formatLastSyncSummary(cloud, Boolean(cloudError));
  const dialogTitle = backup?.undo
    ? t('backup.dialogUndoTitle')
    : backup?.source === 'cloud'
      ? t('backup.dialogCloudTitle')
      : t('backup.dialogFileTitle');
  const backupLang = tryNormalizeLanguage(backup?.language);
  const serverUrlPlaceholder = PROVIDERS[provider].placeholderUrlKey
    ? t(PROVIDERS[provider].placeholderUrlKey!)
    : (PROVIDERS[provider].placeholderUrl ?? '');

  return (
    <SettingsFold id="backup" icon={ArchiveRestore} title={t('backup.title')}
      hint={cloud.configured && syncLine.tone !== 'warn' ? syncLine.text : t('backup.summary')}
      status={canUndo ? t('backup.undoAvailable') : undefined}
      warning={error || cloudError || (syncLine.tone === 'warn' ? syncLine.text : null)}
      busy={anyBusy}
      onClose={() => { if (configOpen) toggleConfig(); }}>
      <p className="muted">{t('backup.subtitle')}</p>
      <div className="backup-actions">
        <button type="button" className="soft" disabled={anyBusy} onClick={() => void runLocal('export')}>
          <ArrowDownToLine size={16} />
          {t('backup.saveCopy')}
        </button>
        <button type="button" className="soft" disabled={anyBusy} onClick={() => void runLocal('open')}>
          <ArrowUpFromLine size={16} />
          {t('backup.restoreFile')}
        </button>
        {canUndo && (
          <button type="button" className="soft" disabled={anyBusy} onClick={() => void runLocal('undo')}>
            <Undo2 size={16} />
            {t('backup.undo')}
          </button>
        )}
      </div>

      {message && (
        <p role="status" className="muted">
          {message}
        </p>
      )}
      {error && (
        <p role="alert" className="error-box">
          {error}
        </p>
      )}

      {/* Cloud Backup (WebDAV) */}
      <div data-testid="cloud-backup-section" className="cloud-backup-box">
        <div className="cloud-backup-head">
          <div className="cloud-backup-title-wrap">
            <div className="cloud-backup-title-row">
              <Cloud size={16} aria-hidden className={cloud.configured ? 'cloud-icon-active' : 'cloud-icon-muted'} />
              <h3>{t('backup.cloudTitle')}</h3>
              {cloud.configured && (
                <span className="cloud-pill" data-testid="cloud-backup-badge">
                  {displayServerBadge(cloud)} · AES-256
                </span>
              )}
            </div>
            <p
              data-testid="cloud-backup-sync-status"
              className={`cloud-sync-line ${
                syncLine.tone === 'warn' ? 'warn-text' : syncLine.tone === 'accent' ? 'cloud-sync-ok' : 'muted'
              }`}
            >
              {syncLine.tone === 'warn' && <AlertTriangle size={13} aria-hidden className="inline-icon" />}
              {syncLine.tone === 'accent' && <CheckCircle2 size={13} aria-hidden className="inline-icon" />}
              <span>{syncLine.text}</span>
            </p>
            {cloud.configured && (
              <p className="cloud-meta-line">
                {cloud.maskedUsername && <span>{cloud.maskedUsername}</span>}
                <span>/{cloud.remotePath || 'carbonvpn-backup.enc'}</span>
              </p>
            )}
          </div>

          <button
            type="button"
            className="soft cloud-config-btn"
            data-testid="cloud-backup-toggle"
            aria-expanded={configOpen}
            disabled={anyBusy}
            onClick={toggleConfig}
          >
            <SlidersHorizontal size={15} />
            {cloud.configured ? t('backup.cloudSettingsBtn') : t('backup.cloudSetupBtn')}
          </button>
        </div>

        {cloud.configured && !cloud.loadError && (
          <div className="cloud-backup-actions">
            <button
              type="button"
              className="soft"
              data-testid="cloud-backup-upload"
              disabled={anyBusy || isPreview}
              onClick={() => void handleUploadCloud()}
            >
              <CloudUpload size={16} />
              {cloudBusy === 'upload' ? t('backup.cloudUploading') : t('backup.cloudUpload')}
            </button>
            <button
              type="button"
              className="soft"
              data-testid="cloud-backup-restore"
              disabled={anyBusy || isPreview}
              onClick={() => void handlePreviewCloudRestore()}
            >
              <CloudDownload size={16} />
              {cloudBusy === 'restore' ? t('backup.cloudLoading') : t('backup.cloudRestore')}
            </button>
            <button
              type="button"
              className="soft"
              data-testid="cloud-backup-test"
              disabled={anyBusy || isPreview}
              onClick={() => void handleTestCloud(false)}
            >
              <Link2 size={15} />
              {cloudBusy === 'test' ? t('backup.cloudTesting') : t('backup.cloudTest')}
            </button>
          </div>
        )}

        {cloudMessage && (
          <p role="status" data-testid="cloud-backup-message" className="cloud-feedback muted">
            {cloudMessage}
          </p>
        )}
        {cloudError && (
          <p role="alert" data-testid="cloud-backup-error" className="error-box">
            {cloudError}
          </p>
        )}

        {configOpen && (
          <div data-testid="cloud-backup-form" className="cloud-form">
            <div className="cloud-provider-row">
              <div className="segmented cloud-providers" role="group" aria-label={t('backup.providerGroupAria')}>
                {PROVIDER_ORDER.map((key) => (
                  <button
                    key={key}
                    type="button"
                    data-testid={`cloud-provider-${key}`}
                    aria-pressed={provider === key}
                    disabled={anyBusy}
                    onClick={() => selectProvider(key)}
                  >
                    {t(PROVIDERS[key].labelKey)}
                  </button>
                ))}
              </div>
              <p className="cloud-hint muted">{t(PROVIDERS[provider].hintKey)}</p>
            </div>

            <div className="cloud-grid">
              <div className="cloud-field-group">
                <label htmlFor="cloud-server-url">{t('backup.serverUrlLabel')}</label>
                <div className="field">
                  <input
                    id="cloud-server-url"
                    data-testid="cloud-server-url"
                    type="url"
                    spellCheck={false}
                    autoComplete="off"
                    value={serverUrl}
                    disabled={anyBusy}
                    placeholder={serverUrlPlaceholder}
                    onChange={(e) => {
                      setServerUrl(e.target.value);
                      if (cloudError) setCloudError('');
                    }}
                  />
                </div>
              </div>

              <div className="cloud-field-group">
                <label htmlFor="cloud-remote-path">{t('backup.remotePathLabel')}</label>
                <div className="field">
                  <input
                    id="cloud-remote-path"
                    data-testid="cloud-remote-path"
                    type="text"
                    spellCheck={false}
                    autoComplete="off"
                    value={remotePath}
                    disabled={anyBusy}
                    placeholder="CarbonVPN"
                    onChange={(e) => {
                      setRemotePath(e.target.value);
                      if (cloudError) setCloudError('');
                    }}
                  />
                </div>
              </div>

              <div className="cloud-field-group">
                <label htmlFor="cloud-username">{t('backup.usernameLabel')}</label>
                <div className="field">
                  <input
                    id="cloud-username"
                    data-testid="cloud-username"
                    type="text"
                    spellCheck={false}
                    autoComplete="off"
                    value={username}
                    disabled={anyBusy}
                    placeholder={
                      cloud.hasUsername && sameOriginAsSaved
                        ? t('backup.usernameSavedPlaceholder', { masked: cloud.maskedUsername })
                        : t('backup.usernamePlaceholder')
                    }
                    onChange={(e) => {
                      setUsername(e.target.value);
                      if (cloudError) setCloudError('');
                    }}
                  />
                </div>
              </div>

              <div className="cloud-field-group">
                <label htmlFor="cloud-password">{t('backup.passwordLabel')}</label>
                <div className="field">
                  <input
                    id="cloud-password"
                    data-testid="cloud-password"
                    type={showPassword ? 'text' : 'password'}
                    spellCheck={false}
                    autoComplete="new-password"
                    value={password}
                    disabled={anyBusy}
                    placeholder={
                      cloud.hasPassword && sameOriginAsSaved
                        ? t('backup.passwordSavedPlaceholder')
                        : t('backup.passwordPlaceholder')
                    }
                    onChange={(e) => {
                      setPassword(e.target.value);
                      if (cloudError) setCloudError('');
                    }}
                  />
                  <button
                    type="button"
                    className="cloud-eye-btn"
                    aria-label={showPassword ? t('backup.hidePasswordAria') : t('backup.showPasswordAria')}
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
            </div>

            <div className="cloud-field-group">
              <label htmlFor="cloud-encryption-password">{t('backup.encPasswordLabel')}</label>
              <div className="field">
                <input
                  id="cloud-encryption-password"
                  data-testid="cloud-encryption-password"
                  type={showEncPassword ? 'text' : 'password'}
                  spellCheck={false}
                  autoComplete="new-password"
                  value={encryptionPassword}
                  disabled={anyBusy}
                  placeholder={
                    cloud.hasEncryptionPassword
                      ? t('backup.encPasswordSavedPlaceholder')
                      : t('backup.encPasswordPlaceholder')
                  }
                  onChange={(e) => {
                    setEncryptionPassword(e.target.value);
                    if (cloudError) setCloudError('');
                  }}
                />
                <button
                  type="button"
                  className="cloud-eye-btn"
                  aria-label={
                    showEncPassword ? t('backup.hideEncPasswordAria') : t('backup.showEncPasswordAria')
                  }
                  onClick={() => setShowEncPassword((v) => !v)}
                >
                  {showEncPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            <div className="privacy-note">
              <Lock size={14} aria-hidden />
              <span>{t('backup.privacyNote')}</span>
            </div>

            <div className="cloud-form-actions">
              <button
                type="button"
                className="primary"
                data-testid="cloud-backup-save"
                disabled={anyBusy || isPreview}
                onClick={() => void handleSaveCloud()}
              >
                {cloudBusy === 'save' ? t('common.saving') : t('common.save')}
              </button>
              <button
                type="button"
                className="soft"
                data-testid="cloud-backup-test-draft"
                disabled={anyBusy || isPreview}
                onClick={() => void handleTestCloud(true)}
              >
                <Link2 size={15} />
                {cloudBusy === 'test' ? t('backup.cloudTesting') : t('backup.cloudTest')}
              </button>
              {(cloud.configured || cloud.loadError) && (
                <button
                  type="button"
                  className="soft danger cloud-clear-btn"
                  data-testid="cloud-backup-clear"
                  disabled={anyBusy || isPreview}
                  onClick={() => setConfirmClear(true)}
                >
                  <Trash2 size={15} />
                  {t('common.reset')}
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {backup && (
        <Dialog title={dialogTitle} close={cancel}>
          <div className="source-form">
            <p className="muted">
              {t('backup.dialogCreatedAt', { date: new Date(backup.createdAt).toLocaleString(locale) })}
            </p>
            <dl className="route-list">
              <dt>{t('backup.dialogTunnels')}</dt>
              <dd>
                {backup.previousTunnels} → {backup.tunnels}
              </dd>
              <dt>{t('backup.dialogFavorites')}</dt>
              <dd>{backup.favorites}</dd>
              <dt>{t('backup.dialogSubscriptions')}</dt>
              <dd>{backup.profiles}</dd>
              <dt>{t('backup.dialogAccent')}</dt>
              <dd>{accents[backup.accent as Accent]?.[0]}</dd>
              {backupLang && (
                <>
                  <dt>{t('backup.dialogLanguage')}</dt>
                  <dd>{LANGUAGE_META[backupLang].nativeLabel}</dd>
                </>
              )}
            </dl>
            {backup.missingSources > 0 && (
              <p>{t('backup.dialogMissingSources', { count: backup.missingSources })}</p>
            )}
            <p className="muted">
              {backup.source === 'cloud' ? t('backup.dialogCloudNote') : t('backup.dialogFileNote')}
            </p>
            {backup.older && <p className="warn-text" data-backup-older="">{t('backup.older')}</p>}
            {(backup.unresolvedServers ?? 0) > 0 && (
              <p className="warn-text" data-backup-unresolved="">
                {t('backup.unresolved', { count: backup.unresolvedServers! })}
              </p>
            )}
            <p className="muted" data-backup-privacy="">{t('backup.privacyKept')}</p>
            {backup.changesRouting && <p className="warn-text">{t('backup.dialogRoutingWarn')}</p>}
            <div className="dialog-actions">
              <button type="button" className="soft" disabled={anyBusy} onClick={cancel}>
                {t('common.cancel')}
              </button>
              <button type="button" disabled={anyBusy} className="primary" onClick={() => void runLocal('restore')}>
                {t('backup.dialogRestoreBtn')}
              </button>
            </div>
          </div>
        </Dialog>
      )}

      {confirmClear && (
        <Confirm
          title={t('backup.confirmClearTitle')}
          body={t('backup.confirmClearBody')}
          action={t('common.reset')}
          accept={() => void handleClearCloud()}
          close={() => setConfirmClear(false)}
        />
      )}
    </SettingsFold>
  );
}
