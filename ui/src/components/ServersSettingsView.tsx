import React from 'react';
import { Bell, Check, CheckCircle2, Globe, Languages, Power, PanelBottomClose, Network, Unplug } from 'lucide-react';
import { LANGUAGE_META, SUPPORTED_LANGUAGES, useI18n } from '../i18n';
import { SwitchThumb } from '../motion';
import type { ConnectionMode, EditSubscription } from '../types';
import { BackupCard } from './BackupCard';
import { bridge } from '../bridge';
import { SettingsFold } from './SettingsFold';
import { ZapretPanel } from './ZapretPanel';
import { Appearance, Dialog } from './Controls';
import { GuardCard } from './GuardCard';
import { Profiles } from './Profiles';
import { MainRecovery } from './RouteRecovery';
import { useDnsSettings, type DnsSettingsProps } from './useDnsSettings';
import { AdvancedSettings, type AdvancedSettingsProps } from './AdvancedSettings';
import { RoutingSettings, type RoutingSettingsProps } from './RoutingSettings';
import { UpdateSettings, type UpdateSettingsProps } from './UpdateSettings';

interface ServersSettingsViewProps extends AdvancedSettingsProps, RoutingSettingsProps, UpdateSettingsProps, DnsSettingsProps {
  category: number;
  onCategory: (n: number) => void;
  onOpenTunnels: () => void;
  refreshDone: number;
  profileBusy: string | null;
  lastRefresh?: string;
  editSubscription: EditSubscription;
  onSetConnectionMode: (mode: ConnectionMode, startCore?: boolean, bypassForeignCheck?: boolean) => Promise<void> | void;
  onSetAutostart: (enabled: boolean, startMinimized: boolean, moveExisting?: boolean) => void;
  onOpenSubscriptionUrl: (id: string, kind: 'renew' | 'support', origin: string) => Promise<void> | void;
}

export const ServersSettingsView: React.FC<ServersSettingsViewProps> = React.memo(({
  state,
  category,
  onCategory,
  onOpenTunnels,
  refreshDone,
  profileBusy,
  lastRefresh,
  editSubscription,
  onSnapshot,
  isBusyCore,
  onSetConnectionMode,
  onToggleHotspotLte,
  onSetAutostart,
  onSetChromeCompatibility,
  onSetProviderRules,
  onSetDnsSettings,
  onSetDnsFakeIp,
  onSetIpv6Enabled,
  onSetAllowLan,
  onSetHideDeviceHwid,
  onSetAntiDpiSettings,
  onOpenSubscriptionUrl,
  onSetAutoPing,
  onSetFaceitRoutingSettings,
  onSetGeminiCalibrationSettings,
  onRunGeminiCalibration,
  onCheckAppUpdate,
  onDownloadAppUpdate,
  onCancelAppUpdate,
  onInstallAppUpdate,
  onOpenReleasePage,
}) => {
  const { t, language, setLanguage, savingLanguage } = useI18n();
  const [confirmMove, setConfirmMove] = React.useState(false);
  const [viewBusy, setViewBusy] = React.useState(false);
  const [viewError, setViewError] = React.useState('');
  async function toggleSetting(setting: 'view' | 'expiry' | 'resume') {
    if (viewBusy) return;
    setViewBusy(true);
    setViewError('');
    try {
      if (setting === 'view') {
        const enabled = !state.simpleMode;
        onSnapshot(bridge.isNativeHost ? await bridge.setSimpleMode({ enabled }) : { ...state, simpleMode: enabled });
      } else if (setting === 'resume') {
        onSnapshot(bridge.isNativeHost ? await bridge.resumeSubscriptionRequests() : { ...state, subscriptionRequestsPaused: false });
      } else {
        const enabled = state.expiryReminders === false;
        onSnapshot(bridge.isNativeHost ? await bridge.setExpiryReminders(enabled) : { ...state, expiryReminders: enabled });
      }
    } catch (ex) { setViewError(ex instanceof Error ? ex.message : t('app.commandFailed')); }
    finally { setViewBusy(false); }
  }
  const otherCopy = state.autostartStatus === 'otherRun' || state.autostartStatus === 'otherTask';
  const autostartConflict = otherCopy || state.autostartStatus === 'unavailable' || state.autostartStatus === 'conflict';
  const dns = useDnsSettings(state, onSetDnsSettings);
  const isSystemProxy = state.connectionMode === 'SystemProxy';
  const proxyModeBlockedByGuard = Boolean(state.guardEnabled);

  // Category 6 is the saved session and welcome shortcut for the zapret disclosure.
  const page = category === 6 ? 5 : category;
  const zapretSection = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (category === 6) zapretSection.current?.scrollIntoView({ block: 'nearest' });
  }, [category]);
  const categories = [
    { id: 0, label: t('settings.catGeneral') },
    { id: 1, label: t('settings.catAppearance') },
    { id: 2, label: t('settings.catSubscriptions') },
    { id: 3, label: t('settings.catRoutes') },
    { id: 5, label: t('advanced.title') },
    { id: 4, label: t('settings.catUpdates') },
  ];

  return (
    <div className="space-y-5 pb-8" data-settings-page={page}>
      <div className="flex items-center justify-between gap-2">
        <h1 className="text-lg font-bold text-zinc-100">{t('settings.title')}</h1>

      </div>
      <nav className="categories">
        {categories.filter(c => !state.simpleMode || c.id !== 3).map(({ id, label }) => (
          <button key={id} data-settings-cat={id}
            aria-current={page === id ? 'page' : undefined}
            onClick={() => onCategory(id)}>
            {label}
          </button>
        ))}
      </nav>
      <div className="settings-group space-y-4" key={category}>
        {category === 1 && <Appearance />}
        {category === 0 && (
          <>
            <section className="general-app material" aria-label={t('settings.app')}>
              <div className="preference-line" data-testid="view-setting">
                <PanelBottomClose size={17} aria-hidden />
                <div><h2>{t('simple.advanced')}</h2><p className="muted text-xs">{t('simple.advancedHint')}</p></div>
                <button className="cv-toggle" type="button" role="switch" aria-checked={!state.simpleMode}
                  aria-label={t('simple.advanced')} disabled={viewBusy} onClick={() => void toggleSetting('view')}>
                  <SwitchThumb checked={!state.simpleMode} />
                </button>
              </div>
              {viewError && <p role="alert" className="error-box">{viewError}</p>}
              <div data-testid="language-card" className="preference-line" title={t('settings.languageSubtitle')}>
                <Languages size={17} aria-hidden />
                <h2>{t('settings.languageTitle')}</h2>
                <div
                  className="segmented shrink-0"
                  role="group"
                  aria-label={t('settings.languageGroupAria')}
                >
                  {SUPPORTED_LANGUAGES.map((code) => (
                    <button
                      key={code}
                      type="button"
                      data-testid={`language-option-${code}`}
                      aria-pressed={language === code}
                      disabled={savingLanguage}
                      onClick={() => void setLanguage(code)}
                    >
                      {LANGUAGE_META[code].nativeLabel}
                    </button>
                  ))}
                </div>
              </div>
              <label className="preference-line" title={t('settings.autostartWindowsDesc')}>
                <Power size={17} aria-hidden />
                <span>{t('settings.autostartWindows')}</span>
                <button className="cv-toggle" type="button" role="switch"
                  disabled={autostartConflict} aria-label={t('settings.autostartWindows')} aria-checked={state.autostartEnabled}
                  onClick={() => onSetAutostart(!state.autostartEnabled, state.startMinimizedToTray)}>
                  <SwitchThumb checked={state.autostartEnabled} />
                </button>
              </label>
              {autostartConflict && (
                <div className="startup-conflict" data-testid="autostart-conflict">
                  <p>{otherCopy
                    ? t('settings.autostartOther', { version: state.autostartPreviousVersion ?? '' })
                    : t('settings.autostartUnknown')}</p>
                  {otherCopy && <p className="muted">{state.autostartPreviousPath}</p>}
                  {state.canMoveAutostart ? (
                    <button className="soft" type="button" onClick={() => setConfirmMove(true)}>
                      {t('settings.autostartMove')}
                    </button>
                  ) : otherCopy && <p className="muted">{t('settings.autostartManual')}</p>}
                </div>
              )}
              {confirmMove && state.canMoveAutostart && (
                <Dialog title={t('settings.autostartMove')} close={() => setConfirmMove(false)}>
                  <div className="source-form startup-conflict" data-testid="autostart-move">
                    <p>{t('settings.autostartConfirm', { version: state.appUpdate?.currentVersion ?? '' })}</p>
                    <p className="muted">{state.autostartCurrentPath}</p>
                    <div className="dialog-actions">
                      <button type="button" className="soft" onClick={() => setConfirmMove(false)}>{t('common.cancel')}</button>
                      <button type="button" className="primary" onClick={() => {
                        setConfirmMove(false);
                        onSetAutostart(true, state.startMinimizedToTray, true);
                      }}>{t('settings.autostartMove')}</button>
                    </div>
                  </div>
                </Dialog>
              )}
              <label className="preference-line" title={t('settings.autostartMinimizedDesc')}>
                <PanelBottomClose size={17} aria-hidden />
                <span>{t('settings.autostartMinimized')}</span>
                <button className="cv-toggle" type="button" role="switch"
                  disabled={autostartConflict} aria-label={t('settings.autostartMinimized')} aria-checked={state.startMinimizedToTray}
                  onClick={() => onSetAutostart(state.autostartEnabled, !state.startMinimizedToTray)}>
                  <SwitchThumb checked={state.startMinimizedToTray} />
                </button>
              </label>
            </section>

            <section className="general-connection material" data-testid="connection-mode-card">
              <h2>{t('settings.connModeTitle')}</h2>
              <div className="connection-options">
                {(['Tun', 'SystemProxy'] as const).map((mode) => {
                  const tun = mode === 'Tun';
                  const selected = tun ? !isSystemProxy : isSystemProxy;
                  const Icon = tun ? Network : Globe;
                  return (
                    <button key={mode} type="button" className="connection-option"
                      data-testid={tun ? 'connection-mode-tun' : 'connection-mode-proxy'}
                      aria-pressed={selected} disabled={isBusyCore || (!tun && proxyModeBlockedByGuard)}
                      onClick={() => { if (!selected) void onSetConnectionMode(mode); }}>
                      <span className="mode-title">
                        <Icon size={16} aria-hidden />
                        {t(tun ? 'settings.connModeTun' : 'settings.connModeProxy')}
                        <span className="mode-indicator" aria-hidden>{selected && <Check size={12} strokeWidth={3} />}</span>
                      </span>
                      <span className="setting-hint">{t(tun ? 'settings.connModeTunDesc' : 'settings.connModeProxyDesc')}</span>
                    </button>
                  );
                })}
              </div>
              {state.coreRunning && isSystemProxy && state.systemProxyActive && state.systemProxyPort && (
                <div
                  data-testid="system-proxy-status-line"
                  className="px-3.5 py-2 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 flex items-center gap-2 text-xs text-zinc-300 tabular-nums"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>{t('settings.connModeProxyActive', { port: state.systemProxyPort })}</span>
                </div>
              )}

              {proxyModeBlockedByGuard && (
                <p className="text-xs text-zinc-400 leading-relaxed">
                  {t('settings.connModeProxyBlockedByGuard')}
                </p>
              )}
              <GuardCard state={state} onSnapshot={onSnapshot} />
            </section>
            <BackupCard state={state} onSnapshot={onSnapshot} />
          </>
        )}
        <AdvancedSettings
          active={page === 5 && !state.simpleMode}
          state={state}
          onSetChromeCompatibility={onSetChromeCompatibility}
          onSetDnsFakeIp={onSetDnsFakeIp}
          onSetIpv6Enabled={onSetIpv6Enabled}
          onSetAllowLan={onSetAllowLan}
          onSetHideDeviceHwid={onSetHideDeviceHwid}
          onSetAntiDpiSettings={onSetAntiDpiSettings}
          onToggleHotspotLte={onToggleHotspotLte}
          onSetAutoPing={onSetAutoPing}
          dns={dns}
        />
        {page === 5 && <div ref={zapretSection}>
          <SettingsFold id="zapret" title="zapret 2" icon={Unplug} hint="YouTube · Discord"
            initiallyOpen={category === 6} trackHeight
            status={state.zapret?.running ? t('zap.active') : state.zapret?.installed ? t('common.off') : undefined}>
            <ZapretPanel state={state} update={onSnapshot} openTunnels={state.simpleMode ? () => onCategory(0) : onOpenTunnels} />
          </SettingsFold>
        </div>}
        {category === 2 && (
          <>
            {state.simpleMode && !!state.subscriptions?.length && <MainRecovery state={state} sync={onSnapshot} />}
            <Profiles state={state} edit={editSubscription} busy={profileBusy}
              done={refreshDone} lastRefresh={lastRefresh}
              onOpenSubscriptionUrl={onOpenSubscriptionUrl} />
            <section className="material expiry-card">
              <div className="expiry-row">
                <Bell size={17} aria-hidden />
                <div>
                  <h2>{t('profiles.reminder')}</h2>
                  <p className="muted text-xs" id="expiry-hint">{t('profiles.reminderHint')}</p>
                </div>
                <button className="cv-toggle" type="button" role="switch" data-testid="expiry-reminders" aria-describedby="expiry-hint"
                  disabled={viewBusy} aria-label={t('profiles.reminder')} aria-checked={state.expiryReminders !== false}
                  onClick={() => void toggleSetting('expiry')}>
                  <SwitchThumb checked={state.expiryReminders !== false} />
                </button>
              </div>
              {state.subscriptionRequestsPaused && <div className="preference-line mt-4">
                <span>{t('profiles.paused')}</span>
                <button className="soft" type="button" data-testid="resume-requests" disabled={viewBusy} onClick={() => void toggleSetting('resume')}>
                  {t('profiles.resume')}
                </button>
              </div>}
              {viewError && <p role="alert" className="error-box">{viewError}</p>}
            </section>
          </>
        )}
        <UpdateSettings
          onSnapshot={onSnapshot}
          active={category === 4}
          state={state}
          onCheckAppUpdate={onCheckAppUpdate}
          onDownloadAppUpdate={onDownloadAppUpdate}
          onCancelAppUpdate={onCancelAppUpdate}
          onInstallAppUpdate={onInstallAppUpdate}
          onOpenReleasePage={onOpenReleasePage}
        />
        <RoutingSettings
          active={category === 3}
          state={state}
          onSnapshot={onSnapshot}
          isBusyCore={isBusyCore}
          onSetProviderRules={onSetProviderRules}
          onSetFaceitRoutingSettings={onSetFaceitRoutingSettings}
          onSetGeminiCalibrationSettings={onSetGeminiCalibrationSettings}
          onRunGeminiCalibration={onRunGeminiCalibration}
        />
      </div>
    </div>
  );
});
