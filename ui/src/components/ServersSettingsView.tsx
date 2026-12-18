import React from 'react';
import { Check, CheckCircle2, Globe, Languages, Power, PanelBottomClose, Network } from 'lucide-react';
import { LANGUAGE_META, SUPPORTED_LANGUAGES, useI18n } from '../i18n';
import { SwitchThumb } from '../motion';
import type { ConnectionMode, EditSubscription } from '../types';
import { BackupCard } from './BackupCard';
import { SimpleSetup } from './SimpleMode';
import { ZapretPanel } from './ZapretPanel';
import { Appearance, Dialog } from './Controls';
import { GuardCard } from './GuardCard';
import { Profiles } from './Profiles';
import { useDnsSettings, type DnsSettingsProps } from './useDnsSettings';
import { AdvancedSettings, type AdvancedSettingsProps } from './AdvancedSettings';
import { RoutingSettings, type RoutingSettingsProps } from './RoutingSettings';
import { UpdateSettings, type UpdateSettingsProps } from './UpdateSettings';

interface ServersSettingsViewProps extends AdvancedSettingsProps, RoutingSettingsProps, UpdateSettingsProps, DnsSettingsProps {
  category: number;
  onCategory: (n: number) => void;
  refreshDone: number;
  profileBusy: string | null;
  lastRefresh?: string;
  editSubscription: EditSubscription;
  onSetConnectionMode: (mode: ConnectionMode, startCore?: boolean, bypassForeignCheck?: boolean) => Promise<void> | void;
  onSetAutostart: (enabled: boolean, startMinimized: boolean, moveExisting?: boolean) => void;
  onOpenSubscriptionUrl: (id: string, kind: 'renew' | 'support') => Promise<void> | void;
}

export const ServersSettingsView: React.FC<ServersSettingsViewProps> = React.memo(({
  state,
  category,
  onCategory,
  refreshDone,
  profileBusy,
  lastRefresh,
  editSubscription,
  onSnapshot,
  onToggleHidden,
  isBusyCore,
  onSetConnectionMode,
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
  const [simple, setSimple] = React.useState(false);
  const otherCopy = state.autostartStatus === 'otherRun' || state.autostartStatus === 'otherTask';
  const autostartConflict = otherCopy || state.autostartStatus === 'unavailable' || state.autostartStatus === 'conflict';
  const dns = useDnsSettings(state, onSetDnsSettings);
  const isSystemProxy = state.connectionMode === 'SystemProxy';
  const proxyModeBlockedByGuard = Boolean(state.guardEnabled);

  const categories = [
    { id: 0, label: t('settings.catGeneral') },
    { id: 1, label: t('settings.catAppearance') },
    { id: 2, label: t('settings.catSubscriptions') },
    { id: 3, label: t('settings.catRoutes') },
    { id: 6, label: 'zapret' },
    { id: 5, label: t('advanced.title') },
    { id: 4, label: t('settings.catUpdates') },
  ];

  return (
    <div className="space-y-5 pb-8" data-settings-page={category}>
      <div className="flex items-center justify-between gap-2">
        <h1 className="text-lg font-bold text-zinc-100">{t('settings.title')}</h1>
        {category === 0 && !!state.servers.length &&
          <button type="button" className="soft simple-open" onClick={() => setSimple(true)}>
            <Power size={15} aria-hidden />{t('simple.title')}
          </button>}
      </div>
      <nav className="categories">
        {categories.map(({ id, label }) => (
          <button key={id} data-settings-cat={id}
            aria-current={category === id ? 'page' : undefined}
            onClick={() => onCategory(id)}>
            {label}
          </button>
        ))}
      </nav>
      <div className="settings-group space-y-4" key={category}>
        {category === 1 && <Appearance />}
        {category === 6 && <ZapretPanel state={state} update={onSnapshot} />}
        {category === 0 && (
          <>
            <section className="general-app material" aria-label={t('settings.app')}>
              {simple && <SimpleSetup state={state} update={onSnapshot} close={() => setSimple(false)} />}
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
          active={category === 5}
          state={state}
          onSetChromeCompatibility={onSetChromeCompatibility}
          onSetDnsFakeIp={onSetDnsFakeIp}
          onSetIpv6Enabled={onSetIpv6Enabled}
          onSetAllowLan={onSetAllowLan}
          onSetHideDeviceHwid={onSetHideDeviceHwid}
          onSetAntiDpiSettings={onSetAntiDpiSettings}
          onSetAutoPing={onSetAutoPing}
          dns={dns}
        />
        {category === 2 && (
          <Profiles state={state} edit={editSubscription} busy={profileBusy}
            done={refreshDone} lastRefresh={lastRefresh}
            onOpenSubscriptionUrl={onOpenSubscriptionUrl} />
        )}
        <UpdateSettings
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
          onToggleHidden={onToggleHidden}
          isBusyCore={isBusyCore}
          onSetProviderRules={onSetProviderRules}
          onSetFaceitRoutingSettings={onSetFaceitRoutingSettings}
          onSetGeminiCalibrationSettings={onSetGeminiCalibrationSettings}
          onRunGeminiCalibration={onRunGeminiCalibration}
          dns={dns}
        />
      </div>
    </div>
  );
});
