import React, { useState } from 'react';
import { CheckCircle2, Download, ExternalLink, ChevronDown, Check, Monitor, MousePointer2, RefreshCw } from 'lucide-react';
import { useI18n } from '../i18n';
import { RefreshGlyph } from '../motion';
import type { AppStateSnapshot } from '../types';
import { formatBytes, formatUpdatedTime } from '../utils/formatters';
import { Support } from './Diagnostics';
import { Reports } from './Reports';
import { Confirm } from './Controls';
import { bridge } from '../bridge';

export interface UpdateSettingsProps {
  state: AppStateSnapshot;
  onCheckAppUpdate: () => Promise<void> | void;
  onDownloadAppUpdate: () => void;
  onCancelAppUpdate: () => void;
  onInstallAppUpdate: (version: string, sha256: string) => Promise<void> | void;
  onOpenReleasePage: (url: string) => void;
}

interface Props extends UpdateSettingsProps {
  active: boolean;
  onSnapshot: (state: AppStateSnapshot) => void;
}

export function UpdateSettings({
  state,
  onSnapshot,
  onCheckAppUpdate,
  onDownloadAppUpdate,
  onCancelAppUpdate,
  onInstallAppUpdate,
  onOpenReleasePage,
  active,
}: Props) {
  const { t, language } = useI18n();
  const appUpdate = state.appUpdate ?? {
    currentVersion: '2.1.6',
    latestVersion: null,
    updateAvailable: false,
    status: 'idle',
    downloadProgress: null,
    downloadedBytes: 0,
    totalBytes: 0,
    assetName: null,
    assetKind: null,
    downloadUrl: null,
    expectedSha256: null,
    releaseUrl: null,
    releaseNotes: null,
    publishedAt: null,
    checkedAt: null,
    error: null,
  };
  const isCheckingUpdate = appUpdate.status === 'checking';
  const isDownloadingUpdate = ['downloading', 'verifying'].includes(appUpdate.status);
  const ready = appUpdate.status === 'ready';
  const [menu, setMenu] = useState(false);
  const [enableBoot,setEnableBoot] = useState(false);
  const [changing, setChanging] = useState(false);
  const [choice, setChoice] = useState<{ atBoot: boolean; version: string; sha256: string }>();
  const { latestVersion: version, expectedSha256: sha256 } = appUpdate;
  const confirmInstall = (atBoot: boolean) => {
    if (version && sha256) setChoice({ atBoot, version, sha256 });
  };
  const [error, setError] = useState('');
  async function maintenance(mode: NonNullable<AppStateSnapshot['appMaintenance']>) {
    setMenu(false);
    if (mode === 'boot' && !state.autostartEnabled && !enableBoot && bridge.isNativeHost) {
      setEnableBoot(true); return;
    }
    setEnableBoot(false);
    setChanging(true);
    setError('');
    try {
      if (mode === 'boot' && bridge.isNativeHost && !state.autostartEnabled) {
        if (state.autostartStatus && state.autostartStatus !== 'off') throw new Error(t('updates.bootNeed'));
        const started = await bridge.setAutostart(true, state.startMinimizedToTray);
        onSnapshot(started);
        if (!started.autostartEnabled) throw new Error(t('updates.bootNeed'));
      }
      onSnapshot(bridge.isNativeHost ? await bridge.setAppMaintenance(mode) : { ...state, appMaintenance: mode, offerAppMaintenance: false });
    } catch (ex) { setError(ex instanceof Error ? ex.message : t('app.commandFailed')); }
    finally { setChanging(false); }
  }
  async function schedule(enabled: boolean) {
    if (!appUpdate.latestVersion || !appUpdate.expectedSha256) return;
    setChanging(true);
    setError('');
    try {
      onSnapshot(await bridge.scheduleUpdate(enabled, appUpdate.latestVersion, appUpdate.expectedSha256));
    } catch (ex) { setError(ex instanceof Error ? ex.message : t('app.commandFailed')); }
    finally { setChanging(false); }
  }
  const [later, setLater] = useState(false);
  React.useEffect(() => {
    setMenu(false); setEnableBoot(false); setLater(false);
    setChoice(undefined);
  }, [active, ready, appUpdate.latestVersion, appUpdate.expectedSha256]);
  const isInstallingUpdate = appUpdate.status === 'installing';
  const isUpdateBusy = isCheckingUpdate || isDownloadingUpdate || isInstallingUpdate;

  const [stalled, setStalled] = useState(false);
  React.useEffect(() => {
    setStalled(false);
    if (!isDownloadingUpdate || appUpdate.downloadProgress === 100) return;
    const timer = window.setTimeout(() => setStalled(true), 4500);
    return () => window.clearTimeout(timer);
  }, [isDownloadingUpdate, appUpdate.downloadedBytes, appUpdate.downloadProgress]);

  if (!active) return null;

  const mode = state.appMaintenance ?? 'manual';
  const options = ['manual','prepare','boot'] as const;
  const titles = { manual:t('updates.manual'), prepare:t('updates.prepare'), boot:t('updates.boot'), check:t('updates.checkOnly') };
  const hints = { manual:t('updates.manualHint'), prepare:t('updates.prepareHint'), boot:t('updates.bootHint'), check:t('updates.checkHint') };
  const when = appUpdate.checkedAt ? formatUpdatedTime(appUpdate.checkedAt,language) : '';
  return <div className="studio"><div className="stack autoheight">
      <section data-testid="app-update-card" className="card inner update-card">
        <div className="row gap16">
          <div className="icon titleicon"><Download size={21}/></div>
          <div><h3>CarbonVPN {appUpdate.currentVersion}</h3>
            <div className="row sm" role="status">
              {appUpdate.status === 'up_to_date' && <><CheckCircle2 size={15} className="green"/>
                {t('updates.latest')}{when && t('updates.checkedAt',{time:when})}</>}
              {appUpdate.status !== 'up_to_date' && (isCheckingUpdate ? t('updates.checking')
                : appUpdate.checkUnavailable ? t('updates.unavailable')
                : when ? t('updates.last',{time:when}) : t('updates.unchecked'))}
            </div></div>
          <button type="button" className="btn push" disabled={isUpdateBusy || changing}
            onClick={()=>void onCheckAppUpdate()}><RefreshGlyph busy={isCheckingUpdate} size={15}/>
            {t(isCheckingUpdate ? 'updates.checking':'updates.checkBtn')}</button>
        </div>
        <div className="divider mt" />
        <div className="setting row">
          <div><b>{t('updates.background')}</b><small>{hints[mode]}</small></div>
          <div className="push policy-wrap" onBlur={e=>{if(!e.currentTarget.contains(e.relatedTarget))setMenu(false)}}
            onKeyDown={e=>{if(e.key==='Escape')setMenu(false)}}>
            <button type="button" className="field compact" data-maintenance="" aria-expanded={menu}
              disabled={changing||isUpdateBusy} onClick={()=>setMenu(!menu)}>{titles[mode]}<ChevronDown size={16}/></button>
            {menu && <div className="chooser">{options.map((m,i)=>{
              const Icon=[MousePointer2,RefreshCw,Monitor][i];
              return <button key={m} className="choice" data-mode={m} aria-pressed={mode===m} onClick={()=>void maintenance(m)}>
                <Icon size={18}/><span><b>{titles[m]}</b><small>{hints[m]}</small></span>
                {mode===m && <Check size={18} className="push"/>}</button>;
            })}</div>}
          </div>
        </div>
        {enableBoot && <Confirm title={titles.boot} body={t('updates.bootConfirm')} action={t('common.apply')}
          close={()=>setEnableBoot(false)} accept={()=>void maintenance('boot')}/>}
        {state.appMaintenancePaused && state.appMaintenance !== 'manual' &&
          <p role="status" className="muted text-xs">{t(state.appMaintenancePaused === 'game' ? 'updates.playing' :
            state.appMaintenancePaused === 'cost' ? 'updates.metered' : 'updates.waitVpn')}</p>}
        {error && <p className="error-box" role="alert">{error}</p>}

        {!isUpdateBusy && appUpdate.updateAvailable && (
          <div className="p-3.5 rounded-xl bg-[#16161d] border border-zinc-600/60 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="space-y-0.5">
                <div className="text-xs font-bold text-zinc-100">
                  {ready ? t('updates.ready', { version: appUpdate.latestVersion ?? '' }) : t('updates.availableTitle', { version: appUpdate.latestVersion ?? '' })}
                </div>
                <div className="text-[11px] text-zinc-400">
                  {appUpdate.assetName || t('updates.defaultAssetName')}
                  {appUpdate.totalBytes > 0 ? ` · ${formatBytes(appUpdate.totalBytes, language)}` : ''}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                {appUpdate.releaseUrl && (
                  <button
                    type="button"
                    onClick={() => onOpenReleasePage(appUpdate.releaseUrl!)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-[11px] font-medium bg-[#18181c] hover:bg-[#232329] text-zinc-300 border border-zinc-700/80 transition-colors cursor-pointer"
                  >
                    <span>GitHub</span>
                    <ExternalLink className="w-3 h-3" />
                  </button>
                )}
                {ready && !later && !appUpdate.installAtBoot && <button data-testid="later-update" type="button" className="text-xs text-zinc-300" onClick={() => setLater(true)}>
                  {t('updates.later')}
                </button>}
                <button
                  type="button"
                  disabled={ready && (!version || !sha256)}
                  data-testid={!ready ? 'download-update' : later ? 'show-update' : 'restart-update'}
                  onClick={() => {
                    if (!ready) onDownloadAppUpdate();
                    else if (later) setLater(false);
                    else confirmInstall(false);
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold primary transition-colors cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>
                    {ready ? (later ? t('updates.show') : t('updates.restart')) : appUpdate.error ? t('updates.retryDownload') : t('updates.updateNow')}
                  </span>
                </button>
              </div>
            </div>

            {ready && !later && version && sha256 && !appUpdate.bootInstallAttempted &&
              mode !== 'boot' && (state.autostartEnabled || appUpdate.installAtBoot) && (
                <div className="flex flex-wrap gap-2 items-center text-xs">
                  {appUpdate.installAtBoot && <span role="status">{t('updates.scheduled', { version: appUpdate.latestVersion ?? '' })}</span>}
                  <button type="button" className="soft" data-schedule-update="" disabled={changing}
                    onClick={() => appUpdate.installAtBoot ? void schedule(false) : confirmInstall(true)}>
                    {t(appUpdate.installAtBoot ? 'updates.unschedule' : 'updates.atBoot')}
                  </button>
                </div>
              )}
            {ready && appUpdate.bootInstallAttempted && <p className="muted text-xs">{t('updates.manually')}</p>}
            {choice && ready && active && choice.version === version && choice.sha256 === sha256 &&
              <Confirm title={t('updates.ready', { version: choice.version })}
                body={choice.atBoot ? t('updates.bootExplain', { version: choice.version }) : t('updates.beforeRestart')}
                action={t(choice.atBoot ? 'updates.atBoot' : 'updates.restart')}
                close={() => setChoice(undefined)}
                accept={() => {
                  setChoice(undefined);
                  if (choice.atBoot) void schedule(true);
                  else void onInstallAppUpdate(choice.version, choice.sha256);
                }} />}
            {ready && !later && state.coreRunning && <p className="text-xs text-zinc-300">{t('updates.interruption')}</p>}
            {!later && appUpdate.releaseNotes && (
              <div className="p-2.5 rounded-lg bg-[#0d0d11] border border-zinc-800/80 text-[11px] text-zinc-300 whitespace-pre-line max-h-32 overflow-y-auto leading-relaxed">
                {appUpdate.releaseNotes}
              </div>
            )}
          </div>
        )}

        {isDownloadingUpdate && (
          <div className="p-3.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 space-y-2">
            <div className="flex items-center justify-between text-xs text-zinc-200 tabular-nums">
              <span role="status">
                {appUpdate.downloadProgress === 100
                  ? t('updates.verifyingFile')
                  : stalled
                    ? t('updates.stalled')
                    : t('updates.downloading', { version: appUpdate.latestVersion ?? '' })}
              </span>
              <span className="shrink-0">
                {appUpdate.totalBytes > 0
                  ? `${appUpdate.downloadProgress ?? 0}% · ${formatBytes(appUpdate.downloadedBytes, language)} / ${formatBytes(appUpdate.totalBytes, language)}`
                  : formatBytes(appUpdate.downloadedBytes, language)}
              </span>
            </div>
            <button type="button" className="text-xs underline" onClick={onCancelAppUpdate}>{t('updates.cancel')}</button>
            <div className="h-1.5 w-full rounded-full bg-zinc-800 overflow-hidden">
              <div
                className="h-full bg-zinc-100 transition-all duration-150"
                style={{
                  width: appUpdate.totalBytes
                    ? `${Math.min(100, (100 * appUpdate.downloadedBytes) / appUpdate.totalBytes)}%`
                    : 0,
                }}
              />
            </div>
          </div>
        )}

        {isInstallingUpdate && (
          <div className="px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-700/80 flex items-center gap-2 text-xs text-zinc-200">
            <RefreshGlyph busy size={14} />
            <span>{t('updates.installing')}</span>
          </div>
        )}

        {appUpdate.error && (
          <div className="p-3 rounded-xl bg-[#1c1012] border border-red-900/50 text-xs text-red-200">
            {appUpdate.error}
            {!appUpdate.updateAvailable && (
              <button
                className="ml-2 underline"
                onClick={() =>
                  onOpenReleasePage('https://github.com/MisterAnchous/CarbonVPN/releases/latest')
                }
              >
                {t('updates.openGithub')}
              </button>
            )}
          </div>
        )}
      </section>
      <Reports />
      <Support />
    </div></div>;
}
