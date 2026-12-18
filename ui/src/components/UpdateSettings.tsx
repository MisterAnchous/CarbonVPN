import React, { useState } from 'react';
import { CheckCircle2, Download, ExternalLink } from 'lucide-react';
import { useI18n } from '../i18n';
import { RefreshGlyph } from '../motion';
import type { AppStateSnapshot } from '../types';
import { formatBytes, formatUpdatedTime } from '../utils/formatters';
import { Diagnostics } from './Diagnostics';
import { Reports } from './Reports';

export interface UpdateSettingsProps {
  state: AppStateSnapshot;
  onCheckAppUpdate: () => Promise<void> | void;
  onDownloadAppUpdate: () => void;
  onCancelAppUpdate: () => void;
  onInstallAppUpdate: () => Promise<void> | void;
  onOpenReleasePage: (url: string) => void;
}

interface Props extends UpdateSettingsProps {
  active: boolean;
}

export function UpdateSettings({
  state,
  onCheckAppUpdate,
  onDownloadAppUpdate,
  onCancelAppUpdate,
  onInstallAppUpdate,
  onOpenReleasePage,
  active,
}: Props) {
  const { t, language } = useI18n();
  const appUpdate = state.appUpdate ?? {
    currentVersion: '2.1.4',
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
  const [later, setLater] = useState(false);
  React.useEffect(() => { setLater(false); }, [active, ready]);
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

  return (
    <>
      <Diagnostics />
      <Reports />
      <div
        data-testid="app-update-card"
        className="p-5 rounded-2xl bg-[#121215] border border-zinc-800/80 space-y-4"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-700/80 flex items-center justify-center text-zinc-200">
              <Download className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-sm font-bold text-zinc-100">{t('updates.title')}</h2>
              <p className="text-xs text-zinc-400">
                {t('updates.currentVersion', { version: appUpdate.currentVersion })}
                {appUpdate.checkedAt
                  ? t('updates.checkedAt', { time: formatUpdatedTime(appUpdate.checkedAt, language) })
                  : t('updates.manualCheck')}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => void onCheckAppUpdate()}
            disabled={isUpdateBusy}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-200 border border-zinc-700/80 transition-colors cursor-pointer disabled:opacity-50"
          >
            <RefreshGlyph busy={isCheckingUpdate} size={15} />
            <span>{isCheckingUpdate ? t('updates.checking') : t('updates.checkBtn')}</span>
          </button>
        </div>

        {appUpdate.status === 'up_to_date' && (
          <div className="px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 flex items-center gap-2 text-xs text-zinc-300">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{t('updates.upToDate', { version: appUpdate.currentVersion })}</span>
          </div>
        )}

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
                {ready && !later && <button data-testid="later-update" type="button" className="text-xs text-zinc-300" onClick={() => setLater(true)}>
                  {t('updates.later')}
                </button>}
                <button
                  type="button"
                  data-testid={!ready ? 'download-update' : later ? 'show-update' : 'restart-update'}
                  onClick={() => {
                    if (!ready) onDownloadAppUpdate();
                    else if (later) setLater(false);
                    else void onInstallAppUpdate();
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>
                    {ready ? (later ? t('updates.show') : t('updates.restart')) : appUpdate.error ? t('updates.retryDownload') : t('updates.updateNow')}
                  </span>
                </button>
              </div>
            </div>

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
      </div>
    </>
  );
}
