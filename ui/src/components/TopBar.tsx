import { connection } from '../power';
import { profilesOf } from '../subscriptions';
import { ActionIcon } from '../motion';
import { useI18n } from '../i18n';
import React from 'react';
import { CircleHelp, Maximize2, Minus, X } from 'lucide-react';
import type { AppStateSnapshot } from '../types';
import { formatUpdatedTime } from '../utils/formatters';

interface TopBarProps {
  state: AppStateSnapshot;
  showMode: boolean;
  isNativeHost: boolean;
  isRefreshingSub: boolean;
  busy: boolean;
  refreshDone: number;
  onHelp: () => void;
  onRefreshSubscription: () => void;
  onWindowAction: (action: 'minimize' | 'maximize' | 'close' | 'hideToTray' | 'drag') => void;
}

export const TopBar: React.FC<TopBarProps> = React.memo(({
  state,
  isNativeHost,
  showMode,
  isRefreshingSub,
  busy,
  refreshDone,
  onHelp,
  onRefreshSubscription,
  onWindowAction,
}) => {
  const { t, language } = useI18n();
  const { mode, label } = connection(state);
  const enabled = profilesOf(state).filter(p => p.enabled && p.meta.hasSourceUrl);
  const latest = enabled.map(p => p.meta.updatedAt).filter(Boolean).sort().at(-1);
  const caption = enabled.length > 1 ? t('topbar.refreshSubscriptions') : t('topbar.refreshSubscription');
  const handleHeaderMouseDown = (e: React.MouseEvent<HTMLElement>) => {
    if (e.button !== 0) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest('.app-no-drag, button, input, select, a')) return;
    onWindowAction('drag');
  };

  const handleHeaderDoubleClick = (e: React.MouseEvent<HTMLElement>) => {
    const target = e.target as HTMLElement | null;
    if (target?.closest('.app-no-drag, button, input, select, a')) return;
    onWindowAction('maximize');
  };

  return (
    <header
      onMouseDown={handleHeaderMouseDown}
      onDoubleClick={handleHeaderDoubleClick}
      className="app-drag-region h-12 shrink-0 flex items-center justify-between px-4 bg-[#09090b] border-b border-[#222228] z-30"
    >
      {/* Left: Brand */}
      <div className="flex items-center gap-3 min-w-0">
        <div className="flex items-center gap-2.5">
          <svg
            viewBox="0 0 32 32"
            fill="none"
            className="brand-icon"
            data-mode={mode}
            aria-label={label}
            role="img"
          >
            <defs>
              <linearGradient
                id="carbonShieldGrad"
                x1="16"
                y1="2"
                x2="16"
                y2="30"
                gradientUnits="userSpaceOnUse"
              >
                <stop offset="0%" stopColor="#222228" />
                <stop offset="100%" stopColor="#111115" />
              </linearGradient>
            </defs>
            <polygon
              points="16,2 28,6.5 27,17 16,30 5,17 4,6.5"
              fill="url(#carbonShieldGrad)"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinejoin="miter"
            />
            <polyline
              data-shield-check
              pathLength="1"
              points={
                mode === 'mainOn'
                  ? '10,16 14.2,20.2 22,11.5'
                  : mode === 'tunnelsOnly'
                    ? '10,19 10,13 22,13 22,9'
                    : mode === 'blocked'
                      ? '10,16 22,16'
                      : ''
              }
              fill="none"
              stroke="currentColor"
              strokeWidth="2.8"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
          <div className="flex items-baseline gap-2">
            <span className="text-sm font-semibold tracking-tight text-zinc-100">CarbonVPN</span>
            {showMode && mode !== 'mainOn' && state.coreRunning && (
              <span className="title-mode" data-mode={mode}>
                {label}
              </span>
            )}
            {!isNativeHost && (
              <span className="text-[10px] font-medium px-1.5 py-0.5 rounded bg-[#18181c] text-zinc-400 border border-[#2a2a31]">
                DEMO
              </span>
            )}
          </div>
        </div>

        {state.isSelfTestMode && (
          <span className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-[#18181c] text-zinc-300 border border-[#2d2d35]">
            Self-Test
          </span>
        )}

        {state.isPreviewMode && (
          <span
            title={t('topbar.previewTitle')}
            className="px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-[#18181c] text-zinc-300 border border-[#2f2f38]"
          >
            {t('topbar.previewBadge')}
          </span>
        )}

        {!state.serviceModeAvailable && !state.isElevated && !state.coreRunning && !state.isSelfTestMode && !state.isPreviewMode && (
          <span
            title={t('topbar.uacTitle')}
            className="px-2 py-0.5 rounded-full text-[11px] font-medium bg-[#16161a] text-zinc-400 border border-[#292930]"
          >
            {t('topbar.uacBadge')}
          </span>
        )}
      </div>

      {/* Right: Refresh Subscription + Window Controls */}
      <div className="app-no-drag flex items-center gap-2">
        {!state.simpleMode && <>
        <button
          type="button"
          onClick={onRefreshSubscription}
          disabled={busy || !enabled.length}
          className="refresh-capsule"
          aria-busy={isRefreshingSub}
          title={enabled.length ? t('topbar.refreshActiveTitle') : t('topbar.refreshEmptyTitle')}
        >
          <ActionIcon busy={isRefreshingSub} done={refreshDone} />
          <span>{caption}</span>
          {latest && <span className="refresh-time">{formatUpdatedTime(latest, language)}</span>}
        </button>

        <div className="h-4 w-px bg-[#24242a] mx-1" />
        </>}

        <div className="flex items-center gap-1">
          <button type="button" className="icon-btn" data-open-help="" onClick={onHelp}
            aria-label={t('help.title')} title={t('help.title')}><CircleHelp size={17} /></button>
          <button
            type="button"
            data-caption
            onClick={() => onWindowAction('minimize')}
            title={t('topbar.minimize')}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#1b1b20] transition-colors cursor-pointer"
          >
            <Minus className="w-4 h-4" />
          </button>
          <button
            type="button"
            data-caption
            onClick={() => onWindowAction('maximize')}
            title={t('topbar.maximize')}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#1b1b20] transition-colors cursor-pointer"
          >
            <Maximize2 className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            data-caption
            onClick={() => onWindowAction('close')}
            title={t('topbar.closeToTray')}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#272024] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>
    </header>
  );
});
