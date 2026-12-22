import { usingSavedServers } from '../subscriptions';
import { PingBadge } from '../ping';
import { NavHighlight, useValueFlash } from '../motion';
import { useActiveRadarCount } from '../radarStore';
import { useI18n } from '../i18n';
import React from 'react';
import { Activity, Gamepad2, Home, KeyRound, Route, Server, Settings } from 'lucide-react';
import type { AppStateSnapshot, NavTabId } from '../types';
import { formatBytes, formatExpireDate } from '../utils/formatters';

export type { NavTabId };

interface SidebarProps {
  activeTab: NavTabId;
  openSubscription: () => void;
  showPing: () => void;
  onSelectTab: (tab: NavTabId) => void;
  state: AppStateSnapshot;
}

export const Sidebar: React.FC<SidebarProps> = React.memo(({
  activeTab,
  openSubscription,
  showPing,
  onSelectTab,
  state,
}) => {
  const { t, language, formatNodeCount } = useI18n();
  const activeRadarCount = useActiveRadarCount();
  const countRef = useValueFlash(activeRadarCount);
  const alwaysOnCount = state.tunnels.filter((t) => !t.isHidden && t.enabled && t.alwaysOn).length;

  const disabled = !!state.subscriptions?.length && state.subscriptions.every(p => !p.enabled);
  const recovery = (state.recoverableProfiles ?? 0) > 0;
  const cached = usingSavedServers(state.subscription);
  const status = recovery ? t('sidebar.subStatusRecover')
    : disabled ? t('sidebar.subStatusDisabled')
    : cached ? t('sidebar.subStatusSaved')
    : state.subscription.lastError ? t('sidebar.subStatusError')
    : state.subscription.hasSourceUrl ? t('sidebar.subStatusReady')
    : state.subscription.nodeCount > 0 ? t('sidebar.subStatusLocal')
    : t('sidebar.subStatusNoLink');
  const usedBytes = (state.subscription.uploadBytes || 0) + (state.subscription.downloadBytes || 0);
  const totalBytes = state.subscription.totalBytes || 0;
  const usagePct = totalBytes > 0 ? Math.min(100, Math.max(0, (usedBytes / totalBytes) * 100)) : 0;

  const navItems: Array<{
    id: NavTabId;
    label: string;
    icon: React.ReactNode;
    badge?: string | number | null;
  }> = [
    {
      id: 'dashboard',
      label: t('nav.dashboard'),
      icon: <Home className="w-4 h-4" />,
      badge: null,
    },
    {
      id: 'tunnels',
      label: t('nav.tunnels'),
      icon: <Route className="w-4 h-4" />,
      badge: alwaysOnCount > 0 ? alwaysOnCount : null,
    },
    {
      id: 'radar',
      label: t('nav.radar'),
      icon: <Activity className="w-4 h-4" />,
      badge: state.coreRunning && activeRadarCount > 0 ? activeRadarCount : null,
    },
    {
      id: 'game',
      label: t('game.title'),
      icon: <Gamepad2 className="w-4 h-4" />,
    },
    {
      id: 'vps',
      label: 'VPS',
      icon: <Server className="w-4 h-4" />,
    },
    {
      id: 'settings',
      label: t('nav.settings'),
      icon: <Settings className="w-4 h-4" />,
    },
  ];

  return (
    <aside className="w-64 shrink-0 bg-[#0c0c0f] border-r border-[#222228] flex flex-col justify-between p-3">
      {/* Navigation */}
      <nav className="space-y-1">
        {navItems.map((item) => {
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              data-nav={item.id}
              aria-current={isActive ? 'page' : undefined}
              type="button"
              onClick={() => onSelectTab(item.id)}
              className={`relative isolate w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-xl text-left transition-colors cursor-pointer border ${
                isActive
                  ? 'border-transparent text-zinc-100'
                  : 'bg-transparent border-transparent text-zinc-400 hover:bg-[#131317] hover:text-zinc-200'
              }`}
            >
              {isActive && <NavHighlight />}
              <div className="flex items-center gap-3 min-w-0">
                <div
                  className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 border transition-colors ${
                    isActive
                      ? 'bg-[#232329] border-[#3e3e48] text-zinc-100'
                      : 'bg-[#131317] border-[#222228] text-zinc-400'
                  }`}
                >
                  {item.icon}
                </div>
                <div className="min-w-0">
                  <div className="text-[13px] font-semibold truncate">{item.label}</div>
                </div>
              </div>

              {item.badge !== null && item.badge !== undefined && (
                <span
                  ref={item.id === 'radar' ? countRef : undefined}
                  className={`shrink-0 px-2 py-0.5 rounded-md text-[10px] font-semibold border ${
                    isActive
                      ? 'bg-[#26262e] text-zinc-100 border-[#3c3c46]'
                      : 'bg-[#16161a] text-zinc-300 border-[#282830]'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {activeTab !== 'dashboard' && <PingBadge go={showPing} />}
      <div className="space-y-2">
        {state.hotspotLteMode && (
          <div className="px-3 py-2 rounded-xl lte-active border flex items-center justify-between">
            <span className="text-[11px] font-medium text-sky-200">{t('sidebar.lteMode')}</span>
            <span className="w-1.5 h-1.5 rounded-full bg-sky-300 shadow-[0_0_8px_#7dd3fc55]" />
          </div>
        )}

        <button className="subscription-card" onClick={openSubscription} title={t('sidebar.manageSubscriptions')}>
          <strong>
            <KeyRound size={15} />
            <span className="truncate">{disabled || recovery ? t('dashboard.subscriptionsBtn') : state.subscription.title || t('sidebar.defaultSubTitle')}</span>
            {(state.subscriptions?.length ?? 0) > 1 && <small className="profile-count">+{state.subscriptions!.length - 1}</small>}
          </strong>
          <span>
            {!disabled && !recovery && <>{formatNodeCount(state.subscription.nodeCount)} · </>}{status}
          </span>
          {totalBytes > 0 && (
            <>
              <span>
                {formatBytes(usedBytes, language)} / {formatBytes(totalBytes, language)}
              </span>
              <div className="run-track">
                <i style={{ transform: 'scaleX(' + usagePct / 100 + ')' }} />
              </div>
            </>
          )}
          {state.subscription.expiryConfirmedAt && (!state.subscription.accessIssue || cached) && state.subscription.expireUnix > 0 && (
            <span>{formatExpireDate(state.subscription.expireUnix, language)}</span>
          )}
          {state.subscription.deviceLimitReached && (
            <span className="warn-text">{t('sidebar.deviceLimit')}</span>
          )}
        </button>
      </div>
    </aside>
  );
});
