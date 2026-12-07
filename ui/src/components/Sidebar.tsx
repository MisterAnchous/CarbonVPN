import React from 'react';
import {
  Activity,
  Home,
  KeyRound,
  Route,
  Settings,
} from 'lucide-react';
import type { AppStateSnapshot, NavTabId } from '../types';
import { formatBytes, formatExpireDate } from '../utils/formatters';

export type { NavTabId };

interface SidebarProps {
  activeTab: NavTabId;
  onSelectTab: (tab: NavTabId) => void;
  state: AppStateSnapshot;
  activeRadarCount: number;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelectTab,
  state,
  activeRadarCount,
}) => {
  const alwaysOnCount = state.tunnels.filter(
    (t) => !t.isHidden && t.enabled && t.alwaysOn
  ).length;

  const usedBytes =
    (state.subscription.uploadBytes || 0) +
    (state.subscription.downloadBytes || 0);
  const totalBytes = state.subscription.totalBytes || 0;
  const usagePct =
    totalBytes > 0
      ? Math.min(100, Math.max(0, (usedBytes / totalBytes) * 100))
      : 0;

  const navItems: Array<{
    id: NavTabId;
    label: string;
    icon: React.ReactNode;
    badge?: string | number | null;
  }> = [
    {
      id: 'dashboard',
      label: 'Главная',
      icon: <Home className="w-4 h-4" />,
      badge: state.coreRunning
        ? state.mainVpnEnabled
          ? 'ВКЛ'
          : 'ТУНН.'
        : null,
    },
    {
      id: 'tunnels',
      label: 'Мои туннели',
      icon: <Route className="w-4 h-4" />,
      badge: alwaysOnCount > 0 ? alwaysOnCount : null,
    },
    {
      id: 'radar',
      label: 'Диспетчер',
      icon: <Activity className="w-4 h-4" />,
      badge: state.coreRunning && activeRadarCount > 0 ? activeRadarCount : null,
    },
    {
      id: 'settings',
      label: 'Настройки',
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
              type="button"
              onClick={() => onSelectTab(item.id)}
              className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-xl text-left transition-colors cursor-pointer border ${
                isActive
                  ? 'bg-[#18181c] border-[#34343d] text-zinc-100'
                  : 'bg-transparent border-transparent text-zinc-400 hover:bg-[#131317] hover:text-zinc-200'
              }`}
            >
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
                  <div className="text-[13px] font-semibold truncate">
                    {item.label}
                  </div>
                </div>
              </div>

              {item.badge !== null && item.badge !== undefined && (
                <span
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

      {/* Bottom Subscription Quota Card */}
      <div className="space-y-2">
        {state.hotspotLteMode && (
          <div className="px-3 py-2 rounded-xl bg-[#181510] border border-[#3a3020] flex items-center justify-between">
            <span className="text-[11px] font-medium text-amber-300/90">
              Режим LTE-обхода
            </span>
            <span className="w-1.5 h-1.5 rounded-full bg-amber-400" />
          </div>
        )}

        <div className="p-3.5 rounded-2xl bg-[#121215] border border-[#24242a] space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <KeyRound className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
              <span className="text-xs font-semibold text-zinc-200 truncate">
                {state.subscription.title || 'Подписка VPN'}
              </span>
            </div>
            <span className="text-[10px] font-medium text-zinc-500 shrink-0 tabular-nums">
              {state.subscription.nodeCount || state.servers.length} узл.
            </span>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px]">
              <span className="text-zinc-500">Трафик подписки</span>
              <span className="font-medium text-zinc-200 tabular-nums">
                {totalBytes > 0
                  ? `${formatBytes(usedBytes)} / ${formatBytes(totalBytes)}`
                  : 'Нажмите «Обновить»'}
              </span>
            </div>
            <div className="h-1.5 w-full rounded-full bg-[#1e1e24] overflow-hidden">
              <div
                className="h-full rounded-full bg-gradient-to-r from-zinc-400 to-zinc-100 transition-all duration-500"
                style={{ width: `${totalBytes > 0 ? Math.max(usagePct, 2) : 0}%` }}
              />
            </div>
          </div>

          <div className="flex items-center justify-between text-[11px] text-zinc-500 pt-0.5">
            <span>
              {state.subscription.expireUnix > 0
                ? formatExpireDate(state.subscription.expireUnix)
                : 'Срок не загружен'}
            </span>
            {state.subscription.lastError ? (
              <span className="text-amber-400/90 truncate max-w-[100px]" title={state.subscription.lastError}>
                Ошибка подп.
              </span>
            ) : (
              <span className="text-zinc-300 font-medium">
                {state.subscription.hasSourceUrl ? 'Готова' : 'Не задана'}
              </span>
            )}
          </div>
        </div>
      </div>
    </aside>
  );
};
