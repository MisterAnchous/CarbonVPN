import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AppWindow,
  ArrowRightLeft,
  ChevronDown,
  Pause,
  Play,
  PlusCircle,
  RefreshCw,
  Search,
} from 'lucide-react';
import type {
  AppStateSnapshot,
  RadarItem,
  TunnelRouteMode,
} from '../types';
import { formatBytes, formatSpeed } from '../utils/formatters';
import { CountryFlag } from './CountryFlag';
import { TunnelIcon } from './TunnelIcon';

interface RadarViewProps {
  state: AppStateSnapshot;
  items: RadarItem[];
  onRefreshRadar: () => Promise<void> | void;
  onReassignRadarItem: (params: {
    processName: string;
    host: string;
    targetTunnelId: string;
    routeMode?: TunnelRouteMode;
    targetKey?: string;
    newTunnelName?: string;
  }) => Promise<void> | void;
}

function getChainBadgeStyle(chain: string): string {
  const upper = chain.toUpperCase();
  if (upper.startsWith('TUNNEL_') || upper.includes('MOSCOW')) {
    return 'bg-[#1a1a20] text-zinc-100 border-zinc-600/80';
  }
  if (upper.includes('MAIN') || upper.includes('VPN')) {
    return 'bg-zinc-200/10 text-zinc-100 border-zinc-400/50';
  }
  if (upper.includes('REJECT') || upper.includes('BLOCK')) {
    return 'bg-[#1f1315] text-red-200 border-red-900/50';
  }
  return 'bg-[#17171b] text-zinc-400 border-zinc-800';
}

export const RadarView: React.FC<RadarViewProps> = ({
  state,
  items,
  onRefreshRadar,
  onReassignRadarItem,
}) => {
  const [search, setSearch] = useState('');
  const [paused, setPaused] = useState(false);
  const [ctrlHeld, setCtrlHeld] = useState(false);
  const [displayedItems, setDisplayedItems] = useState<RadarItem[]>(items);
  const syncNextItemsRef = useRef(false);
  const [openMenuKey, setOpenMenuKey] = useState<string | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const isFrozen = paused || ctrlHeld;

  // Task-Manager-style Ctrl freeze: freeze list while Ctrl is held, resume immediately on release.
  // Also preserve vertical wheel scrolling while Ctrl is held (Chromium/WebView2 swallows Ctrl+Wheel for zoom).
  useEffect(() => {
    const updateCtrl = (pressed: boolean) => {
      setCtrlHeld((prev) => (prev === pressed ? prev : pressed));
    };

    const resolveScrollContainer = (target: EventTarget | null): HTMLElement | null => {
      let current = target instanceof Element ? target : null;
      while (current) {
        if (current instanceof HTMLElement && current.scrollHeight > current.clientHeight) {
          const overflowY = window.getComputedStyle(current).overflowY;
          if (overflowY === 'auto' || overflowY === 'scroll') {
            return current;
          }
        }
        current = current.parentElement;
      }

      const mainEl = document.querySelector('main');
      if (mainEl instanceof HTMLElement && mainEl.scrollHeight > mainEl.clientHeight) {
        return mainEl;
      }

      return document.scrollingElement instanceof HTMLElement
        ? document.scrollingElement
        : null;
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Control' || e.ctrlKey) {
        updateCtrl(true);
      }
    };

    const onKeyUp = (e: KeyboardEvent) => {
      if (e.key === 'Control' || !e.ctrlKey) {
        updateCtrl(e.ctrlKey);
      }
    };

    const onPointer = (e: MouseEvent) => {
      updateCtrl(e.ctrlKey);
    };

    const onWheel = (e: WheelEvent) => {
      updateCtrl(e.ctrlKey);
      if (!e.ctrlKey || (e.deltaY === 0 && e.deltaX === 0)) {
        return;
      }
      e.preventDefault();
      const scroller = resolveScrollContainer(e.target);
      if (!scroller) {
        return;
      }
      const unitScale =
        e.deltaMode === WheelEvent.DOM_DELTA_LINE
          ? 40
          : e.deltaMode === WheelEvent.DOM_DELTA_PAGE
            ? scroller.clientHeight
            : 1;
      scroller.scrollTop += e.deltaY * unitScale;
      scroller.scrollLeft += e.deltaX * unitScale;
    };

    const resetCtrl = () => updateCtrl(false);
    const onVisibilityChange = () => {
      if (document.hidden) {
        resetCtrl();
      }
    };

    window.addEventListener('keydown', onKeyDown, true);
    window.addEventListener('keyup', onKeyUp, true);
    window.addEventListener('mousemove', onPointer, true);
    window.addEventListener('mousedown', onPointer, true);
    window.addEventListener('wheel', onWheel, { capture: true, passive: false });
    window.addEventListener('blur', resetCtrl);
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      window.removeEventListener('keydown', onKeyDown, true);
      window.removeEventListener('keyup', onKeyUp, true);
      window.removeEventListener('mousemove', onPointer, true);
      window.removeEventListener('mousedown', onPointer, true);
      window.removeEventListener('wheel', onWheel, true);
      window.removeEventListener('blur', resetCtrl);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, []);

  useEffect(() => {
    if (!isFrozen || syncNextItemsRef.current) {
      syncNextItemsRef.current = false;
      setDisplayedItems(items);
    }
  }, [items, isFrozen]);

  // Poll every 1.5s while active and not paused/frozen
  useEffect(() => {
    if (isFrozen) return;
    void onRefreshRadar();
    const timer = window.setInterval(() => {
      void onRefreshRadar();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [isFrozen, onRefreshRadar]);

  const handleManualRefresh = async () => {
    setIsRefreshing(true);
    syncNextItemsRef.current = true;
    try {
      await onRefreshRadar();
    } finally {
      setIsRefreshing(false);
    }
  };

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return displayedItems;
    return displayedItems.filter(
      (it) =>
        it.processName.toLowerCase().includes(q) ||
        it.host.toLowerCase().includes(q) ||
        it.destinationIp.toLowerCase().includes(q) ||
        it.currentChain.toLowerCase().includes(q) ||
        it.matchedRule.toLowerCase().includes(q)
    );
  }, [displayedItems, search]);

  const triggerReassign = async (
    item: RadarItem,
    params: {
      targetTunnelId: string;
      routeMode?: TunnelRouteMode;
      targetKey?: string;
      newTunnelName?: string;
    }
  ) => {
    setOpenMenuKey(null);
    await onReassignRadarItem({
      processName: item.processName,
      host: item.host || item.destinationIp,
      ...params,
    });
  };

  return (
    <div className="space-y-4 pb-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-zinc-100">
            Диспетчер
          </h1>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            title="Пауза обновления списка (также можно удерживать Ctrl)"
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold border transition-colors cursor-pointer ${
              isFrozen
                ? 'bg-[#1b1812] text-amber-200 border-amber-800/50'
                : 'bg-[#121215] text-zinc-200 border-zinc-700/80 hover:bg-[#1a1a20]'
            }`}
          >
            {paused ? (
              <>
                <Play className="w-3.5 h-3.5" />
                <span>На паузе</span>
              </>
            ) : ctrlHeld ? (
              <>
                <Pause className="w-3.5 h-3.5" />
                <span>Заморожено (Ctrl)</span>
              </>
            ) : (
              <>
                <Pause className="w-3.5 h-3.5" />
                <span>Живой поток</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleManualRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-[#121215] hover:bg-[#1a1a20] text-zinc-200 border border-zinc-800 transition-colors cursor-pointer"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-zinc-300 ${
                isRefreshing ? 'animate-spin' : ''
              }`}
            />
            <span>Обновить</span>
          </button>
        </div>
      </div>

      {/* Search Bar */}
      <div className="relative">
        <Search className="w-4 h-4 text-zinc-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Поиск..."
          className="w-full pl-10 pr-4 py-2.5 rounded-2xl bg-[#121215] border border-zinc-800/90 focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
        />
      </div>

      {/* Hint when core stopped */}
      {!state.coreRunning && (
        <div className="p-4 rounded-2xl bg-[#121215] border border-zinc-800/80 flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-800 flex items-center justify-center text-zinc-400 shrink-0">
            <Activity className="w-4 h-4" />
          </div>
          <div className="text-xs text-zinc-300">
            Ядро CarbonVPN сейчас остановлено. Запустите его на вкладке{' '}
            <span className="font-semibold text-zinc-100">«Главная»</span>,
            чтобы видеть активные сетевые потоки в реальном времени.
          </div>
        </div>
      )}

      {/* Radar Rows */}
      <div className="space-y-2.5">
        {filteredItems.length === 0 ? (
          <div className="py-12 text-center rounded-2xl bg-[#121215] border border-zinc-800/70 text-xs text-zinc-500">
            {state.coreRunning
              ? 'Активные соединения по фильтру не найдены'
              : 'Нет активных соединений'}
          </div>
        ) : (
          filteredItems.map((item) => {
            const isMenuOpen = openMenuKey === item.key;
            const suggestedName =
              item.processName.replace(/\.exe$/i, '') || item.host || 'Правило';

            return (
              <div
                key={item.key}
                className="p-3.5 rounded-2xl bg-[#121215] hover:bg-[#16161b] border border-zinc-800/80 transition-all flex flex-col md:flex-row md:items-center justify-between gap-3"
              >
                {/* Left: Icon + Process + Host */}
                <div className="flex items-center gap-3 min-w-0 flex-1">
                  {item.iconBase64 ? (
                    <img
                      src={`data:image/png;base64,${item.iconBase64}`}
                      alt=""
                      className="w-9 h-9 rounded-xl bg-[#0a0a0d] p-1 border border-zinc-800 shrink-0 object-contain"
                    />
                  ) : (
                    <div className="w-9 h-9 rounded-xl bg-[#0a0a0d] border border-zinc-800 flex items-center justify-center text-zinc-400 shrink-0">
                      <AppWindow className="w-4 h-4" />
                    </div>
                  )}

                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-zinc-100 truncate">
                        {item.processName || 'Система'}
                      </span>
                      {item.connectionCount > 1 && (
                        <span className="px-1.5 py-0.5 rounded bg-[#1b1b20] border border-zinc-800 text-[10px] font-semibold text-zinc-400">
                          ×{item.connectionCount}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-zinc-400 mt-0.5">
                      <span className="text-zinc-200 truncate max-w-[260px]">
                        {item.host || item.destinationIp}
                      </span>
                      {item.host && item.destinationIp && item.host !== item.destinationIp && (
                        <span className="text-[11px] font-mono text-zinc-500">
                          {item.destinationIp}
                        </span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Middle: Current Chain & Traffic */}
                <div className="flex flex-wrap items-center gap-3 md:gap-4 shrink-0">
                  <div className="text-left md:text-right">
                    <span
                      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${getChainBadgeStyle(
                        item.currentChain
                      )}`}
                    >
                      {item.currentChain}
                    </span>
                    {item.matchedRule && (
                      <div className="text-[10px] text-zinc-500 mt-0.5 truncate max-w-[180px]">
                        {item.matchedRule}
                      </div>
                    )}
                  </div>

                  <div className="text-right min-w-[100px] tabular-nums">
                    <div className="text-xs font-semibold text-zinc-200">
                      {formatSpeed(item.downloadSpeedBps)}
                    </div>
                    <div className="text-[10px] text-zinc-500">
                      ↓ {formatBytes(item.downloadBytes)} · ↑{' '}
                      {formatBytes(item.uploadBytes)}
                    </div>
                  </div>

                  {/* 1-Click Reassign Dropdown */}
                  <div className="relative">
                    <button
                      type="button"
                      onClick={() =>
                        setOpenMenuKey(isMenuOpen ? null : item.key)
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#232329] text-zinc-200 hover:text-zinc-100 border border-zinc-700/80 hover:border-zinc-500/70 transition-all cursor-pointer"
                    >
                      <ArrowRightLeft className="w-3.5 h-3.5 text-zinc-300" />
                      <span>Перекинуть в...</span>
                      <ChevronDown className="w-3.5 h-3.5" />
                    </button>

                    {isMenuOpen && (
                      <>
                        <div
                          className="fixed inset-0 z-30"
                          onClick={() => setOpenMenuKey(null)}
                        />
                        <div className="absolute right-0 mt-1.5 w-64 z-40 rounded-2xl bg-[#141418] border border-zinc-700/80 shadow-2xl p-1.5 space-y-1">
                          <button
                            type="button"
                            onClick={() =>
                              void triggerReassign(item, {
                                targetTunnelId: '__new__',
                                routeMode: 'MoscowAuto',
                                newTunnelName: `${suggestedName} (Москва)`,
                              })
                            }
                            className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-left text-xs font-medium text-zinc-100 hover:bg-[#202026] transition-colors cursor-pointer"
                          >
                            <CountryFlag code="RU" size="xs" />
                            <span>Создать правило: Через Москву</span>
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              void triggerReassign(item, {
                                targetTunnelId: '__new__',
                                routeMode: 'Direct',
                                newTunnelName: `${suggestedName} (Напрямую)`,
                              })
                            }
                            className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-left text-xs font-medium text-zinc-200 hover:bg-[#202026] transition-colors cursor-pointer"
                          >
                            <PlusCircle className="w-3.5 h-3.5 text-zinc-400" />
                            <span>Создать правило: Напрямую</span>
                          </button>

                          <button
                            type="button"
                            onClick={() =>
                              void triggerReassign(item, {
                                targetTunnelId: '__new__',
                                routeMode: 'CountryAuto',
                                targetKey: 'DE',
                                newTunnelName: `${suggestedName} (Германия)`,
                              })
                            }
                            className="w-full flex items-center gap-2 px-3 py-2 rounded-xl text-left text-xs font-medium text-zinc-100 hover:bg-[#202026] transition-colors cursor-pointer"
                          >
                            <CountryFlag code="DE" size="xs" />
                            <span>Создать правило: Через Германию</span>
                          </button>

                          {state.tunnels.some((t) => !t.isHidden) && (
                            <>
                              <div className="my-1 border-t border-zinc-800" />
                              <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                                Добавить в существующий туннель
                              </div>
                              <div className="max-h-40 overflow-y-auto space-y-0.5">
                                {state.tunnels
                                  .filter((t) => !t.isHidden)
                                  .map((t) => (
                                  <button
                                    key={t.id}
                                    type="button"
                                    onClick={() =>
                                      void triggerReassign(item, {
                                        targetTunnelId: t.id,
                                      })
                                    }
                                    className="w-full flex items-center gap-2 px-3 py-1.5 rounded-xl text-left text-xs text-zinc-300 hover:bg-[#202026] transition-colors cursor-pointer"
                                  >
                                    <TunnelIcon
                                      icon={t.icon}
                                      className="w-3.5 h-3.5 text-zinc-300 shrink-0"
                                    />
                                    <span className="truncate">{t.name}</span>
                                  </button>
                                ))}
                              </div>
                            </>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
