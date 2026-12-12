import { menuKeys } from './Controls';
import { Disclosure } from '../motion';
import { useRadarRows } from '../rows';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Copy,
  Check,
  AppWindow,
  ArrowRightLeft,
  ChevronDown,
  Pause,
  Play,
  PlusCircle,
  RefreshCw,
  Search,
} from 'lucide-react';
import type { AppStateSnapshot, RadarItem, TunnelRouteMode } from '../types';
import { formatBytes, formatSpeed, stripFlagEmojis } from '../utils/formatters';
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
  }) => Promise<boolean>;
}

const routeLabels: Record<string, string> = {
  'MAIN-VPN': 'Основной VPN',
  'MOSCOW-AUTO': 'Москва · авто',
  DIRECT: 'Напрямую',
  REJECT: 'Заблокировано',
  BLOCK: 'Заблокировано',
  SMART_GOOGLE_AI: 'Google AI',
};

function ruleLabel(rule: string) {
  const type = rule.split(':', 1)[0].replaceAll('-', '').toLowerCase();
  if (type === 'match' || type === 'default') return 'По умолчанию';
  if (type.startsWith('process')) return 'По приложению';
  if (type.startsWith('domain')) return 'По домену';
  if (type.startsWith('ipcidr')) return 'По IP';
  return rule;
}

function describeRoute(item: RadarItem, tunnelNames: Map<string, string>) {
  const chain = item.currentChain.split(' -> ');
  const first = chain[0];
  const last = chain[chain.length - 1];
  const tunnel = first.startsWith('TUNNEL_');
  const label = tunnel
    ? tunnelNames.get(item.matchedTunnelId || first.slice(7)) || 'Туннель'
    : Object.hasOwn(routeLabels, first)
      ? routeLabels[first]
      : first;
  const tone =
    last === 'REJECT' || last === 'BLOCK'
      ? 'text-rose-300'
      : last === 'DIRECT'
        ? 'text-zinc-300'
        : tunnel
          ? 'text-violet-300'
          : first === 'MAIN-VPN'
            ? 'text-emerald-300'
            : 'text-sky-300';
  const destination = Object.hasOwn(routeLabels, last) ? routeLabels[last] : stripFlagEmojis(last);
  const exit = chain.length > 1 ? destination : '';
  return { label, tone, exit };
}

function Detail({ value }: { value: string }) {
  const [result, setResult] = useState('');
  useEffect(() => {
    if (result) {
      const timer = setTimeout(() => setResult(''), 1600);
      return () => clearTimeout(timer);
    }
  }, [result]);
  return (
    <dd>
      <span>{value}</span>
      <button
        aria-label="Копировать"
        title={result || 'Копировать'}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(value);
            setResult('Скопировано');
          } catch {
            setResult('Скопируйте вручную');
          }
        }}
      >
        {result === 'Скопировано' ? <Check size={14} /> : result || <Copy size={14} />}
      </button>
    </dd>
  );
}
export const RadarView: React.FC<RadarViewProps> = ({
  state,
  items,
  onRefreshRadar,
  onReassignRadarItem,
}) => {
  const [search, setSearch] = useState('');
  const [changed, setChanged] = useState(false);
  useEffect(() => {
    if (changed) {
      const timer = setTimeout(() => setChanged(false), 1500);
      return () => clearTimeout(timer);
    }
  }, [changed]);
  const [paused, setPaused] = useState(false);
  const [ctrlHeld, setCtrlHeld] = useState(false);
  const [displayedItems, setDisplayedItems] = useState<RadarItem[]>(items);
  const syncNextItemsRef = useRef(false);
  const [menu, setMenu] = useState<{ key: string; above: boolean; height: number } | null>(null);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const tunnelNames = useMemo(() => new Map(state.tunnels.map((t) => [t.id, t.name])), [state.tunnels]);
  const [isRefreshing, setIsRefreshing] = useState(false);

  const isFrozen = paused || ctrlHeld;
  const holdRows = isFrozen || menu !== null;

  const origin = useRef<HTMLButtonElement | null>(null);
  const openMenu = (key: string, button: HTMLButtonElement) => {
    origin.current = button;
    const rect = button.getBoundingClientRect();
    const top = rect.top - (button.closest('main')?.getBoundingClientRect().top ?? 0);
    const bottom = window.innerHeight - rect.bottom;
    const above = bottom < 360 && top > bottom;
    setMenu({ key, above, height: Math.max(100, (above ? top : bottom) - 16) });
  };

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

      return document.scrollingElement instanceof HTMLElement ? document.scrollingElement : null;
    };

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && origin.current?.getAttribute('aria-expanded') === 'true') {
        setMenu(null);
        origin.current.focus({ preventScroll: true });
      }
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

  // Native telemetry already pushes fresh rows every two seconds.
  useEffect(() => {
    if (!items.length && state.coreRunning) void onRefreshRadar();
  }, [onRefreshRadar, items.length, state.coreRunning]);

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
        describeRoute(it, tunnelNames).label.toLowerCase().includes(q) ||
        ruleLabel(it.matchedRule).toLowerCase().includes(q) ||
        it.matchedRule.toLowerCase().includes(q),
    );
  }, [displayedItems, search, tunnelNames]);

  // Search and pause operate on every group. Mount row controls as the viewport approaches.
  const [limit, setLimit] = useState(20);
  const tail = useRef<HTMLDivElement>(null);
  const visible = useMemo(() => filteredItems.slice(0, limit), [filteredItems, limit]);
  const radarRows = useRadarRows(visible, search);
  // Chromium otherwise anchors the scrollport to a connection that can jump
  // from the last position to the first when traffic is re-ranked.
  const beforeRefresh = useRef<{ top: number; bottom: boolean; query: string } | null>(null);
  useEffect(() => {
    if (items === displayedItems || (holdRows && !syncNextItemsRef.current)) return;
    syncNextItemsRef.current = false;
    const main = radarRows.current?.closest('main');
    if (main) {
      const top = main.scrollTop;
      beforeRefresh.current = {
        top,
        query: search,
        bottom:
          top > 0 && filteredItems.length <= limit && main.scrollHeight - main.clientHeight - top <= 2,
      };
    }
    if (beforeRefresh.current?.bottom && items.length > limit && items.length <= limit + 30)
      setLimit(items.length);
    setDisplayedItems(items);
  }, [items, displayedItems, holdRows, search, limit, filteredItems.length, radarRows]);
  React.useLayoutEffect(() => {
    const saved = beforeRefresh.current;
    beforeRefresh.current = null;
    const main = radarRows.current?.closest('main');
    if (main && saved && saved.query === search)
      main.scrollTop = saved.bottom ? main.scrollHeight : saved.top;
  }, [displayedItems, search, radarRows]);
  useEffect(() => {
    if (!tail.current) return;
    const observer = new IntersectionObserver(
      ([entry]) => {
        if (entry.isIntersecting) setLimit(limit + 30);
      },
      { root: tail.current.closest('main'), rootMargin: '350px 0px' },
    );
    observer.observe(tail.current);
    return () => observer.disconnect();
  }, [limit, filteredItems.length]);
  const triggerReassign = async (
    item: RadarItem,
    params: {
      targetTunnelId: string;
      routeMode?: TunnelRouteMode;
      targetKey?: string;
      newTunnelName?: string;
    },
  ) => {
    setMenu(null);
    if (
      await onReassignRadarItem({
        processName: item.processName,
        host: item.host || item.destinationIp,
        ...params,
      })
    )
      setChanged(true);
  };

  return (
    <div className="space-y-4 pb-8">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-bold text-zinc-100">Диспетчер</h1>
          <p className="muted mt-1">
            {changed
              ? '✓ Маршрут сохранён'
              : paused
                ? 'Список на паузе. Нажмите, чтобы продолжить.'
                : ctrlHeld
                  ? 'Отпустите Ctrl, чтобы продолжить обновление.'
                  : 'До 50 самых активных групп соединений · удерживайте Ctrl для паузы'}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            data-frozen={isFrozen}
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
            <RefreshCw className={`w-3.5 h-3.5 text-zinc-300 ${isRefreshing ? 'animate-spin' : ''}`} />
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
          onChange={(e) => {
            setMenu(null);
            setSearch(e.target.value);
          }}
          placeholder="Поиск по приложению, адресу или маршруту"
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
            <span className="font-semibold text-zinc-100">«Главная»</span>, чтобы видеть активные сетевые
            потоки в реальном времени.
          </div>
        </div>
      )}

      {/* Radar Rows */}
      <section className="radar-panel rounded-2xl bg-[#111114] border border-zinc-800/90">
        <div className="radar-grid bg-[#16161a] rounded-t-2xl py-2.5 text-[11px] font-medium text-zinc-400">
          <span>Приложение и адрес</span>
          <span className="radar-route-heading">Маршрут</span>
          <span className="text-right">Трафик</span>
        </div>
        <div ref={radarRows}>
          {filteredItems.length === 0 ? (
            <div className="py-12 text-center text-xs text-zinc-500">
              {state.coreRunning
                ? 'Активные соединения по фильтру не найдены'
                : 'Нет активных соединений'}
            </div>
          ) : (
            visible.map((item) => {
              const isMenuOpen = menu?.key === item.key;
              const expanded = expandedKey === item.key;
              const app = item.processName || 'Система';
              const address = item.host || item.destinationIp;
              const hasIp = item.destinationIp && item.destinationIp !== address;
              const suggestedName = item.processName.replace(/\.exe$/i, '') || item.host || 'Правило';
              const route = describeRoute(item, tunnelNames);

              return (
                <div
                  key={item.key}
                  data-radar-row
                  className="border-t border-zinc-800/75 last:rounded-b-2xl hover:bg-[#18181d] transition-colors"
                >
                  <div className="radar-grid py-3">
                    <div className="flex items-center gap-3">
                      <div className="w-9 h-9 shrink-0 rounded-xl bg-[#0c0c0f] border border-zinc-800 grid place-items-center">
                        {item.iconBase64 ? (
                          <img
                            src={`data:image/png;base64,${item.iconBase64}`}
                            alt=""
                            className="w-6 h-6 object-contain"
                          />
                        ) : (
                          <AppWindow className="w-4 h-4 text-zinc-400" />
                        )}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          <span className="text-[13px] font-semibold text-zinc-100 truncate" title={app}>
                            {app}
                          </span>
                          {item.connectionCount > 1 && (
                            <span className="shrink-0 rounded-md bg-zinc-800 px-1.5 py-0.5 text-[10px] font-medium text-zinc-400 tabular-nums">
                              ×{item.connectionCount}
                            </span>
                          )}
                        </div>
                        <div
                          className="flex gap-2 mt-1 text-xs leading-4 text-zinc-400"
                          title={[address, hasIp && item.destinationIp].filter(Boolean).join(' · ')}
                        >
                          <span className="truncate">{address}</span>
                          {hasIp && (
                            <span className="radar-ip text-[11px] text-zinc-500 truncate">
                              {item.destinationIp}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="radar-route" title={item.currentChain}>
                      <div className="flex items-center gap-2">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-md bg-current/5 px-2 py-0.5 text-[11px] leading-4 font-medium min-w-0 ${route.tone}`}
                        >
                          <span className="rounded-full w-1.5 h-1.5 bg-current shrink-0" />
                          <span className="truncate" title={route.label}>
                            {route.label}
                          </span>
                        </span>
                        {route.exit && item.matchedRule && (
                          <span
                            title={item.matchedRule}
                            className="radar-rule max-w-[48%] truncate text-[11px] text-zinc-400"
                          >
                            {ruleLabel(item.matchedRule)}
                          </span>
                        )}
                      </div>
                      <div className="radar-exit truncate text-xs leading-4 mt-1 text-zinc-300">
                        {route.exit || ruleLabel(item.matchedRule) || '—'}
                      </div>
                    </div>

                    <div className="text-right tabular-nums">
                      <div className="truncate text-xs font-semibold text-zinc-100">
                        {formatSpeed(item.downloadSpeedBps)}
                      </div>
                      <div className="truncate mt-1 text-[11px] leading-4 text-zinc-400">
                        <span className="text-teal-400">↓</span> {formatBytes(item.downloadBytes)}
                        <span className="ml-2 text-violet-400">↑</span> {formatBytes(item.uploadBytes)}
                      </div>
                    </div>

                    <div className="relative flex items-center justify-end gap-1">
                      <button
                        type="button"
                        title="Изменить маршрут"
                        aria-label={`Изменить маршрут для ${app}`}
                        aria-expanded={isMenuOpen}
                        onClick={(e) => openMenu(item.key, e.currentTarget)}
                        className="grid place-items-center w-8 h-8 rounded-lg border border-zinc-700/70 bg-[#1a1a1f] hover:bg-zinc-800 text-zinc-300 hover:text-white cursor-pointer"
                      >
                        <ArrowRightLeft className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        title={expanded ? 'Свернуть' : 'Показать подробности'}
                        aria-label={`Подробности соединения ${app}`}
                        aria-expanded={expanded}
                        onClick={() => setExpandedKey(expanded ? null : item.key)}
                        className="grid place-items-center w-7 h-8 rounded-lg text-zinc-400 hover:text-white hover:bg-zinc-800 cursor-pointer"
                      >
                        <ChevronDown className={`w-4 h-4 ${expanded ? 'rotate-180' : ''}`} />
                      </button>
                      {isMenuOpen && (
                        <>
                          <div className="fixed inset-0 z-30" onClick={() => setMenu(null)} />
                          <div
                            style={{ maxHeight: menu.height }}
                            ref={(el) => {
                              if (el && !el.contains(document.activeElement))
                                el.querySelector('button')?.focus({ preventScroll: true });
                            }}
                            onKeyDown={menuKeys}
                            className={`menu-surface absolute right-0 overflow-y-auto w-64 z-40 rounded-2xl bg-[#141418] border border-zinc-700/80 shadow-2xl p-1.5 space-y-1 ${
                              menu.above
                                ? 'origin-bottom-right bottom-full mb-1.5'
                                : 'origin-top-right top-full mt-1.5'
                            }`}
                          >
                            {state.hasMoscowServers && (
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
                                <span>Новое правило через Москву</span>
                              </button>
                            )}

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
                              <span>Новое правило напрямую</span>
                            </button>

                            {state.countries.some((country) => country.countryCode === 'DE') && (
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
                                <span>Новое правило через Германию</span>
                              </button>
                            )}

                            {state.tunnels.some((t) => !t.isHidden) && (
                              <>
                                <div className="my-1 border-t border-zinc-800" />
                                <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500">
                                  Добавить в туннель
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
                  <Disclosure open={expanded}>
                    <dl className="radar-details">
                      <dt>Приложение</dt>
                      <Detail value={app} />
                      <dt>Адрес</dt>
                      <Detail value={address + (hasIp ? ' · ' + item.destinationIp : '')} />
                      <dt>Маршрут</dt>
                      <Detail value={item.currentChain} />
                      <dt>Правило</dt>
                      <Detail value={item.matchedRule || '—'} />
                    </dl>
                  </Disclosure>
                </div>
              );
            })
          )}
        </div>
        {filteredItems.length > limit && <div ref={tail} style={{ height: 1 }} />}
      </section>
    </div>
  );
};
