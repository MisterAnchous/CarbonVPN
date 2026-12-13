import { serverId, serverLabel, targetLabel } from '../utils/servers';
import { SourceDialog } from './SourceDialog';
import { profilesOf } from '../subscriptions';
import { RefreshGlyph } from '../motion';
import { Dial, Confirm, Dialog } from './Controls';
import { Traffic } from './Traffic';
import { PingPanel, PingButton, usePingRow, clearPing } from '../ping';
import { connection } from '../power';
import { SwitchThumb, SaveLabel, PingResult, Digits, usePresentationState } from '../motion';
import { Favorite, useMovingRows } from '../rows';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  X,
  LockKeyhole,
  ScanQrCode,
  ArrowRight,
  Shield,
  Check,
  ChevronDown,
  Search,
  RadioTower,
  Square,
  Wifi,
} from 'lucide-react';
import type { AppStateSnapshot, EditSubscription, ServerNodeDto } from '../types';
import { formatDuration, formatPing, getPingTone, stripFlagEmojis } from '../utils/formatters';
import { CountryFlag } from './CountryFlag';

interface DashboardViewProps {
  state: AppStateSnapshot;
  isBusyCore: boolean;
  onStartCore: (bypassForeignCheck?: boolean) => void;
  onStopCore: () => void;
  onRecheckForeignVpn: () => Promise<void> | void;
  onToggleMainVpn: (enabled: boolean) => void;
  onSelectAndConnectServer: (countryCode: string, serverName: string) => Promise<void> | void;
  onToggleHotspotLte: (enabled: boolean, interfaceName?: string | null) => void;
  onPingServer: (name: string) => Promise<void>;
  goRadar: () => void;
  goStatistics: () => void;
  goTunnels: () => void;
  goFaceit: () => void;
  view: { search: string; limit: number; provider?: string };
  editSubscription: EditSubscription;
  openProfiles: () => void;
  error: string;
  onSetFavoriteServers: (serverNames: string[]) => Promise<void> | void;
  onSetSubscriptionUrl: (url: string) => Promise<boolean>;
  onRefreshSubscription: () => Promise<void> | void;
}

function PingCell({
  srv,
  pinging,
  onClick,
}: {
  srv: ServerNodeDto;
  pinging: boolean;
  onClick: () => void;
}) {
  const row = usePingRow(serverId(srv));
  const busy = pinging || row === 'active';
  const value = row === null ? null : typeof row === 'number' ? row : srv.pingMs;
  return (
    <button
      className={'ping-cell ' + getPingTone(value)}
      title="Измерить пинг до этого узла"
      disabled={busy || row === 'queued'}
      onClick={(e) => {
        e.stopPropagation();
        clearPing(serverId(srv));
        onClick();
      }}
    >
      {busy ? (
        <RefreshGlyph busy size={14} />
      ) : (
        <PingResult>
          {row === null ? 'Нет ответа' : value ? formatPing(value) : row === 'queued' ? '—' : 'Пинг'}
        </PingResult>
      )}
    </button>
  );
}

function Match({ text, query }: { text: string; query: string }) {
  const q = query.trim().toLowerCase(),
    i = text.toLowerCase().indexOf(q);
  return !q || i < 0 ? (
    <>{text}</>
  ) : (
    <>
      {text.slice(0, i)}
      <mark>{text.slice(i, i + q.length)}</mark>
      {text.slice(i + q.length)}
    </>
  );
}

function ServerDetails({ srv, query }: { srv: ServerNodeDto; query: string }) {
  const parts = [
    ['Протокол', srv.protocol === 'hysteria2' ? 'Hysteria2' : srv.protocol.toUpperCase()],
    ['Транспорт', srv.transport],
    ['Защита', srv.security],
    ['Формат подписки', srv.sourceFormat],
  ].filter((pair): pair is [string, string] => !!pair[1]);
  const hint = parts.map(([label, value]) => label + ' — ' + value).join('\n');
  return (
    <span className="server-type" title={hint} aria-label={hint}>
      {parts.map(([kind, value]) => (
        <span key={kind}>
          <Match text={value} query={query} />
        </span>
      ))}
    </span>
  );
}

function cleanName(srv: ServerNodeDto) {
  const name = stripFlagEmojis(srv.name).replace(/^⭐\s*/, '');
  const suffix = name.split('|').at(-1)?.trim();
  return suffix && name.includes('|') && suffix.toLowerCase() === srv.protocol.toLowerCase()
    ? name.slice(0, name.lastIndexOf('|')).trim()
    : name;
}

// Keep the one-second clock local; long server lists do not need a timer render.
function Uptime({ state }: { state: AppStateSnapshot }) {
  const connectedSinceMs =
    state.coreRunning && state.mainVpnEnabled && state.connectedSinceUtc
      ? Date.parse(state.connectedSinceUtc)
      : Number.NaN;
  const isUptimeActive = Number.isFinite(connectedSinceMs);
  const { visible } = usePresentationState();
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!isUptimeActive || !visible) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(id);
  }, [isUptimeActive, visible, state.connectedSinceUtc]);

  const uptimeLabel = isUptimeActive
    ? formatDuration(Math.max(0, Math.floor((nowMs - connectedSinceMs) / 1000)))
    : null;

  return uptimeLabel ? (
    <div
      data-testid="vpn-uptime-timer"
      title="Время работы активной VPN-сессии"
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#121216] border border-[#26262e] text-[11px] font-mono font-medium text-zinc-300 tabular-nums"
    >
      <span className="w-1.5 h-1.5 rounded-full bg-emerald-500/90" />
      <Digits text={uptimeLabel} />
    </div>
  ) : (
    <div aria-hidden className="h-[22.5px]" />
  );
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  state,
  isBusyCore,
  onStartCore,
  onStopCore,
  onRecheckForeignVpn,
  onToggleMainVpn,
  onSelectAndConnectServer,
  onToggleHotspotLte,
  onPingServer,
  goRadar,
  goStatistics,
  goTunnels,
  goFaceit,
  view,
  error,
  onSetFavoriteServers,
  onSetSubscriptionUrl,
  onRefreshSubscription,
  editSubscription,
  openProfiles,
}) => {
  const [importing, setImporting] = useState(false);
  const providers = profilesOf(state).filter(p => p.enabled && !p.needsSource);
  const [provider, setProvider] = useState(view.provider ?? '');
  const selectedProvider = providers.some(p => p.id === provider) ? provider : '';
  const [isRecheckingEnv, setIsRecheckingEnv] = useState(false);
  const [search, setSearch] = useState(view.search);
  const [modal, setModal] = useState<'stop' | 'routes' | 'lock' | null>(null);
  const [compact, setCompact] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const hero = useRef<HTMLElement>(null);
  useEffect(() => {
    if (!hero.current) return;
    const observer = new IntersectionObserver(([entry]) =>
      setCompact(!entry.isIntersecting && entry.boundingClientRect.top < 0),
    );
    observer.observe(hero.current);
    return () => observer.disconnect();
  }, [state.servers.length === 0]);

  const [visibleLimit, setVisibleLimit] = useState(view.limit);
  useEffect(() => {
    view.search = search;
    view.limit = visibleLimit;
    view.provider = selectedProvider;
  }, [search, visibleLimit, selectedProvider, view]);
  const [pingingNames, setPingingNames] = useState<Record<string, boolean>>({});
  const [draggingServer, setDraggingServer] = useState<string | null>(null);
  const [dragFavoriteOrder, setDragFavoriteOrder] = useState<string[] | null>(null);
  const favoriteRowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const suppressStarClickRef = useRef<string | null>(null);
  const suppressRowClickUntilRef = useRef<number>(0);
  const [subUrlInput, setSubUrlInput] = useState('');
  const [subError, setSubError] = useState(false);
  const [isSavingSub, setIsSavingSub] = useState(false);

  const handleRecheckEnv = async () => {
    if (isRecheckingEnv) return;
    setIsRecheckingEnv(true);
    try {
      await onRecheckForeignVpn();
    } finally {
      setIsRecheckingEnv(false);
    }
  };

  const wifiAdapter = useMemo(
    () =>
      state.networkAdapters.find((a) => a.type === 'Wi-Fi' && a.isUp) ??
      state.networkAdapters.find((a) => a.type === 'Wi-Fi') ??
      null,
    [state.networkAdapters],
  );

  const selectedInterface =
    state.preferredHotspotInterface || wifiAdapter?.name || state.networkAdapters[0]?.name || '';

  const selectedAdapterObj = useMemo(
    () => state.networkAdapters.find((a) => a.name === selectedInterface) ?? null,
    [state.networkAdapters, selectedInterface],
  );

  const isDeadAdapterSelected = Boolean(
    !selectedAdapterObj || !selectedAdapterObj.isUp || !selectedAdapterObj.hasInternetAccess,
  );

  const activeFavoriteNames = dragFavoriteOrder ?? state.favoriteServers ?? [];

  const { orderedServers, favoriteNameSet } = useMemo(() => {
    const byName = new Map(state.servers.map((s) => [serverId(s), s]));
    const favSet = new Set<string>();
    const favServers: ServerNodeDto[] = [];
    for (const name of activeFavoriteNames) {
      const srv = byName.get(name);
      if (srv && !favSet.has(name)) {
        favSet.add(name);
        favServers.push(srv);
      }
    }
    const regularServers = state.servers.filter((s) => !favSet.has(serverId(s)));
    return {
      orderedServers: [...favServers, ...regularServers],
      favoriteNameSet: favSet,
    };
  }, [state.servers, activeFavoriteNames]);

  // Preserve exact favorite order + subscription order
  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = selectedProvider ? orderedServers.filter(s => s.providerId === selectedProvider) : orderedServers;
    if (!q) return list;
    return list.filter(
      (srv) =>
        stripFlagEmojis(serverLabel(srv)).toLowerCase().includes(q) ||
        srv.countryNameRu.toLowerCase().includes(q) ||
        srv.countryCode.toLowerCase().includes(q) ||
        [srv.protocol, srv.transport, srv.security, srv.sourceFormat].some((value) =>
          value?.toLowerCase().includes(q),
        ) ||
        (srv.section ?? '').toLowerCase().includes(q),
    );
  }, [orderedServers, search, selectedProvider]);

  const visibleServers = useMemo(
    () => filteredServers.slice(0, visibleLimit),
    [filteredServers, visibleLimit],
  );

  const { enabled: motionEnabled } = usePresentationState();
  const rows = useMovingRows(
    visibleServers.map(serverId),
    draggingServer,
    search,
  );

  const handlePowerClick = () => {
    if (isBusyCore) return;
    if (state.coreRunning && state.guardEnabled && state.mainVpnEnabled && mode === 'mainOn') {
      setModal('lock');
      return;
    }
    if (state.coreRunning && (state.mainBlocked || mode === 'direct' ||
        (state.guardEnabled && state.mainVpnEnabled))) {
      inputRef.current?.focus();
      return;
    }
    if (!state.coreRunning) {
      onStartCore(false);
    } else {
      onToggleMainVpn(!state.mainVpnEnabled);
    }
  };

  const handlePingSingle = async (name: string) => {
    setPingingNames((prev) => ({ ...prev, [name]: true }));
    try {
      await onPingServer(name);
    } finally {
      setPingingNames((prev) => {
        const next = { ...prev };
        delete next[name];
        return next;
      });
    }
  };

  const handleRowSelectServer = (srv: ServerNodeDto) => {
    if (Date.now() < suppressRowClickUntilRef.current) return;
    if (isBusyCore) return;
    const isAlreadyConnectedToPinned =
      state.coreRunning &&
      state.mainVpnEnabled &&
      state.mainSelectionMode === 'PinnedServer' &&
      state.mainPinnedServer === serverId(srv);
    if (isAlreadyConnectedToPinned && mode === 'mainOn') return;
    void onSelectAndConnectServer(srv.countryCode, serverId(srv));
  };

  const handleToggleFavoriteServer = (serverName: string) => {
    if (suppressStarClickRef.current === serverName) {
      suppressStarClickRef.current = null;
      return;
    }
    const current = state.favoriteServers ?? [];
    const next = current.includes(serverName)
      ? current.filter((n) => n !== serverName)
      : [...current, serverName];
    void onSetFavoriteServers(next);
  };

  const handleFavoritePointerDown = (e: React.PointerEvent<HTMLButtonElement>, serverName: string) => {
    if (!favoriteNameSet.has(serverName) || e.button !== 0) return;
    e.preventDefault();

    rows.start(e);
    const startY = e.clientY;
    let isDragging = false;
    let currentOrder = [...(state.favoriteServers ?? [])];

    const onMove = (ev: PointerEvent) => {
      if (!isDragging && Math.abs(ev.clientY - startY) < 4) return;
      if (!isDragging) {
        isDragging = true;
        setDraggingServer(serverName);
        setDragFavoriteOrder(currentOrder);
      }

      rows.follow(ev.clientY);
      const visibleFavs = currentOrder.filter((n) => Boolean(favoriteRowRefs.current[n]));
      const fromVisibleIdx = visibleFavs.indexOf(serverName);
      if (fromVisibleIdx === -1) return;

      let targetName: string | null = null;
      for (let i = 0; i < visibleFavs.length; i++) {
        const name = visibleFavs[i];
        if (name === serverName) continue;
        const el = favoriteRowRefs.current[name];
        if (!el) continue;
        const rect = el.getBoundingClientRect();
        const mid = rect.top + rect.height / 2;
        if (i < fromVisibleIdx && ev.clientY < mid) {
          targetName = name;
          break;
        }
        if (i > fromVisibleIdx && ev.clientY > mid) {
          targetName = name;
        }
      }

      if (targetName) {
        const fromIdx = currentOrder.indexOf(serverName);
        const toIdx = currentOrder.indexOf(targetName);
        if (fromIdx !== -1 && toIdx !== -1 && fromIdx !== toIdx) {
          const next = [...currentOrder];
          const [moved] = next.splice(fromIdx, 1);
          next.splice(toIdx, 0, moved);
          currentOrder = next;
          setDragFavoriteOrder(next);
        }
      }
    };

    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      if (isDragging) {
        suppressStarClickRef.current = serverName;
        suppressRowClickUntilRef.current = Date.now() + 250;
        window.setTimeout(() => {
          if (suppressStarClickRef.current === serverName) {
            suppressStarClickRef.current = null;
          }
        }, 120);
        setDraggingServer(null);
        setDragFavoriteOrder(null);
        void onSetFavoriteServers(currentOrder);
      }
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
  };

  const handleSaveSubscription = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = subUrlInput.trim();
    if (!trimmed || isSavingSub) return;
    setIsSavingSub(true);
    try {
      setSubError(false);
      if (!(await onSetSubscriptionUrl(trimmed))) {
        setSubError(true);
        return;
      }
      setSubUrlInput('');
    } finally {
      setIsSavingSub(false);
    }
  };

  const { mode, label, action } = connection(state);
  const main = state.servers.find((s) => serverId(s) === state.activeMainNode);
  const mainPing = usePingRow(main ? serverId(main) : '');
  const latency = mainPing === null ? null : typeof mainPing === 'number' ? mainPing : main?.pingMs;
  const exit = main ? cleanName(main) : stripFlagEmojis(targetLabel(state.servers, state.activeMainNode));
  const split =
    main && exit.startsWith(main.countryNameRu + ', ')
      ? [main.countryNameRu, exit.slice(main.countryNameRu.length + 2)]
      : [exit];
  const routes = state.tunnels.filter((t) => t.enabled && !t.isHidden);
  const missingMoscow = routes.filter(
    (t) => t.routeMode === 'MoscowAuto' && state.tunnelStatuses[t.id]?.isBlockedKillSwitch,
  );
  const blockedCount = missingMoscow.length + Number(state.faceitWebBlocked);
  const names = useMemo(() => filteredServers.map(serverId), [filteredServers]);
  const intro = state.servers.length === 0 && !state.coreRunning;
  const resetSearch = () => {
    setSearch('');
    setVisibleLimit(80);
    inputRef.current?.focus();
  };
  const explanation =
    state.guardEnabled && state.guardState !== 'connected'
      ? 'Доступ к интернету вернётся после подключения VPN или выключения защиты.'
      : mode === 'mainOn'
      ? !state.hotspotLteMode &&
        state.mainSelectionMode === 'PinnedServer' &&
        state.mainPinnedServer &&
        state.mainPinnedServer !== state.activeMainNode
        ? 'Подключено через другой сервер'
        : ''
      : mode === 'tunnelsOnly'
        ? 'Основной трафик идёт напрямую. Отдельные правила продолжают работать.'
        : mode === 'direct'
          ? 'Ядро не использует выбранный сервер.'
          : mode === 'blocked'
            ? 'Нет доступного сервера. Выберите другой выход.'
            : mode === 'pending'
              ? 'Ожидаем подтверждения от ядра.'
              : 'Правила CarbonVPN не работают.';
  return (
    <div className="space-y-4 pb-6">
      {/* Foreign VPN warning banner */}
      {state.foreignVpn.hasConflict && (
        <div className="p-4 rounded-2xl bg-[#161411] border border-[#3a3020] flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-xl bg-[#211c14] border border-[#3f3422] flex items-center justify-center shrink-0 mt-0.5">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
            </div>
            <div className="space-y-1">
              <div className="text-sm font-semibold text-zinc-100">
                Обнаружен другой активный VPN или туннель
              </div>
              <p className="text-xs text-zinc-400 leading-relaxed">
                {state.foreignVpn.summary ||
                  'Сейчас в системе уже запущен другой VPN-клиент. Одновременная работа двух TUN-адаптеров может перехватывать трафик.'}
              </p>
              {(state.foreignVpn.activeAdapters.length > 0 ||
                state.foreignVpn.activeProcesses.length > 0) && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {state.foreignVpn.activeAdapters.map((a) => (
                    <span
                      key={`ad_${a}`}
                      className="px-2 py-0.5 rounded-md text-[11px] bg-[#1e1a13] text-zinc-300 border border-[#342c1e]"
                    >
                      Адаптер: {a}
                    </span>
                  ))}
                  {state.foreignVpn.activeProcesses.map((p) => (
                    <span
                      key={`pr_${p}`}
                      className="px-2 py-0.5 rounded-md text-[11px] bg-[#1e1a13] text-zinc-300 border border-[#342c1e]"
                    >
                      Процесс: {p}
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleRecheckEnv()}
              disabled={isRecheckingEnv}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-[#1d1a14] hover:bg-[#272219] text-zinc-200 border border-[#3a3122] transition-colors cursor-pointer disabled:opacity-60"
            >
              <RefreshGlyph busy={isRecheckingEnv} size={15} />
              <span>Перепроверить</span>
            </button>

            {!state.coreRunning && state.isSelfTestMode ? (
              <button
                type="button"
                onClick={() => onStartCore(true)}
                disabled={isBusyCore}
                className="shrink-0 px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#221d14] hover:bg-[#2c251a] text-zinc-100 border border-[#453924] transition-colors cursor-pointer"
              >
                Запустить (Self-Test без TUN)
              </button>
            ) : !state.coreRunning && state.foreignVpn.activeAdapters.length === 0 ? (
              <button
                type="button"
                onClick={() => onStartCore(true)}
                disabled={isBusyCore}
                className="shrink-0 px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#221d14] hover:bg-[#2c251a] text-zinc-100 border border-[#453924] transition-colors cursor-pointer"
              >
                Запустить всё равно
              </button>
            ) : !state.coreRunning ? (
              <div className="shrink-0 px-3 py-2 rounded-xl text-[11px] font-medium bg-[#1d1a14] text-zinc-300 border border-[#382f20]">
                Отключите другой VPN и повторите проверку
              </div>
            ) : null}
          </div>
        </div>
      )}

      {intro ? (
        <div className="intro">
          <section className="material carbon-surface" data-light>
            <Shield className="mx-auto" size={46} strokeWidth={1.4} />
            <h1>{state.subscription.hasSourceUrl ? 'Загрузим серверы' : 'Начнём с подписки'}</h1>
            <p>Вставьте ссылку, которую вы получили у своего VPN-провайдера.</p>
            <form onSubmit={handleSaveSubscription}>
              <div className="field">
                <input
                  aria-label="Ссылка подписки"
                  autoComplete="off"
                  type="password"
                  placeholder="Ссылка подписки"
                  aria-invalid={subError}
                  value={subUrlInput}
                  onChange={(e) => {
                    setSubUrlInput(e.target.value);
                    setSubError(false);
                  }}
                />
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      setSubUrlInput(await navigator.clipboard.readText());
                      setSubError(false);
                    } catch {
                      setSubError(true);
                    }
                  }}
                >
                  Вставить
                </button>
              </div>
              {subError && !state.subscription.lastError && (
                <span role="alert">Проверьте ссылку или вставьте её вручную через Ctrl+V.</span>
              )}
              {state.subscription.lastError && <span role="alert">{state.subscription.lastError}</span>}
              <button className="primary" disabled={!subUrlInput.trim() || isSavingSub}>
                <SaveLabel busy={isSavingSub}>
                  {isSavingSub ? 'Загружаем…' : 'Добавить подписку'}
                </SaveLabel>
              </button>
              {state.subscription.hasSourceUrl && (
                <button type="button" className="soft" onClick={() => void onRefreshSubscription()}>
                  Повторить загрузку
                </button>
              )}
            </form>
            <small>
              <LockKeyhole size={13} /> Ссылка хранится на этом компьютере в зашифрованном виде.
            </small>
            <div className="intro-methods">
              <button className="soft" onClick={() => setImporting(true)}><ScanQrCode size={16} />Считать QR-код</button>
              {!!state.subscriptions?.length && <button className="soft" onClick={openProfiles}>Подписки</button>}
            </div>
            {importing && <SourceDialog edit={editSubscription} close={() => setImporting(false)} />}
          </section>
        </div>
      ) : (
        <>
          <section ref={hero} className="hero">
            <div className="material carbon-surface console" data-light>
              <div className="disc-wrap">
                <Dial mode={mode} busy={isBusyCore} action={action} onClick={handlePowerClick} />
                {mode === 'mainOn' && <Uptime state={state} />}
              </div>
              <div className="power-copy" data-mode={mode} aria-label={label}>
                {(isBusyCore || mode !== 'mainOn') && (
                  <small>
                    <i />
                    {isBusyCore ? 'Меняем режим…' : label}
                  </small>
                )}
                {mode === 'mainOn' ? (
                  <>
                    <h1 title={exit}>
                      {main && <CountryFlag code={main.countryCode} />}
                      {split[0] || 'Основной VPN'}
                    </h1>
                    {split[1] && (
                      <div className="city truncate" title={split[1]}>
                        {split[1]}
                      </div>
                    )}
                    <div className="protocol">
                      {main?.protocol.toUpperCase()} {latency ? ' · ' + formatPing(latency) : ''}
                    </div>
                  </>
                ) : (
                  <h1>{isBusyCore ? 'Подключаемся…' : action}</h1>
                )}
                {explanation && <p>{explanation}</p>}
                {!state.isElevated && !state.coreRunning && !state.isPreviewMode && (
                  <p>Для запуска Windows запросит права администратора.</p>
                )}
                {state.coreRunning && (
                  <div className="power-actions">
                    <button onClick={() => setModal('routes')}>
                      Активные маршруты
                      {blockedCount > 0 && (
                        <span className="muted text-xs">· заблокировано {blockedCount}</span>
                      )}
                      <ArrowRight size={14} />
                    </button>
                    <button disabled={isBusyCore} onClick={() => setModal('stop')}>
                      <Square size={10} /> Остановить ядро
                    </button>
                  </div>
                )}
              </div>
            </div>
            <div className="meters">
              <Traffic state={state} open={goStatistics} />
              <Traffic state={state} open={goStatistics} upload />
            </div>
          </section>
          {error && (
            <div className="error-box" role="alert">
              {error}
            </div>
          )}
          {state.configWarnings
            ?.filter(
              (w) =>
                !(
                  state.hotspotLteMode &&
                  (w.startsWith('Режим LTE активен: выбранный узел') ||
                    (w.startsWith('Выбранный адаптер ') &&
                      w.endsWith('используется автоопределение интерфейса.')))
                ),
            )
            .map((w) => (
              <p className="warning" key={w}>
                {w}
              </p>
            ))}
          {modal === 'lock' && (
            <Confirm title="Отключить VPN?"
              body="Усиленная защита заблокирует интернет для всех приложений. Доступ вернётся после подключения VPN или выключения защиты."
              action="Отключить VPN" close={() => setModal(null)} accept={() => onToggleMainVpn(false)} />
          )}
          {modal === 'stop' && (
            <Confirm
              title="Остановить ядро?"
              body={state.guardEnabled
                ? 'Усиленная защита останется включённой. Интернет будет заблокирован для всего компьютера.'
                : 'Все правила CarbonVPN, включая отдельные туннели и блокировки, перестанут работать. Активные соединения могут прерваться.'}
              action="Остановить"
              close={() => setModal(null)}
              accept={onStopCore}
            />
          )}
          {modal === 'routes' && (
            <Dialog title="Активные маршруты" close={() => setModal(null)}>
              {blockedCount > 0 && (
                <div className="space-y-2 mb-4 text-xs leading-relaxed">
                  <p>
                    В подписке нет серверов Москвы. Блокировка касается только указанных ниже правил.
                  </p>
                  {missingMoscow.length > 0 && (
                    <button className="soft" onClick={goTunnels}>
                      Изменить маршруты для {missingMoscow.map((t) => t.name).join(', ')}{' '}
                      <ArrowRight size={14} />
                    </button>
                  )}
                  {state.faceitWebBlocked && (
                    <button className="soft" onClick={goFaceit}>
                      Выбрать сервер для сайта и API FACEIT <ArrowRight size={14} />
                    </button>
                  )}
                </div>
              )}
              <dl className="route-list">
                <dt>По умолчанию</dt>
                <dd>
                  {mode === 'blocked'
                    ? 'Заблокировано'
                    : mode === 'tunnelsOnly' || mode === 'direct'
                      ? 'Напрямую'
                      : mode === 'pending'
                        ? 'Уточняем выход…'
                        : exit}
                </dd>
                {Object.entries(state.specialRoutes ?? {}).map(([name, value]) => (
                  <React.Fragment key={name}>
                    <dt>{name}</dt>
                    <dd>{stripFlagEmojis(targetLabel(state.servers, value))}</dd>
                  </React.Fragment>
                ))}
                {routes.map((t) => (
                  <React.Fragment key={t.id}>
                    <dt>{t.name}</dt>
                    <dd>
                      {stripFlagEmojis(targetLabel(state.servers, state.tunnelStatuses[t.id]?.effectiveTarget)) || 'Уточняем…'}
                    </dd>
                  </React.Fragment>
                ))}
              </dl>
              <button className="soft" onClick={goRadar}>
                Посмотреть активные соединения <ArrowRight size={15} />
              </button>
            </Dialog>
          )}
          <div
            className={`lte-strip rounded-xl border transition-colors ${
              state.hotspotLteMode ? 'lte-active' : 'bg-[#0d0d10] border-[#24242a]'
            }`}
          >
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 min-w-0">
                <div
                  className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 border ${
                    state.hotspotLteMode
                      ? 'bg-sky-400/10 text-sky-300 border-sky-300/20'
                      : 'bg-[#18181c] text-zinc-400 border-[#282830]'
                  }`}
                >
                  <RadioTower className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold text-zinc-100 truncate">
                    Раздача с телефона (LTE)
                  </div>
                  {state.hotspotLteMode && isDeadAdapterSelected && (
                    <div className="text-xs text-zinc-400">
                      {state.networkAdapters.length
                        ? 'Адаптер недоступен. Выберите другой.'
                        : 'Нет доступных адаптеров.'}
                    </div>
                  )}
                </div>
              </div>

              <button
                type="button"
                role="switch"
                aria-label="Раздача с телефона (LTE)"
                aria-checked={state.hotspotLteMode}
                onClick={() => onToggleHotspotLte(!state.hotspotLteMode, selectedInterface || null)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                  state.hotspotLteMode ? 'bg-zinc-200 border-zinc-200' : 'bg-[#1b1b20] border-[#2e2e36]'
                }`}
              >
                <SwitchThumb checked={state.hotspotLteMode} muted />
              </button>
            </div>

            {state.hotspotLteMode && state.networkAdapters.length > 0 && (
              <div className="relative flex items-center gap-2 bg-[#0a0a0d] border border-[#2a2a32] rounded-lg px-2.5 py-1.5">
                <Wifi
                  className={`w-3.5 h-3.5 shrink-0 ${
                    isDeadAdapterSelected
                      ? 'text-zinc-200'
                      : wifiAdapter && selectedInterface === wifiAdapter.name
                        ? 'text-zinc-200'
                        : 'text-zinc-500'
                  }`}
                />
                <select
                  value={selectedInterface}
                  onChange={(e) => onToggleHotspotLte(state.hotspotLteMode, e.target.value)}
                  className="w-full appearance-none bg-transparent text-xs font-medium text-zinc-200 pr-5 focus:outline-none cursor-pointer truncate"
                  title="Сетевой интерфейс для исходящего трафика"
                >
                  {!selectedAdapterObj && (
                    <option value={selectedInterface} disabled>
                      {selectedInterface} (недоступен)
                    </option>
                  )}
                  {state.networkAdapters.map((ad) => (
                    <option key={ad.name} value={ad.name} className="bg-[#121215] text-zinc-100">
                      {ad.type === 'Wi-Fi' && !/wi-?fi/i.test(ad.name) ? 'Wi-Fi · ' : ''}
                      {ad.name}
                      {!ad.isUp ? ' (Откл.)' : !ad.hasInternetAccess ? ' (Без интернета)' : ''}
                    </option>
                  ))}
                </select>
                <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5" />
              </div>
            )}
          </div>

          <section className="server-list">
            <div className="server-tools">
              {compact && <div className="mini-state">{mode === 'mainOn' ? exit : label}</div>}
              <div className="flex items-center gap-3">
                <div className="field flex-1">
                  <Search size={16} />
                  <input
                    ref={inputRef}
                    aria-label="Найти сервер"
                    placeholder="Найти сервер, страну или протокол"
                    value={search}
                    onKeyDown={(e) => {
                      if (e.key === 'Escape') resetSearch();
                    }}
                    onChange={(e) => {
                      setSearch(e.target.value);
                      setVisibleLimit(80);
                    }}
                  />
                  {search && (
                    <>
                      <span>{names.length}</span>
                      <button aria-label="Очистить" onClick={resetSearch}>
                        <X size={15} />
                      </button>
                    </>
                  )}
                </div>
                {providers.length > 1 && <select className="provider-filter" value={selectedProvider}
                  aria-label="Фильтр подписок" onChange={e => { setProvider(e.target.value); setVisibleLimit(80); }}>
                  <option value="">Все подписки</option>
                  {providers.map(p => <option key={p.id} value={p.id}>{p.title}</option>)}
                </select>}
                <PingButton names={names} filtered={!!search.trim() || !!selectedProvider} />
              </div>
              <PingPanel />
            </div>
            {/* Server Rows (exact subscription order + section dividers) */}
            <div ref={rows.list} className="relative server-rows">
              {visibleServers.length === 0 ? (
                <div className="py-10 text-center rounded-2xl bg-[#121215] border border-zinc-800/80 text-xs text-zinc-500">
                  По запросу серверы не найдены
                </div>
              ) : (
                visibleServers.map((srv, idx) => {
                  const isFavorite = favoriteNameSet.has(serverId(srv));
                  const sectionTitle = isFavorite ? 'Избранное' : srv.section?.trim() || '';
                  const prevSrv = idx > 0 ? visibleServers[idx - 1] : null;
                  const prevSectionTitle = prevSrv
                    ? favoriteNameSet.has(serverId(prevSrv))
                      ? 'Избранное'
                      : prevSrv.section?.trim() || ''
                    : '';
                  const showSectionHeader =
                    Boolean(sectionTitle) && (idx === 0 || sectionTitle !== prevSectionTitle);

                  const isCurrentMain = mode === 'mainOn' && state.activeMainNode === serverId(srv);
                  const isSelected =
                    isCurrentMain ||
                    (state.mainSelectionMode === 'PinnedServer' && state.mainPinnedServer === serverId(srv));
                  const isPinging = Boolean(pingingNames[serverId(srv)]);
                  const isDragging = draggingServer === serverId(srv);

                  return (
                    <React.Fragment key={serverId(srv)}>
                      {showSectionHeader && (
                        <div className="pt-2.5 pb-1 px-1 flex items-center gap-2.5">
                          <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                            {sectionTitle}
                          </span>
                          <div className="h-px flex-1 bg-zinc-800/80" />
                        </div>
                      )}
                      <div
                        data-slot={serverId(srv)}
                        data-moving={isDragging}
                        ref={(el) => {
                          if (isFavorite) {
                            favoriteRowRefs.current[serverId(srv)] = el;
                          } else {
                            delete favoriteRowRefs.current[serverId(srv)];
                          }
                        }}
                      >
                        <div
                          role="button"
                          tabIndex={0}
                          data-server-row={serverId(srv)}
                          data-light={isDragging || undefined}
                          data-active-server={isCurrentMain ? 'true' : undefined}
                          aria-current={isCurrentMain ? 'true' : undefined}
                          onClick={(event) => {
                            if (
                              motionEnabled &&
                              !isBusyCore &&
                              Date.now() >= suppressRowClickUntilRef.current
                            ) {
                              event.currentTarget.querySelector('.row-wave')?.animate(
                                [
                                  { transform: 'translateX(-105%)', opacity: 0 },
                                  { opacity: 1, offset: 0.3 },
                                  { transform: 'translateX(105%)', opacity: 0 },
                                ],
                                { duration: 465, easing: 'ease-out' },
                              );
                            }
                            handleRowSelectServer(srv);
                          }}
                          onKeyDown={(e) => {
                            if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                              e.preventDefault();
                              handleRowSelectServer(srv);
                            }
                          }}
                          className={`relative overflow-hidden p-3 rounded-2xl border transition-colors flex flex-col md:flex-row md:items-center justify-between gap-3 cursor-pointer ${
                            isDragging
                              ? 'bg-[#1e1d19] border-amber-400/60 ring-1 ring-amber-400/40 shadow-lg relative z-10'
                              : isSelected
                                ? 'bg-[#1b1b22] hover:bg-[#202028] border-zinc-400/60 hover:border-zinc-300/80'
                                : 'bg-[#121215] hover:bg-[#191920] border-zinc-800/80 hover:border-zinc-600/80'
                          }`}
                        >
                          <span className="row-wave" aria-hidden />
                          <div className="flex items-center gap-3 min-w-0 flex-1">
                            <CountryFlag code={srv.countryCode} size="md" />
                            <div className="min-w-0 server-name">
                              <span
                                className="block text-xs sm:text-sm font-semibold text-zinc-100 truncate"
                                title={serverLabel(srv)}
                              >
                                <Match text={cleanName(srv)} query={search} />
                              </span>
                              {srv.providerTitle && !selectedProvider && <span title={srv.providerTitle}
                                className="node-provider">{srv.providerTitle}</span>}
                              <ServerDetails srv={srv} query={search} />
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {isCurrentMain && (
                              <span
                                data-testid="active-server-indicator"
                                title="Активный сервер"
                                className="inline-flex items-center justify-center w-4 h-4 rounded-full bg-emerald-500/15 border border-emerald-400/40 text-emerald-400 shrink-0"
                              >
                                <Check className="w-2.5 h-2.5 stroke-[2.75]" />
                              </span>
                            )}
                            <PingCell
                              srv={srv}
                              pinging={isPinging}
                              onClick={() => void handlePingSingle(serverId(srv))}
                            />
                            {/* Favorite star (click to pin/unpin, drag when active) */}
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleToggleFavoriteServer(serverId(srv));
                              }}
                              onPointerDown={(e) => {
                                e.stopPropagation();
                                handleFavoritePointerDown(e, serverId(srv));
                              }}
                              aria-pressed={isFavorite}
                              aria-label={'Избранное · ' + serverLabel(srv)}
                              aria-keyshortcuts="Alt+ArrowUp Alt+ArrowDown"
                              onKeyDown={(e) => {
                                if (
                                  !e.altKey ||
                                  !isFavorite ||
                                  !['ArrowUp', 'ArrowDown'].includes(e.key)
                                )
                                  return;
                                e.preventDefault();
                                const next = [...activeFavoriteNames],
                                  i = next.indexOf(serverId(srv)),
                                  j = i + (e.key === 'ArrowUp' ? -1 : 1);
                                if (j >= 0 && j < next.length) {
                                  next.splice(j, 0, ...next.splice(i, 1));
                                  void onSetFavoriteServers(next);
                                }
                              }}
                              title={
                                isFavorite
                                  ? 'Открепить из избранного (или потяните вверх/вниз для смены порядка)'
                                  : 'Закрепить в избранное'
                              }
                              className={`w-8 h-8 rounded-xl border flex items-center justify-center transition-colors select-none touch-none ${
                                isFavorite
                                  ? 'bg-[#221d14] text-amber-300 border-[#453924] hover:bg-[#2a2318] cursor-grab active:cursor-grabbing'
                                  : 'bg-[#18181c] hover:bg-[#232329] text-zinc-400 hover:text-zinc-100 border-zinc-700/80 hover:border-zinc-500/70 cursor-pointer'
                              }`}
                            >
                              <Favorite active={isFavorite} />
                            </button>
                          </div>
                        </div>
                      </div>
                    </React.Fragment>
                  );
                })
              )}

              {filteredServers.length > visibleLimit && (
                <div className="pt-2 text-center">
                  <button
                    type="button"
                    onClick={() => setVisibleLimit((v) => v + 100)}
                    className="px-4 py-2 rounded-xl text-xs font-semibold bg-[#121215] hover:bg-[#1a1a20] text-zinc-300 border border-zinc-800 cursor-pointer"
                  >
                    Показать ещё ({filteredServers.length - visibleLimit} осталось)
                  </button>
                </div>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
};
