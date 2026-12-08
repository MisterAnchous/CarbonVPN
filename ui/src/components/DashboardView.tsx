import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  KeyRound,
  Power,
  RefreshCw,
  Search,
  Smartphone,
  Square,
  Star,
  Wifi,
} from 'lucide-react';
import type {
  AppStateSnapshot,
  ServerNodeDto,
} from '../types';
import {
  formatBytes,
  formatDuration,
  formatPing,
  formatSpeed,
  getPingTone,
  stripFlagEmojis,
} from '../utils/formatters';
import { CountryFlag } from './CountryFlag';

interface DashboardViewProps {
  state: AppStateSnapshot;
  isBusyCore: boolean;
  onStartCore: (bypassForeignCheck?: boolean) => void;
  onStopCore: () => void;
  onRecheckForeignVpn: () => Promise<void> | void;
  onToggleMainVpn: (enabled: boolean) => void;
  onSelectAndConnectServer: (
    countryCode: string,
    serverName: string
  ) => Promise<void> | void;
  onToggleHotspotLte: (enabled: boolean, interfaceName?: string | null) => void;
  onPingServer: (name: string) => Promise<void>;
  onPingServersBatch: (names: string[]) => Promise<boolean>;
  onSetFavoriteServers: (serverNames: string[]) => Promise<void> | void;
  onSetSubscriptionUrl: (url: string) => Promise<void> | void;
  onRefreshSubscription: () => Promise<void> | void;
}

const BATCH_PING_SIZE = 18;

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
  onPingServersBatch,
  onSetFavoriteServers,
  onSetSubscriptionUrl,
  onRefreshSubscription,
}) => {
  const [isRecheckingEnv, setIsRecheckingEnv] = useState(false);
  const [search, setSearch] = useState('');
  const [visibleLimit, setVisibleLimit] = useState(80);
  const [pingingNames, setPingingNames] = useState<Record<string, boolean>>({});
  const [batchPingProgress, setBatchPingProgress] = useState<{
    done: number;
    total: number;
  } | null>(null);
  const [isCancellingBatch, setIsCancellingBatch] = useState(false);
  const batchPingAbortRef = useRef(false);
  const mountedRef = useRef(true);
  const [draggingServer, setDraggingServer] = useState<string | null>(null);
  const [dragFavoriteOrder, setDragFavoriteOrder] = useState<string[] | null>(null);
  const favoriteRowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const suppressStarClickRef = useRef<string | null>(null);
  const suppressRowClickUntilRef = useRef<number>(0);
  const [subUrlInput, setSubUrlInput] = useState('');
  const [isSavingSub, setIsSavingSub] = useState(false);

  const connectedSinceMs =
    state.coreRunning && state.mainVpnEnabled && state.connectedSinceUtc
      ? Date.parse(state.connectedSinceUtc)
      : Number.NaN;
  const isUptimeActive = Number.isFinite(connectedSinceMs);
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      batchPingAbortRef.current = true;
    };
  }, []);

  useEffect(() => {
    if (!isUptimeActive) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(id);
  }, [isUptimeActive, state.connectedSinceUtc]);

  const uptimeLabel = isUptimeActive
    ? formatDuration(Math.max(0, Math.floor((nowMs - connectedSinceMs) / 1000)))
    : null;

  const isBatchPinging = batchPingProgress !== null;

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
    [state.networkAdapters]
  );

  const deadEthernetWarning = useMemo(() => {
    const eth = state.networkAdapters.find((a) => a.type === 'Ethernet');
    if (!eth) return false;
    return !eth.isUp || !eth.hasInternetAccess;
  }, [state.networkAdapters]);

  const selectedInterface =
    state.preferredHotspotInterface ||
    wifiAdapter?.name ||
    state.networkAdapters[0]?.name ||
    '';

  const selectedAdapterObj = useMemo(
    () =>
      state.networkAdapters.find((a) => a.name === selectedInterface) ?? null,
    [state.networkAdapters, selectedInterface]
  );

  const isDeadAdapterSelected = Boolean(
    selectedAdapterObj && (!selectedAdapterObj.isUp || !selectedAdapterObj.hasInternetAccess)
  );

  const activeFavoriteNames = dragFavoriteOrder ?? state.favoriteServers ?? [];

  const { orderedServers, favoriteNameSet } = useMemo(() => {
    const byName = new Map(state.servers.map((s) => [s.name, s]));
    const favSet = new Set<string>();
    const favServers: ServerNodeDto[] = [];
    for (const name of activeFavoriteNames) {
      const srv = byName.get(name);
      if (srv && !favSet.has(name)) {
        favSet.add(name);
        favServers.push(srv);
      }
    }
    const regularServers = state.servers.filter((s) => !favSet.has(s.name));
    return {
      orderedServers: [...favServers, ...regularServers],
      favoriteNameSet: favSet,
    };
  }, [state.servers, activeFavoriteNames]);

  // Preserve exact favorite order + subscription order
  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return orderedServers;
    return orderedServers.filter(
      (srv) =>
        stripFlagEmojis(srv.name).toLowerCase().includes(q) ||
        srv.countryNameRu.toLowerCase().includes(q) ||
        srv.countryCode.toLowerCase().includes(q) ||
        srv.protocol.toLowerCase().includes(q) ||
        (srv.section ?? '').toLowerCase().includes(q)
    );
  }, [orderedServers, search]);

  const visibleServers = useMemo(
    () => filteredServers.slice(0, visibleLimit),
    [filteredServers, visibleLimit]
  );

  const handlePowerClick = () => {
    if (isBusyCore) return;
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

  const handlePingAll = async () => {
    if (isBatchPinging) {
      batchPingAbortRef.current = true;
      setIsCancellingBatch(true);
      return;
    }

    const names = filteredServers.map((s) => s.name);
    if (names.length === 0) return;

    batchPingAbortRef.current = false;
    setIsCancellingBatch(false);
    setBatchPingProgress({ done: 0, total: names.length });

    try {
      for (let offset = 0; offset < names.length; offset += BATCH_PING_SIZE) {
        if (batchPingAbortRef.current || !mountedRef.current) {
          break;
        }
        const chunk = names.slice(offset, offset + BATCH_PING_SIZE);
        const ok = await onPingServersBatch(chunk);
        if (!mountedRef.current) {
          return;
        }
        if (!ok) {
          break;
        }
        const done = Math.min(names.length, offset + chunk.length);
        setBatchPingProgress({ done, total: names.length });
      }
    } finally {
      batchPingAbortRef.current = false;
      if (mountedRef.current) {
        setBatchPingProgress(null);
        setIsCancellingBatch(false);
      }
    }
  };

  const handleRowSelectServer = (srv: ServerNodeDto) => {
    if (Date.now() < suppressRowClickUntilRef.current) return;
    if (isBusyCore) return;
    const isAlreadyConnectedToPinned =
      state.coreRunning &&
      state.mainVpnEnabled &&
      state.mainSelectionMode === 'PinnedServer' &&
      state.mainPinnedServer === srv.name;
    if (isAlreadyConnectedToPinned) return;
    void onSelectAndConnectServer(srv.countryCode, srv.name);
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

  const handleFavoritePointerDown = (
    e: React.PointerEvent<HTMLButtonElement>,
    serverName: string
  ) => {
    if (!favoriteNameSet.has(serverName) || e.button !== 0) return;
    e.preventDefault();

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

      const visibleFavs = currentOrder.filter((n) =>
        Boolean(favoriteRowRefs.current[n])
      );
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
      await onSetSubscriptionUrl(trimmed);
      setSubUrlInput('');
    } finally {
      setIsSavingSub(false);
    }
  };

  const powerState = !state.coreRunning
    ? 'stopped'
    : state.mainVpnEnabled
      ? 'mainOn'
      : 'tunnelsOnly';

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
              <RefreshCw className={`w-3.5 h-3.5 ${isRecheckingEnv ? 'animate-spin' : ''}`} />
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
                Переход: scripts\Switch-To-CarbonVPN.bat
              </div>
            ) : null}
          </div>
        </div>
      )}

      {/* Compact Top Control Card */}
      <section className="carbon-surface rounded-2xl border border-[#25252b] p-4 sm:p-5 shadow-xl">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-center">
          {/* Left: Power Dial + Compact Core Stop */}
          <div className="md:col-span-5 flex flex-col items-center justify-center gap-2.5">
            <button
              type="button"
              onClick={handlePowerClick}
              disabled={isBusyCore}
              className={`carbon-dial relative w-32 h-32 rounded-full flex flex-col items-center justify-center gap-1.5 transition-all duration-200 cursor-pointer border-2 disabled:opacity-70 disabled:cursor-wait ${
                powerState === 'mainOn'
                  ? 'border-zinc-200 hover:border-white'
                  : powerState === 'tunnelsOnly'
                    ? 'border-zinc-400 hover:border-zinc-200'
                    : 'border-[#2d2d35] hover:border-zinc-500'
              }`}
            >
              <span
                className={`absolute top-3 w-2 h-2 rounded-full ${
                  powerState === 'mainOn'
                    ? 'bg-emerald-500'
                    : powerState === 'tunnelsOnly'
                      ? 'bg-zinc-200'
                      : 'bg-zinc-600'
                }`}
              />

              <div
                className={`w-10 h-10 rounded-xl flex items-center justify-center border transition-colors ${
                  powerState === 'mainOn'
                    ? 'bg-zinc-100 text-zinc-950 border-white'
                    : powerState === 'tunnelsOnly'
                      ? 'bg-[#26262d] text-zinc-100 border-[#42424d]'
                      : 'bg-[#18181c] text-zinc-300 border-[#2b2b33]'
                }`}
              >
                <Power className={`w-5 h-5 ${isBusyCore ? 'animate-pulse' : ''}`} />
              </div>

              <div className="px-3 text-center leading-tight">
                <div className="text-xs font-bold tracking-tight text-zinc-100">
                  {powerState === 'stopped'
                    ? 'Запустить'
                    : powerState === 'mainOn'
                      ? 'VPN включён'
                      : 'Только туннели'}
                </div>
                <div className="text-[10px] font-medium mt-0.5 text-zinc-400">
                  {powerState === 'stopped'
                    ? 'Ядро остановлено'
                    : powerState === 'mainOn'
                      ? 'Общий трафик'
                      : 'Общий VPN выкл.'}
                </div>
              </div>
            </button>

            {uptimeLabel && (
              <div
                data-testid="vpn-uptime-timer"
                title="Время работы активной VPN-сессии"
                className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#121216] border border-[#26262e] text-[11px] font-mono font-medium text-zinc-300 tabular-nums"
              >
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-500/90" />
                <span>{uptimeLabel}</span>
              </div>
            )}

            {state.coreRunning && (
              <button
                type="button"
                onClick={onStopCore}
                disabled={isBusyCore}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium text-zinc-400 hover:text-zinc-100 hover:bg-[#1d1d22] border border-transparent hover:border-[#32323a] transition-colors cursor-pointer"
              >
                <Square className="w-2.5 h-2.5 fill-current" />
                <span>Остановить ядро</span>
              </button>
            )}
          </div>

          {/* Right: Mobile Hotspot (LTE) + Compact DL/UL Speed Counters */}
          <div className="md:col-span-7 space-y-2.5">
            <div
              className={`p-3 rounded-xl border transition-colors space-y-2.5 ${
                state.hotspotLteMode
                  ? 'bg-[#161410] border-[#3d3321]'
                  : 'bg-[#0d0d10] border-[#24242a]'
              }`}
            >
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <div
                    className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 border ${
                      state.hotspotLteMode
                        ? 'bg-[#221d14] text-amber-300 border-[#453924]'
                        : 'bg-[#18181c] text-zinc-400 border-[#282830]'
                    }`}
                  >
                    <Smartphone className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-zinc-100 truncate">
                      Раздача с телефона (LTE)
                    </div>
                    <div className="text-[11px] text-zinc-400 truncate">
                      {deadEthernetWarning && wifiAdapter
                        ? 'Ethernet неактивен — выберите Wi-Fi'
                        : 'LTE-узлы и привязка исходящего интерфейса'}
                    </div>
                  </div>
                </div>

                <button
                  type="button"
                  role="switch"
                  aria-checked={state.hotspotLteMode}
                  onClick={() =>
                    onToggleHotspotLte(!state.hotspotLteMode, selectedInterface || null)
                  }
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.hotspotLteMode
                      ? 'bg-zinc-200 border-zinc-200'
                      : 'bg-[#1b1b20] border-[#2e2e36]'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 transform rounded-full shadow transition-transform ${
                      state.hotspotLteMode
                        ? 'translate-x-5.5 bg-zinc-950'
                        : 'translate-x-1 bg-zinc-400'
                    }`}
                  />
                </button>
              </div>

              {state.networkAdapters.length > 0 && (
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
                    onChange={(e) =>
                      onToggleHotspotLte(state.hotspotLteMode, e.target.value)
                    }
                    className="w-full appearance-none bg-transparent text-xs font-medium text-zinc-200 pr-5 focus:outline-none cursor-pointer truncate"
                    title="Сетевой интерфейс для исходящего трафика"
                  >
                    {state.networkAdapters.map((ad) => (
                      <option
                        key={ad.name}
                        value={ad.name}
                        className="bg-[#121215] text-zinc-100"
                      >
                        {ad.type === 'Wi-Fi' ? 'Wi-Fi: ' : ''}
                        {ad.name}
                        {!ad.isUp
                          ? ' (Откл.)'
                          : !ad.hasInternetAccess
                            ? ' (Без интернета)'
                            : ''}
                      </option>
                    ))}
                  </select>
                  <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5" />
                </div>
              )}
            </div>

            {/* Compact Live DL / UL Speed Strip */}
            <div className="grid grid-cols-2 gap-2.5">
              <div className="px-3 py-2.5 rounded-xl bg-[#0d0d10] border border-[#24242a] flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[11px] text-zinc-400 flex items-center gap-1">
                    <ArrowDown className="w-3 h-3 text-[#2dd4bf] shrink-0" />
                    <span>Скачивание</span>
                  </div>
                  <div className="text-sm font-bold text-zinc-100 tabular-nums mt-0.5">
                    {formatSpeed(state.downloadSpeedBps)}
                  </div>
                </div>
                <div className="text-[11px] text-zinc-500 tabular-nums shrink-0">
                  {formatBytes(state.totalDownloadBytes)}
                </div>
              </div>

              <div className="px-3 py-2.5 rounded-xl bg-[#0d0d10] border border-[#24242a] flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-[11px] text-zinc-400 flex items-center gap-1">
                    <ArrowUp className="w-3 h-3 text-[#a855f7] shrink-0" />
                    <span>Отдача</span>
                  </div>
                  <div className="text-sm font-bold text-zinc-100 tabular-nums mt-0.5">
                    {formatSpeed(state.uploadSpeedBps)}
                  </div>
                </div>
                <div className="text-[11px] text-zinc-500 tabular-nums shrink-0">
                  {formatBytes(state.totalUploadBytes)}
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Server List (exact subscription order) or Empty Subscription Onboarding */}
      {state.servers.length === 0 ? (
        <section className="rounded-2xl bg-[#121215] border border-[#24242a] p-5 sm:p-6 space-y-4">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-700/80 flex items-center justify-center text-zinc-200 shrink-0">
              <KeyRound className="w-4 h-4" />
            </div>
            <div className="space-y-0.5">
              <h2 className="text-sm font-semibold text-zinc-100">
                Подписка VPN не загружена
              </h2>
              <p className="text-xs text-zinc-400">
                Вставьте ссылку подписки, чтобы загрузить список серверов.
              </p>
            </div>
          </div>

          <form
            onSubmit={handleSaveSubscription}
            className="flex flex-col sm:flex-row gap-2.5"
          >
            <input
              type="text"
              value={subUrlInput}
              onChange={(e) => setSubUrlInput(e.target.value)}
              placeholder="Вставьте ссылку подписки (https://...)"
              className="flex-1 px-3.5 py-2.5 rounded-xl bg-[#09090b] border border-zinc-700 focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
            />
            <button
              type="submit"
              disabled={isSavingSub || !subUrlInput.trim()}
              className="px-4 py-2.5 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer disabled:opacity-50 shrink-0"
            >
              {isSavingSub ? 'Загрузка...' : 'Сохранить и загрузить'}
            </button>
            {state.subscription.hasSourceUrl && (
              <button
                type="button"
                onClick={() => void onRefreshSubscription()}
                className="px-3.5 py-2.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-200 border border-zinc-700/80 transition-colors cursor-pointer shrink-0"
              >
                Обновить сейчас
              </button>
            )}
          </form>

          {state.subscription.lastError && (
            <div className="p-3 rounded-xl bg-[#1c1012] border border-red-900/50 text-xs text-red-200">
              Ошибка подписки: {state.subscription.lastError}
            </div>
          )}
        </section>
      ) : (
        <section className="space-y-3">
          {/* Search + Batch Ping */}
          <div className="flex flex-col sm:flex-row gap-2.5">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-zinc-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setVisibleLimit(80);
                }}
                placeholder="Поиск..."
                className="w-full pl-10 pr-4 py-2.5 rounded-2xl bg-[#121215] border border-zinc-800/90 focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
              />
            </div>

            <button
              type="button"
              onClick={() => void handlePingAll()}
              disabled={!isBatchPinging && filteredServers.length === 0}
              title={
                isBatchPinging
                  ? 'Нажмите, чтобы отменить замер пинга'
                  : `Замерить пинг всех отфильтрованных серверов (${filteredServers.length})`
              }
              className={`inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-2xl text-xs font-semibold border transition-colors cursor-pointer disabled:opacity-50 shrink-0 tabular-nums ${
                isBatchPinging
                  ? 'bg-[#222229] hover:bg-[#2a2a33] text-zinc-100 border-zinc-500/80'
                  : 'bg-[#18181c] hover:bg-[#222228] text-zinc-100 border-zinc-700/80'
              }`}
            >
              <RefreshCw
                className={`w-3.5 h-3.5 text-zinc-300 ${
                  isBatchPinging ? 'animate-spin' : ''
                }`}
              />
              <span>
                {isBatchPinging
                  ? isCancellingBatch
                    ? 'Остановка...'
                    : `Пинг ${batchPingProgress.done}/${batchPingProgress.total}...`
                  : 'Пинг всех'}
              </span>
            </button>
          </div>

          {/* Server Rows (exact subscription order + section dividers) */}
          <div className="space-y-2">
            {visibleServers.length === 0 ? (
              <div className="py-10 text-center rounded-2xl bg-[#121215] border border-zinc-800/80 text-xs text-zinc-500">
                По запросу серверы не найдены
              </div>
            ) : (
              visibleServers.map((srv, idx) => {
                const isFavorite = favoriteNameSet.has(srv.name);
                const sectionTitle = isFavorite
                  ? 'ИЗБРАННЫЕ'
                  : srv.section?.trim() || '';
                const prevSrv = idx > 0 ? visibleServers[idx - 1] : null;
                const prevSectionTitle = prevSrv
                  ? favoriteNameSet.has(prevSrv.name)
                    ? 'ИЗБРАННЫЕ'
                    : prevSrv.section?.trim() || ''
                  : '';
                const showSectionHeader =
                  Boolean(sectionTitle) &&
                  (idx === 0 || sectionTitle !== prevSectionTitle);

                const isCurrentMain =
                  state.activeMainNode === srv.name ||
                  (state.mainSelectionMode === 'PinnedServer' &&
                    state.mainPinnedServer === srv.name);
                const isPinging = Boolean(pingingNames[srv.name]);
                const isDragging = draggingServer === srv.name;

                return (
                  <React.Fragment key={srv.name}>
                    {showSectionHeader && (
                      <div className="pt-2.5 pb-1 px-1 flex items-center gap-2.5">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-zinc-400">
                          {sectionTitle}
                        </span>
                        <div className="h-px flex-1 bg-zinc-800/80" />
                      </div>
                    )}
                    <div
                      ref={(el) => {
                        if (isFavorite) {
                          favoriteRowRefs.current[srv.name] = el;
                        } else {
                          delete favoriteRowRefs.current[srv.name];
                        }
                      }}
                      role="button"
                      tabIndex={0}
                      data-server-row={srv.name}
                      onClick={() => handleRowSelectServer(srv)}
                      onKeyDown={(e) => {
                        if (
                          e.target === e.currentTarget &&
                          (e.key === 'Enter' || e.key === ' ')
                        ) {
                          e.preventDefault();
                          handleRowSelectServer(srv);
                        }
                      }}
                      className={`p-3 rounded-2xl border transition-all flex flex-col md:flex-row md:items-center justify-between gap-3 cursor-pointer ${
                        isDragging
                          ? 'bg-[#1e1d19] border-amber-400/60 ring-1 ring-amber-400/40 shadow-lg relative z-10'
                          : isCurrentMain
                            ? 'bg-[#1a1a20] hover:bg-[#1f1f27] border-zinc-400/50 hover:border-zinc-300/70'
                            : 'bg-[#121215] hover:bg-[#191920] border-zinc-800/80 hover:border-zinc-600/80'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0 flex-1">
                        <CountryFlag code={srv.countryCode} size="md" />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="text-xs sm:text-sm font-semibold text-zinc-100 truncate">
                              {stripFlagEmojis(srv.name)}
                            </span>
                          </div>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handlePingSingle(srv.name);
                          }}
                          disabled={isPinging}
                          title="Измерить пинг до этого узла"
                          className={`px-2.5 py-1.5 rounded-xl text-xs font-semibold border tabular-nums transition-colors cursor-pointer ${getPingTone(
                            srv.pingMs
                          )}`}
                        >
                          {isPinging ? '...' : srv.pingMs ? formatPing(srv.pingMs) : 'Пинг'}
                        </button>

                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleRowSelectServer(srv);
                          }}
                          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold border transition-colors cursor-pointer ${
                            isCurrentMain
                              ? 'bg-zinc-100 text-zinc-950 border-zinc-200'
                              : 'bg-[#18181c] hover:bg-[#232329] text-zinc-200 border-zinc-700/80 hover:border-zinc-500/70'
                          }`}
                        >
                          {isCurrentMain && <Check className="w-3.5 h-3.5 shrink-0" />}
                          <span>{isCurrentMain ? 'Выбран' : 'Выбрать'}</span>
                        </button>

                        {/* Favorite star (click to pin/unpin, drag when active) */}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleToggleFavoriteServer(srv.name);
                          }}
                          onPointerDown={(e) => {
                            e.stopPropagation();
                            handleFavoritePointerDown(e, srv.name);
                          }}
                          aria-pressed={isFavorite}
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
                          <Star
                            className={`w-3.5 h-3.5 ${
                              isFavorite ? 'fill-amber-300' : ''
                            }`}
                          />
                        </button>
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
      )}
    </div>
  );
};
