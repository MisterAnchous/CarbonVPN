import { serverId, serverLabel, targetLabel } from '../utils/servers';
import { ImportConfirmation, importPrompt, type ImportPrompt } from './ImportConfirmation';
import { SourceDialog } from './SourceDialog';
import { MainRecovery } from './RouteRecovery';
import { CompatibilityDialog } from './CompatibilityDialog';
import { profilesOf } from '../subscriptions';
import { RefreshGlyph } from '../motion';
import { Dial, Confirm, Dialog } from './Controls';
import { Traffic } from './Traffic';
import { PingPanel, PingButton, usePingRow, clearPing } from '../ping';
import { connection } from '../power';
import { SwitchThumb, SaveLabel, PingResult, Digits, useDeepSleepBlocker, usePresentationState } from '../motion';
import { Favorite, useMovingRows } from '../rows';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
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
import type { AppStateSnapshot, ConnectionMode, EditSubscription, SubscriptionChange, ServerNodeDto } from '../types';
import { matchesCountryQuery, useI18n } from '../i18n';
import { formatDuration, formatPing, formatProtocolLabel, getPingTone, stripFlagEmojis } from '../utils/formatters';
import { CountryFlag } from './CountryFlag';

function isLteInlineWarning(warning: string): boolean {
  return (
    warning.startsWith('Режим LTE активен: выбранный узел') ||
    warning.startsWith('LTE mode is active: selected node') ||
    warning.startsWith('LTE 模式已开启：所选节点') ||
    (warning.startsWith('Выбранный адаптер ') && warning.endsWith('используется автоопределение интерфейса.')) ||
    (warning.startsWith('Selected adapter ') && warning.endsWith('auto interface detection is used.')) ||
    (warning.startsWith('所选网卡') && warning.endsWith('自动检测网络接口。'))
  );
}

interface DashboardViewProps {
  state: AppStateSnapshot;
  isBusyCore: boolean;
  onStartCore: (bypassForeignCheck?: boolean) => void;
  onStopCore: () => void;
  onSetConnectionMode: (mode: ConnectionMode, startCore?: boolean, bypassForeignCheck?: boolean) => Promise<void> | void;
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
  onRefreshSubscription: () => Promise<void> | void;
  onSyncState?: (snapshot: AppStateSnapshot) => void;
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
  const { t, language } = useI18n();
  const row = usePingRow(serverId(srv));
  const busy = pinging || row === 'active';
  const value = row === null ? null : typeof row === 'number' ? row : srv.pingMs;
  return (
    <button
      className={'ping-cell ' + getPingTone(value)}
      title={t('ping.measureServerTitle')}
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
          {row === null
            ? t('common.noReply')
            : value
              ? formatPing(value, language)
              : row === 'queued'
                ? '—'
                : t('common.ping')}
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
  const { t } = useI18n();
  const parts = [
    [t('dashboard.detailProtocol'), formatProtocolLabel(srv.protocol)],
    [t('dashboard.detailTransport'), srv.transport],
    [t('dashboard.detailSecurity'), srv.security],
    [t('dashboard.detailFormat'), srv.sourceFormat],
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
  const label = formatProtocolLabel(srv.protocol);
  return suffix &&
    name.includes('|') &&
    (suffix.toLowerCase() === srv.protocol.toLowerCase() ||
      suffix.toLowerCase() === label.toLowerCase())
    ? name.slice(0, name.lastIndexOf('|')).trim()
    : name;
}

// Keep the one-second clock local; long server lists do not need a timer render.
function Uptime({ state }: { state: AppStateSnapshot }) {
  const { t } = useI18n();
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
      title={t('dashboard.uptimeTitle')}
      className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-[#121216] border border-[#26262e] text-[11px] font-mono font-medium text-zinc-300 tabular-nums"
    >
      <span className="w-1.5 h-1.5 rounded-full bg-emerald-500/90" />
      <Digits text={uptimeLabel} />
    </div>
  ) : (
    <div aria-hidden className="h-[22.5px]" />
  );
}

export const DashboardView: React.FC<DashboardViewProps> = React.memo(({
  state,
  isBusyCore,
  onStartCore,
  onStopCore,
  onSetConnectionMode,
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
  onRefreshSubscription,
  editSubscription,
  openProfiles,
  onSyncState,
}) => {
  const { t, language, getCountryName } = useI18n();
  const [importing, setImporting] = useState(false);
  const allProfiles = profilesOf(state);
  const unreadable = allProfiles.find(p => p.storageStatus && p.storageStatus !== 'recovered');
  const recovery = (state.recoverableProfiles ?? 0) > 0;
  const providers = allProfiles.filter(p => p.enabled && !p.needsSource);
  const [provider, setProvider] = useState(view.provider ?? '');
  const selectedProvider = providers.some(p => p.id === provider) ? provider : '';
  const [isRecheckingEnv, setIsRecheckingEnv] = useState(false);
  const [search, setSearch] = useState(view.search);
  const [modal, setModal] = useState<'stop' | 'routes' | 'lock' | null>(null);
  const [compatServer, setCompatServer] = useState<ServerNodeDto | null>(null);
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
  useDeepSleepBlocker(Boolean(subUrlInput.trim()));
  const [subError, setSubError] = useState('');
  const [prompt, setPrompt] = useState<ImportPrompt | null>(null);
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
        matchesCountryQuery(srv.countryCode, srv.countryNameRu, q, language) ||
        [srv.protocol, formatProtocolLabel(srv.protocol), srv.transport, srv.security, srv.sourceFormat].some((value) =>
          value?.toLowerCase().includes(q),
        ) ||
        (srv.section ?? '').toLowerCase().includes(q),
    );
  }, [orderedServers, search, selectedProvider, language]);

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
    if (state.waitingForNetwork && !state.coreRunning) {
      onStopCore();
      return;
    }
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

  const saveSubscription = async (change: SubscriptionChange) => {
    if (isSavingSub) return;
    setIsSavingSub(true);
    setSubError('');
    try {
      await editSubscription(change);
      setSubUrlInput('');
      setPrompt(null);
    } catch (ex) {
      const next = importPrompt(change, ex);
      setPrompt(next);
      if (!next) setSubError(ex instanceof Error ? ex.message : t('app.loadSubFailed'));
    } finally {
      setIsSavingSub(false);
    }
  };

  const isSystemProxy = state.connectionMode === 'SystemProxy';
  const { mode, label, action } = connection(state);
  const main = state.servers.find((s) => serverId(s) === state.activeMainNode);
  const mainPing = usePingRow(main ? serverId(main) : '');
  const latency = mainPing === null ? null : typeof mainPing === 'number' ? mainPing : main?.pingMs;
  const exit = main ? cleanName(main) : stripFlagEmojis(targetLabel(state.servers, state.activeMainNode));
  const localizedMainCountry = main ? getCountryName(main.countryCode, main.countryNameRu) : '';
  const split =
    main && exit.startsWith(main.countryNameRu + ', ')
      ? [localizedMainCountry || main.countryNameRu, exit.slice(main.countryNameRu.length + 2)]
      : main && localizedMainCountry && exit.startsWith(localizedMainCountry + ', ')
        ? [localizedMainCountry, exit.slice(localizedMainCountry.length + 2)]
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
      ? t('dashboard.explGuardBlocked')
      : mode === 'mainOn'
        ? !state.hotspotLteMode &&
          state.mainSelectionMode === 'PinnedServer' &&
          state.mainPinnedServer &&
          state.mainPinnedServer !== state.activeMainNode
          ? t('dashboard.explDifferentServer')
          : ''
        : mode === 'tunnelsOnly'
          ? t('dashboard.explTunnelsOnly')
          : mode === 'direct'
            ? t('dashboard.explDirect')
            : mode === 'blocked'
              ? t('dashboard.explBlocked')
              : mode === 'pending'
                ? t('dashboard.explPending')
                : t('dashboard.explStopped');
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
                {t('dashboard.foreignTitle')}
              </div>
              <p className="text-xs text-zinc-400 leading-relaxed">
                {state.foreignVpn.summary || t('dashboard.foreignFallback')}
              </p>
              {(state.foreignVpn.activeAdapters.length > 0 ||
                state.foreignVpn.activeProcesses.length > 0) && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {state.foreignVpn.activeAdapters.map((a) => (
                    <span
                      key={`ad_${a}`}
                      className="px-2 py-0.5 rounded-md text-[11px] bg-[#1e1a13] text-zinc-300 border border-[#342c1e]"
                    >
                      {t('dashboard.foreignAdapter', { name: a })}
                    </span>
                  ))}
                  {state.foreignVpn.activeProcesses.map((p) => (
                    <span
                      key={`pr_${p}`}
                      className="px-2 py-0.5 rounded-md text-[11px] bg-[#1e1a13] text-zinc-300 border border-[#342c1e]"
                    >
                      {t('dashboard.foreignProcess', { name: p })}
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
              <span>{t('dashboard.foreignRecheck')}</span>
            </button>

            {!state.coreRunning && state.isSelfTestMode ? (
              <button
                type="button"
                onClick={() => onStartCore(true)}
                disabled={isBusyCore}
                className="shrink-0 px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#221d14] hover:bg-[#2c251a] text-zinc-100 border border-[#453924] transition-colors cursor-pointer"
              >
                {t('dashboard.foreignStartSelfTest')}
              </button>
            ) : !state.coreRunning && (state.foreignVpn.activeAdapters.length === 0 || isSystemProxy) ? (
              <button
                type="button"
                onClick={() => onStartCore(true)}
                disabled={isBusyCore}
                className="shrink-0 px-3.5 py-2 rounded-xl text-xs font-semibold bg-[#221d14] hover:bg-[#2c251a] text-zinc-100 border border-[#453924] transition-colors cursor-pointer"
              >
                {t('dashboard.foreignStartAnyway')}
              </button>
            ) : !state.coreRunning ? (
              <div className="shrink-0 px-3 py-2 rounded-xl text-[11px] font-medium bg-[#1d1a14] text-zinc-300 border border-[#382f20]">
                {t('dashboard.foreignStopOther')}
              </div>
            ) : null}
          </div>
        </div>
      )}

      {intro && (recovery || unreadable || (allProfiles.length > 0 && !providers.length)) ? (
        <div className="intro" data-testid="saved-subscription">
          <section className="material carbon-surface" data-light>
            <Shield className="mx-auto" size={46} strokeWidth={1.4} />
            <h1>{t(recovery ? 'profiles.recoveryTitle' : unreadable ? 'profiles.localMissing' : 'profiles.localHeading')}</h1>
            <p>{recovery ? t('profiles.recoveryHint') : unreadable?.meta.lastError || t('profiles.localDisabled')}</p>
            {subError && <p role="alert">{subError}</p>}
            <div className="intro-methods">
              {unreadable && !recovery && (
                <button className="primary" data-testid="retry-local" disabled={isSavingSub}
                  onClick={() => void saveSubscription({ action: 'retryLocal', id: unreadable.id })}>
                  <SaveLabel busy={isSavingSub}>{t('profiles.localRetry')}</SaveLabel>
                </button>
              )}
              <button className={unreadable && !recovery ? 'soft' : 'primary'} onClick={openProfiles}>
                {t('dashboard.subscriptionsBtn')}
              </button>
            </div>
          </section>
        </div>
      ) : intro ? (
        <div className="intro">
          <section className="material carbon-surface" data-light>
            <Shield className="mx-auto" size={46} strokeWidth={1.4} />
            <h1>
              {state.subscription.hasSourceUrl
                ? t('dashboard.introLoadServers')
                : t('dashboard.introStartWithSub')}
            </h1>
            <p>{t('dashboard.introSubtitle')}</p>
            {state.customDataFolder && !state.isPreviewMode && !allProfiles.length &&
              <p data-testid="custom-data-hint">{t('profiles.customFolder')}</p>}
            <form onSubmit={event => {
              event.preventDefault();
              const source = subUrlInput.trim();
              if (source && !prompt) void saveSubscription({ action: 'add', source });
            }}>
              <div className="field">
                <input
                  aria-label={t('dashboard.subLinkPlaceholder')}
                  autoComplete="off"
                  type="password"
                  placeholder={t('dashboard.subLinkPlaceholder')}
                  aria-invalid={!!subError}
                  disabled={isSavingSub}
                  value={subUrlInput}
                  onChange={(e) => {
                    setSubUrlInput(e.target.value);
                    setSubError('');
                  }}
                />
                <button
                  type="button"
                  disabled={isSavingSub}
                  onClick={async () => {
                    try {
                      const text = await navigator.clipboard.readText();
                      if (!text.trim()) { setSubError(t('dashboard.pasteError')); return; }
                      setSubUrlInput(text);
                      setSubError('');
                    } catch {
                      setSubError(t('dashboard.pasteError'));
                    }
                  }}
                >
                  {t('dashboard.paste')}
                </button>
              </div>
              {(subError || state.subscription.lastError) && (
                <span role="alert">{subError || state.subscription.lastError}</span>
              )}
              <button className="primary" disabled={!subUrlInput.trim() || isSavingSub}>
                <SaveLabel busy={isSavingSub}>
                  {isSavingSub ? t('dashboard.loadingSub') : t('dashboard.addSubscription')}
                </SaveLabel>
              </button>
              {state.subscription.hasSourceUrl && (
                <button type="button" className="soft" onClick={() => void onRefreshSubscription()}>
                  {t('dashboard.retryDownload')}
                </button>
              )}
            </form>
            <small>
              <LockKeyhole size={13} /> {t('dashboard.encryptedNote')}
            </small>
            <div className="intro-methods">
              <button className="soft" onClick={() => setImporting(true)}>
                <ScanQrCode size={16} />
                {t('dashboard.scanQr')}
              </button>
              {!!state.subscriptions?.length && (
                <button className="soft" onClick={openProfiles}>
                  {t('dashboard.subscriptionsBtn')}
                </button>
              )}
            </div>
            {prompt && (
              <Dialog title={t('sourceDialog.titleAdd')} close={() => { if (!isSavingSub) setPrompt(null); }}>
                <ImportConfirmation prompt={prompt} busy={isSavingSub} submit={saveSubscription}
                  cancel={() => {
                    setPrompt(null);
                    if (prompt.kind === 'identity') setSubError(t('profiles.hwidConsentDeclined'));
                  }} />
              </Dialog>
            )}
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
                    {isBusyCore ? t('dashboard.switchingMode') : label}
                  </small>
                )}
                {mode === 'mainOn' ? (
                  <>
                    <h1 title={exit}>
                      {main && <CountryFlag code={main.countryCode} serverName={main.name} />}
                      {split[0] || t('dashboard.mainVpnTitle')}
                    </h1>
                    {split[1] && (
                      <div className="city truncate" title={split[1]}>
                        {split[1]}
                      </div>
                    )}
                    <div className="protocol">
                      {formatProtocolLabel(main?.protocol)}
                      {latency ? ' · ' + formatPing(latency, language) : ''}
                      {isSystemProxy ? ` · ${t('dashboard.proxyBadge')}` : ''}
                    </div>
                  </>
                ) : (
                  <h1>{isBusyCore ? t('dashboard.connecting') : action}</h1>
                )}
                {explanation && <p>{explanation}</p>}
                {!isSystemProxy && !state.serviceModeAvailable && !state.isElevated && !state.coreRunning && !state.isPreviewMode && !state.guardEnabled && (
                  <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span>{t('dashboard.tunNeedsAdmin')}</span>
                    <button
                      type="button"
                      data-testid="quick-proxy-switch-btn"
                      disabled={isBusyCore}
                      onClick={() => void onSetConnectionMode('SystemProxy', true)}
                      className="inline-flex items-center gap-1 font-medium text-zinc-100 underline underline-offset-4 decoration-zinc-500 hover:decoration-zinc-200 transition-colors cursor-pointer disabled:opacity-50"
                    >
                      <span>{t('dashboard.quickProxyBtn')}</span>
                      <ArrowRight size={13} />
                    </button>
                  </p>
                )}
                {state.coreRunning && (
                  <div className="power-actions">
                    <button onClick={() => setModal('routes')}>
                      {t('dashboard.activeRoutes')}
                      {blockedCount > 0 && (
                        <span className="muted text-xs">
                          {t('dashboard.blockedCount', { count: blockedCount })}
                        </span>
                      )}
                      <ArrowRight size={14} />
                    </button>
                    <button disabled={isBusyCore} onClick={() => setModal('stop')}>
                      <Square size={10} /> {t('dashboard.stopCore')}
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
          {state.suggestSystemProxyFallback && !isSystemProxy && !state.coreRunning && !state.guardEnabled && (
            <div
              data-testid="system-proxy-fallback-banner"
              className="p-4 rounded-2xl bg-[#13171d] border border-zinc-700/70 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
            >
              <div className="space-y-1 min-w-0">
                <div className="text-xs font-semibold text-zinc-100">
                  {t('dashboard.proxyFallbackTitle')}
                </div>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  {t('dashboard.proxyFallbackBody')}
                </p>
              </div>
              <button
                type="button"
                data-testid="system-proxy-fallback-btn"
                disabled={isBusyCore}
                onClick={() => void onSetConnectionMode('SystemProxy', true)}
                className="soft shrink-0"
              >
                {t('dashboard.proxyFallbackBtn')} <ArrowRight size={14} />
              </button>
            </div>
          )}
          {state.configWarnings
            ?.filter((w) => !(state.hotspotLteMode && isLteInlineWarning(w)))
            .map((w) => (
              <p className="warning" key={w}>
                {w}
              </p>
            ))}
          {modal === 'lock' && (
            <Confirm
              title={t('dashboard.confirmLockTitle')}
              body={t('dashboard.confirmLockBody')}
              action={t('dashboard.confirmLockAction')}
              close={() => setModal(null)}
              accept={() => onToggleMainVpn(false)}
            />
          )}
          {modal === 'stop' && (
            <Confirm
              title={t('dashboard.confirmStopTitle')}
              body={
                state.guardEnabled
                  ? t('dashboard.confirmStopBodyGuard')
                  : t('dashboard.confirmStopBodyNormal')
              }
              action={t('dashboard.confirmStopAction')}
              close={() => setModal(null)}
              accept={onStopCore}
            />
          )}
          {modal === 'routes' && (
            <Dialog title={t('dashboard.activeRoutes')} close={() => setModal(null)}>
              {blockedCount > 0 && (
                <div className="space-y-2 mb-4 text-xs leading-relaxed">
                  <p>{t('dashboard.routesNoMoscow')}</p>
                  {missingMoscow.length > 0 && (
                    <button className="soft" onClick={goTunnels}>
                      {t('dashboard.routesEditFor', {
                        names: missingMoscow.map((r) => r.name).join(', '),
                      })}{' '}
                      <ArrowRight size={14} />
                    </button>
                  )}
                  {state.faceitWebBlocked && (
                    <button className="soft" onClick={goFaceit}>
                      {t('dashboard.routesChooseFaceit')} <ArrowRight size={14} />
                    </button>
                  )}
                </div>
              )}
              <dl className="route-list">
                <dt>{t('dashboard.routesDefault')}</dt>
                <dd>
                  {mode === 'blocked'
                    ? t('common.blocked')
                    : mode === 'tunnelsOnly' || mode === 'direct'
                      ? t('common.direct')
                      : mode === 'pending'
                        ? t('dashboard.routesResolvingExit')
                        : exit}
                </dd>
                {Object.entries(state.specialRoutes ?? {}).map(([name, value]) => (
                  <React.Fragment key={name}>
                    <dt>{name}</dt>
                    <dd>{stripFlagEmojis(targetLabel(state.servers, value))}</dd>
                  </React.Fragment>
                ))}
                {routes.map((r) => (
                  <React.Fragment key={r.id}>
                    <dt>{r.name}</dt>
                    <dd>
                      {stripFlagEmojis(targetLabel(state.servers, state.tunnelStatuses[r.id]?.effectiveTarget)) ||
                        t('dashboard.routesResolving')}
                    </dd>
                  </React.Fragment>
                ))}
              </dl>
              <button className="soft" onClick={goRadar}>
                {t('dashboard.routesViewConnections')} <ArrowRight size={15} />
              </button>
            </Dialog>
          )}
          <div className="dashboard-options">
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
                    {t('dashboard.lteTitle')}
                  </div>
                  {state.hotspotLteMode && isDeadAdapterSelected && (
                    <div className="text-xs text-zinc-400">
                      {state.networkAdapters.length
                        ? t('dashboard.lteAdapterUnavailable')
                        : t('dashboard.lteNoAdapters')}
                    </div>
                  )}
                </div>
              </div>

              <button
                type="button"
                role="switch"
                aria-label={t('dashboard.lteTitle')}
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
                  title={t('dashboard.lteAdapterSelectTitle')}
                >
                  {!selectedAdapterObj && (
                    <option value={selectedInterface} disabled>
                      {selectedInterface}
                      {t('dashboard.adapterUnavailableSuffix')}
                    </option>
                  )}
                  {state.networkAdapters.map((ad) => (
                    <option key={ad.name} value={ad.name} className="bg-[#121215] text-zinc-100">
                      {ad.type === 'Wi-Fi' && !/wi-?fi/i.test(ad.name) ? 'Wi-Fi · ' : ''}
                      {ad.name}
                      {!ad.isUp
                        ? t('dashboard.adapterOfflineSuffix')
                        : !ad.hasInternetAccess
                          ? t('dashboard.adapterNoInternetSuffix')
                          : ''}
                    </option>
                  ))}
                </select>
                <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5" />
              </div>
            )}
          </div>

          <MainRecovery state={state} sync={onSyncState} />
          </div>
          <section className="server-list">
            <div className="server-tools">
              {compact && <div className="mini-state">{mode === 'mainOn' ? exit : label}</div>}
              <div className="flex items-center gap-3">
                <div className="field flex-1">
                  <Search size={16} />
                  <input
                    ref={inputRef}
                    aria-label={t('dashboard.searchAria')}
                    placeholder={t('dashboard.searchPlaceholder')}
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
                      <button aria-label={t('common.clear')} onClick={resetSearch}>
                        <X size={15} />
                      </button>
                    </>
                  )}
                </div>
                {providers.length > 1 && (
                  <select
                    className="provider-filter"
                    value={selectedProvider}
                    aria-label={t('dashboard.providerFilterAria')}
                    onChange={(e) => {
                      setProvider(e.target.value);
                      setVisibleLimit(80);
                    }}
                  >
                    <option value="">{t('common.allSubscriptions')}</option>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.title}
                      </option>
                    ))}
                  </select>
                )}
                <PingButton names={names} filtered={!!search.trim() || !!selectedProvider} />
              </div>
              <PingPanel />
            </div>
            {/* Server Rows (exact subscription order + section dividers) */}
            <div ref={rows.list} className="relative server-rows">
              {visibleServers.length === 0 ? (
                <div className="py-10 text-center rounded-2xl bg-[#121215] border border-zinc-800/80 text-xs text-zinc-500">
                  {t('dashboard.serversEmptySearch')}
                </div>
              ) : (
                visibleServers.map((srv, idx) => {
                  const isFavorite = favoriteNameSet.has(serverId(srv));
                  const sectionTitle = isFavorite
                    ? t('dashboard.favoritesSection')
                    : srv.section?.trim() || '';
                  const prevSrv = idx > 0 ? visibleServers[idx - 1] : null;
                  const prevSectionTitle = prevSrv
                    ? favoriteNameSet.has(serverId(prevSrv))
                      ? t('dashboard.favoritesSection')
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
                            <CountryFlag code={srv.countryCode} serverName={srv.name} size="md" />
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
                                title={t('dashboard.activeServerTitle')}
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
                            {/* Compatibility check button (isolated probe, never mutates subscription) */}
                            <button
                              type="button"
                              data-testid="compat-check-btn"
                              onClick={(e) => {
                                e.stopPropagation();
                                setCompatServer(srv);
                              }}
                              aria-label={t('compat.checkBtnAria', { name: serverLabel(srv) })}
                              title={t('compat.checkBtnTitle')}
                              className={`compat-row-btn w-8 h-8 rounded-xl border flex items-center justify-center transition-colors cursor-pointer ${
                                srv.compatibilityModeId
                                  ? 'bg-[#171d24] text-zinc-100 border-zinc-500/70 hover:bg-[#1e2630]'
                                  : 'bg-[#18181c] hover:bg-[#232329] text-zinc-400 hover:text-zinc-100 border-zinc-700/80 hover:border-zinc-500/70'
                              }`}
                            >
                              <Activity className="w-3.5 h-3.5" />
                              {srv.compatibilityModeId && <span className="compat-row-dot" aria-hidden />}
                            </button>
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
                              aria-label={t('dashboard.favoriteAria', { name: serverLabel(srv) })}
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
                                  ? t('dashboard.favoriteUnpinTitle')
                                  : t('dashboard.favoritePinTitle')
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
                    {t('dashboard.showMore', { count: filteredServers.length - visibleLimit })}
                  </button>
                </div>
              )}
            </div>
          </section>
          {compatServer && (
            <CompatibilityDialog
              server={compatServer}
              close={() => setCompatServer(null)}
              onStateUpdated={onSyncState}
            />
          )}
        </>
      )}
    </div>
  );
});
