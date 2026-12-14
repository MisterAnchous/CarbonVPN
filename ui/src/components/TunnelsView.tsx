import { serverId, serverLabel, targetLabel } from '../utils/servers';
import type { TunnelDraftState } from '../bridge';
import { menuKeys, Confirm } from './Controls';
import { SwitchThumb, PingResult, Disclosure, usePresentationState } from '../motion';
import { AnimatePresence, motion } from 'motion/react';
import { Favorite, useMovingRows } from '../rows';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  ChevronDown,
  EyeOff,
  MoreHorizontal,
  ArrowUp,
  ArrowDown,
  Globe,
  Lock,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  Terminal,
  Trash2,
  Waypoints,
} from 'lucide-react';
import type {
  AppStateSnapshot,
  CountrySummary,
  RunningAppInfo,
  ServerNodeDto,
  TunnelRouteMode,
  TunnelRule,
} from '../types';
import { matchesCountryQuery, useI18n } from '../i18n';
import {
  formatPing,
  getPingTone,
  getRouteModeLabel,
  inferCountryCodeFromName,
  stripFlagEmojis,
} from '../utils/formatters';
import { CountryFlag } from './CountryFlag';
import { TunnelIcon } from './TunnelIcon';
import { ChainDialog } from './ChainDialog';
import { PriorityEditor } from './PriorityEditor';
import { TunnelModal } from './TunnelModal';

interface TunnelsViewProps {
  state: AppStateSnapshot;
  initialDraft?: TunnelDraftState | null;
  onDraftChange?: (draft: TunnelDraftState | null) => void;
  onSaveTunnel: (rule: TunnelRule) => Promise<boolean>;
  onToggleFavorite: (rule: TunnelRule) => Promise<void> | void;
  onToggleHidden: (rule: TunnelRule) => Promise<void> | void;
  onCreateChain: (first: string, exit: string) => Promise<boolean>;
  onDeleteChain: (id: string) => Promise<boolean>;
  onApplyPriority: (ids: string[]) => Promise<boolean>;
  onReorderTunnels: (tunnelIds: string[]) => Promise<void> | void;
  onDeleteTunnel: (id: string) => Promise<void> | void;
  onLoadRunningApps: () => Promise<RunningAppInfo[]>;
  onPingTunnelTarget?: (rule: TunnelRule) => Promise<void> | void;
}

const ROUTE_MODES: TunnelRouteMode[] = [
  'PinnedServer',
  'MoscowAuto',
  'CountryAuto',
  'MainVpn',
  'Direct',
  'Block',
];

interface InlineServerPickerProps {
  value: string;
  servers: ServerNodeDto[];
  onChange: (serverName: string) => void;
}

const InlineServerPicker: React.FC<InlineServerPickerProps> = ({ value, servers, onChange }) => {
  const { t, language } = useI18n();
  const [open, setOpen] = useState(false);
  const [above, setAbove] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);

  const [search, setSearch] = useState('');

  const selectedServer = useMemo(() => servers.find((s) => serverId(s) === value) ?? null, [servers, value]);

  // Preserve exact subscription order, grouped into original subscription sections
  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? servers.filter(
          (s) =>
            stripFlagEmojis(serverLabel(s)).toLowerCase().includes(q) ||
            matchesCountryQuery(s.countryCode, s.countryNameRu, q, language) ||
            (s.section ?? '').toLowerCase().includes(q),
        )
      : servers;
    return list;
  }, [servers, search, language]);

  const flagCode = selectedServer?.countryCode || inferCountryCodeFromName(value);

  return (
    <div
      className="relative flex-1 min-w-[180px]"
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          setOpen(false);
          trigger.current?.focus();
        }
      }}
    >
      <button
        type="button"
        ref={trigger}
        aria-expanded={open}
        onClick={(e) => {
          setAbove(e.currentTarget.getBoundingClientRect().bottom > innerHeight * 0.56);
          setOpen(!open);
        }}
        className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-[#0a0a0d] hover:bg-[#15151a] border border-[#2a2a32] hover:border-[#3e3e48] text-xs text-zinc-200 transition-colors cursor-pointer"
      >
        <div className="flex items-center gap-2 min-w-0">
          <CountryFlag code={flagCode} serverName={selectedServer?.name || value} size="xs" />
          <span className="truncate font-medium">
            {value ? stripFlagEmojis(targetLabel(servers, value)) : t('tunnels.pickServer')}
          </span>
        </div>
        <ChevronDown className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-30" onClick={() => setOpen(false)} />
          <div
            style={{ bottom: above ? '110%' : undefined }}
            onKeyDown={menuKeys}
            className="menu-surface server-menu origin-top-left absolute left-0 right-0 mt-1.5 z-40 rounded-xl bg-[#131317] border border-[#303038] shadow-2xl overflow-hidden"
          >
            <div className="p-2 border-b border-[#24242a]">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  autoFocus
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder={t('tunnels.searchServerPlaceholder')}
                  className="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-[#0a0a0d] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                />
              </div>
            </div>
            <div className="max-h-64 overflow-y-auto p-1.5 space-y-0.5">
              {filteredServers.length === 0 ? (
                <div className="py-4 text-center text-xs text-zinc-500">{t('common.nothingFound')}</div>
              ) : (
                filteredServers.map((srv, idx) => {
                  const prevSection = idx > 0 ? filteredServers[idx - 1].section : null;
                  const showSection = Boolean(srv.section && srv.section !== prevSection);
                  return (
                    <React.Fragment key={serverId(srv)}>
                      {showSection && (
                        <div className="px-2 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 border-b border-[#222228] mb-0.5">
                          {srv.section}
                        </div>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          onChange(serverId(srv));
                          setOpen(false);
                        }}
                        className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-left text-xs transition-colors cursor-pointer ${
                          serverId(srv) === value
                            ? 'bg-zinc-200 text-zinc-950 font-semibold'
                            : 'text-zinc-300 hover:bg-[#1c1c22]'
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <CountryFlag code={srv.countryCode} serverName={srv.name} size="xs" />
                          <span className="truncate">{stripFlagEmojis(serverLabel(srv))}</span>
                        </div>
                        <span
                          className={`text-[11px] shrink-0 tabular-nums ${
                            serverId(srv) === value ? 'text-zinc-800' : 'text-zinc-500'
                          }`}
                        >
                          {formatPing(srv.pingMs, language)}
                        </span>
                      </button>
                    </React.Fragment>
                  );
                })
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
};

export const TunnelsView: React.FC<TunnelsViewProps> = React.memo(({
  state,
  initialDraft = null,
  onDraftChange,
  onSaveTunnel,
  onToggleFavorite,
  onToggleHidden,
  onReorderTunnels,
  onCreateChain,
  onDeleteChain,
  onApplyPriority,
  onDeleteTunnel,
  onLoadRunningApps,
  onPingTunnelTarget,
}) => {
  const { t, language, getCountryName } = useI18n();
  const [modalRule, setModalRule] = useState<TunnelRule | null | undefined>(() =>
    initialDraft ? (initialDraft.mode === 'edit' ? initialDraft.initialRule : null) : undefined,
  );
  const [activeDraft, setActiveDraft] = useState<TunnelDraftState | null>(() => initialDraft);
  const [pingingTunnelIds, setPingingTunnelIds] = useState<Record<string, boolean>>({});
  const [draggingTunnelId, setDraggingTunnelId] = useState<string | null>(null);
  const [dragTunnelOrder, setDragTunnelOrder] = useState<string[] | null>(null);
  const tunnelRowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const suppressStarClickRef = useRef<string | null>(null);

  const [chains, setChains] = useState(false);
  const [priority, setPriority] = useState(false);
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const [menu, setMenu] = useState<{ id: string; above: boolean } | null>(null);
  const [confirm, setConfirm] = useState<{ rule: TunnelRule; remove: boolean } | null>(null);
  const { enabled: animate } = usePresentationState();
  // Visual-only ordering: hidden tunnels are excluded; favorites stay grouped at the top without mutating routing rule priority.
  const orderedTunnels = useMemo(() => {
    const byId = new Map(state.tunnels.map((t) => [t.id, t]));
    const sourceRules: TunnelRule[] = dragTunnelOrder
      ? [
          ...dragTunnelOrder.map((id) => byId.get(id)).filter((r): r is TunnelRule => Boolean(r)),
          ...state.tunnels.filter((t) => !dragTunnelOrder.includes(t.id)),
        ]
      : state.tunnels;

    const favorites: TunnelRule[] = [];
    const regular: TunnelRule[] = [];
    for (const rule of sourceRules) {
      if (rule.isHidden) continue;
      if (rule.isFavorite) {
        favorites.push(rule);
      } else {
        regular.push(rule);
      }
    }
    return [...favorites, ...regular];
  }, [state.tunnels, dragTunnelOrder]);

  const filtered = orderedTunnels.filter((t) =>
    [t.name, ...t.processes, ...(t.processPaths ?? []), ...t.domains, ...t.ipCidrs, targetLabel(state.servers, t.targetKey)]
      .join(' ')
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  const rows = useMovingRows(
    filtered.map((t) => t.id),
    draggingTunnelId,
    query,
  );
  const move = (rule: TunnelRule, step: number) => {
    const ids = orderedTunnels.map((t) => t.id),
      i = ids.indexOf(rule.id),
      other = filtered[filtered.indexOf(rule) + step];
    if (other && !!other.isFavorite === !!rule.isFavorite) {
      const j = ids.indexOf(other.id);
      ids.splice(j, 0, ...ids.splice(i, 1));
      void onReorderTunnels([...ids, ...state.tunnels.filter((t) => t.isHidden).map((t) => t.id)]);
    }
  };
  const saveQuick = async (rule: TunnelRule) => {
    if (await onSaveTunnel(rule)) setConfirmed({ id: rule.id });
  };

  const handleStarClick = (rule: TunnelRule) => {
    if (suppressStarClickRef.current === rule.id) {
      suppressStarClickRef.current = null;
      return;
    }
    void onToggleFavorite(rule);
  };

  const handleStarPointerDown = (e: React.PointerEvent<HTMLButtonElement>, rule: TunnelRule) => {
    if (e.button !== 0) return;
    e.preventDefault();

    rows.start(e);
    const startY = e.clientY;
    let isDragging = false;
    const isFavGroup = Boolean(rule.isFavorite);
    let currentGroupIds = orderedTunnels
      .filter((t) => Boolean(t.isFavorite) === isFavGroup)
      .map((t) => t.id);

    const buildFullOrder = (groupIds: string[]) => {
      const otherVisibleIds = orderedTunnels
        .filter((t) => Boolean(t.isFavorite) !== isFavGroup)
        .map((t) => t.id);
      const hiddenIds = state.tunnels.filter((t) => t.isHidden).map((t) => t.id);
      return isFavGroup
        ? [...groupIds, ...otherVisibleIds, ...hiddenIds]
        : [...otherVisibleIds, ...groupIds, ...hiddenIds];
    };

    const onMove = (ev: PointerEvent) => {
      if (!isDragging && Math.abs(ev.clientY - startY) < 4) return;
      if (!isDragging) {
        isDragging = true;
        setDraggingTunnelId(rule.id);
        setDragTunnelOrder(buildFullOrder(currentGroupIds));
      }

      rows.follow(ev.clientY);
      const fromIdx = currentGroupIds.indexOf(rule.id);
      if (fromIdx === -1) return;

      let targetId: string | null = null;
      for (let i = 0; i < currentGroupIds.length; i++) {
        const id = currentGroupIds[i];
        if (id === rule.id) continue;
        const el = tunnelRowRefs.current[id];
        if (!el) continue;
        const rect = el.getBoundingClientRect();
        const mid = rect.top + rect.height / 2;
        if (i < fromIdx && ev.clientY < mid) {
          targetId = id;
          break;
        }
        if (i > fromIdx && ev.clientY > mid) {
          targetId = id;
        }
      }

      if (targetId) {
        const toIdx = currentGroupIds.indexOf(targetId);
        if (toIdx !== -1 && toIdx !== fromIdx) {
          const nextGroup = [...currentGroupIds];
          const [moved] = nextGroup.splice(fromIdx, 1);
          nextGroup.splice(toIdx, 0, moved);
          currentGroupIds = nextGroup;
          setDragTunnelOrder(buildFullOrder(nextGroup));
        }
      }
    };

    const onUp = () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
      window.removeEventListener('pointercancel', onUp);
      if (isDragging) {
        suppressStarClickRef.current = rule.id;
        window.setTimeout(() => {
          if (suppressStarClickRef.current === rule.id) {
            suppressStarClickRef.current = null;
          }
        }, 120);
        const finalOrder = buildFullOrder(currentGroupIds);
        setDraggingTunnelId(null);
        setDragTunnelOrder(null);
        void onReorderTunnels(finalOrder);
      }
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    window.addEventListener('pointercancel', onUp);
  };

  const handlePingCard = async (rule: TunnelRule) => {
    if (!onPingTunnelTarget || pingingTunnelIds[rule.id]) return;
    setPingingTunnelIds((prev) => ({ ...prev, [rule.id]: true }));
    try {
      await onPingTunnelTarget(rule);
    } finally {
      setPingingTunnelIds((prev) => {
        const next = { ...prev };
        delete next[rule.id];
        return next;
      });
    }
  };

  const [confirmed, setConfirmed] = useState<{ id?: string } | null>(null);
  useEffect(() => {
    if (!confirmed) return;
    const timeout = setTimeout(() => setConfirmed(null), 1050);
    return () => clearTimeout(timeout);
  }, [confirmed]);

  const openCreateModal = () => {
    setActiveDraft(null);
    setModalRule(null);
  };

  const handleRouteModeChange = (rule: TunnelRule, nextMode: TunnelRouteMode) => {
    let nextTarget = rule.targetKey;
    if (nextMode === 'CountryAuto') {
      const exists = state.countries.some(
        (c) => c.countryCode.toUpperCase() === nextTarget.toUpperCase(),
      );
      if (!exists) nextTarget = state.countries[0]?.countryCode ?? 'DE';
    } else if (nextMode === 'PinnedServer') {
      const exists = state.servers.some((s) => serverId(s) === nextTarget);
      if (!exists) {
        const moscow = state.servers.find((s) => s.countryCode === 'RU');
        nextTarget = moscow ? serverId(moscow) : state.servers.length ? serverId(state.servers[0]) : '';
      }
    } else {
      nextTarget = '';
    }

    void saveQuick({
      ...rule,
      routeMode: nextMode,
      targetKey: nextTarget,
    });
  };

  return (
    <div className="space-y-5 pb-8">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="mr-auto text-lg font-bold text-zinc-100">{t('tunnels.title')}</h1>

        <button type="button" className="soft" data-chain-toggle="" onClick={() => setChains(true)}>
          <Waypoints size={15} />{t('chain.title')}
        </button>
        <button type="button" className="soft" data-priority-toggle="" aria-expanded={priority}
          onClick={() => setPriority(!priority)}>{t('route.priority')}</button>
        <button type="button" onClick={openCreateModal} className="primary">
          {confirmed && !confirmed.id ? (
            <Check className="draw-check w-4 h-4" />
          ) : (
            <Plus className="w-4 h-4" />
          )}
          <span>{t('tunnels.addTunnel')}</span>
        </button>
      </div>

      {chains && <ChainDialog state={state} create={onCreateChain} remove={onDeleteChain} close={() => setChains(false)} />}
      {priority && <PriorityEditor state={state} apply={onApplyPriority} close={() => setPriority(false)}
        key={JSON.stringify([state.tunnelPriority, state.tunnels])} />}
      <div hidden={priority}>
      <div className="field w-full mb-3.5">
        <Search size={16} />
        <input
          aria-label={t('tunnels.searchAria')}
          placeholder={t('tunnels.searchPlaceholder')}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Escape') setQuery('');
          }}
        />
      </div>
      {query && filtered.length === 0 && <p className="muted">{t('tunnels.emptySearch')}</p>}
      {confirm && (
        <Confirm
          title={confirm.remove ? t('tunnels.confirmDeleteTitle') : t('tunnels.confirmArchiveTitle')}
          body={
            confirm.remove
              ? t('tunnels.confirmDeleteBody', { name: confirm.rule.name })
              : t('tunnels.confirmArchiveBody', { name: confirm.rule.name })
          }
          action={confirm.remove ? t('common.delete') : t('tunnels.archiveAction')}
          accept={() => {
            if (confirm.remove) void onDeleteTunnel(confirm.rule.id);
            else void onToggleHidden(confirm.rule);
          }}
          close={() => setConfirm(null)}
        />
      )}

      <div ref={rows.list} className="relative space-y-3.5">
        {orderedTunnels.length === 0 && (
          <div className="rounded-2xl border border-[#24242a] bg-[#121215] p-6 text-center text-xs text-zinc-400">
            {t('tunnels.emptyList')}
          </div>
        )}
        <AnimatePresence initial={false}>
          {filtered.map((rule, index) => {
            const show = expanded === rule.id;
            const targets = [...rule.processes, ...(rule.processPaths ?? []), ...rule.domains, ...rule.ipCidrs];
            const group = index === 0 || !!filtered[index - 1].isFavorite !== !!rule.isFavorite;

            const runtime = state.tunnelStatuses[rule.id];
            const needsServer =
              rule.enabled && rule.routeMode === 'MoscowAuto' && !state.hasMoscowServers;
            const isDragging = draggingTunnelId === rule.id;
            const hasGoogleAiOverlap =
              state.geminiConflicts?.includes(rule.id);

            return (
              <motion.div
                exit={{
                  opacity: 0,
                  height: 0,
                  transition: { duration: animate && !query.trim() ? 0.18 : 0 },
                }}
                key={rule.id}
                data-slot={rule.id}
                data-moving={isDragging}
                ref={(el) => {
                  tunnelRowRefs.current[rule.id] = el;
                }}
              >
                <div
                  data-tunnel-card={rule.id}
                  data-saved={confirmed?.id === rule.id || undefined}
                  data-light={isDragging || undefined}
                  className={'tunnel-card ' + (rule.enabled ? '' : 'inactive')}
                >
                  {group && (
                    <div className="group-name">
                      {rule.isFavorite ? t('tunnels.groupFavorites') : t('tunnels.groupRules')}
                    </div>
                  )}
                  {/* Card Header */}
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-1 items-center gap-3 min-w-0">
                      <TunnelIcon icon={rule.icon} framed />
                      <div className="min-w-0 space-y-1">
                        <h3 className="text-sm font-bold text-zinc-100 truncate">{rule.name}</h3>

                        <p className="truncate muted" title={targets.join(', ')}>
                          {targets.slice(0, 2).join(' · ')}
                          {targets.length > 2 ? t('tunnels.moreTargets', { count: targets.length - 2 }) : ''}
                        </p>
                        {runtime?.warning && !needsServer && (
                          <div className="flex items-center gap-1.5 text-[11px] text-amber-300">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>{runtime.warning}</span>
                          </div>
                        )}
                      </div>
                    </div>

                    {/* Right stats & action buttons */}
                    <div className="flex items-center gap-2 shrink-0">
                      {state.coreRunning && runtime && runtime.activeConnectionsCount > 0 && (
                        <span className="px-2 py-1 rounded-lg text-[11px] font-medium bg-[#1b1b20] text-zinc-200 border border-[#2f2f37] tabular-nums">
                          {t('tunnels.connectionsShort', { count: runtime.activeConnectionsCount })}
                        </span>
                      )}

                      {!needsServer && rule.routeMode !== 'Direct' && rule.routeMode !== 'Block' && (
                        <button
                          type="button"
                          onClick={() => void handlePingCard(rule)}
                          disabled={Boolean(pingingTunnelIds[rule.id])}
                          title={t('ping.measureTunnelTitle')}
                          className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold border tabular-nums transition-colors cursor-pointer ${getPingTone(
                            runtime?.pingMs,
                          )}`}
                        >
                          <PingResult>
                            {pingingTunnelIds[rule.id]
                              ? '...'
                              : runtime?.pingMs
                                ? formatPing(runtime.pingMs, language)
                                : t('common.ping')}
                          </PingResult>
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => handleStarClick(rule)}
                        onPointerDown={(e) => handleStarPointerDown(e, rule)}
                        aria-pressed={Boolean(rule.isFavorite)}
                        aria-label={t('dashboard.favoriteAria', { name: rule.name })}
                        onKeyDown={(e) => {
                          if (e.altKey && ['ArrowUp', 'ArrowDown'].includes(e.key)) {
                            e.preventDefault();
                            move(rule, e.key === 'ArrowUp' ? -1 : 1);
                          }
                        }}
                        title={
                          rule.isFavorite
                            ? t('tunnels.favoriteUnpinTitle')
                            : t('tunnels.favoritePinTitle')
                        }
                        className={`w-8 h-8 rounded-lg border flex items-center justify-center transition-colors select-none touch-none cursor-grab active:cursor-grabbing ${
                          rule.isFavorite
                            ? 'bg-[#221d14] text-amber-300 border-[#453924] hover:bg-[#2a2318]'
                            : 'bg-transparent border-transparent text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22]'
                        }`}
                      >
                        <Favorite active={Boolean(rule.isFavorite)} />
                      </button>

                      <div
                        className="relative"
                        onKeyDown={(e) => {
                          if (e.key === 'Escape') {
                            setMenu(null);
                            e.currentTarget.querySelector('button')?.focus();
                          }
                        }}
                      >
                        <button
                          className="icon-btn"
                          aria-label={t('tunnels.actionsAria', { name: rule.name })}
                          aria-expanded={menu?.id === rule.id}
                          onClick={(e) =>
                            setMenu({
                              id: rule.id,
                              above: e.currentTarget.getBoundingClientRect().bottom > innerHeight - 245,
                            })
                          }
                        >
                          <MoreHorizontal size={19} />
                        </button>
                        {menu?.id === rule.id && (
                          <>
                            <div className="fixed inset-0 z-30" onClick={() => setMenu(null)} />
                            <div
                              onKeyDown={menuKeys}
                              className="menu-surface tunnel-actions"
                              style={menu.above ? { bottom: '100%' } : { top: '100%' }}
                              onClick={(e) => {
                                e.currentTarget.parentElement?.querySelector('button')?.focus();
                                setMenu(null);
                              }}
                            >
                              <button autoFocus onClick={() => {
                                setActiveDraft(null);
                                setModalRule(rule);
                              }}>
                                <Pencil />
                                {t('tunnels.actionEdit')}
                              </button>
                              <button onClick={() => move(rule, -1)} disabled={!index || group}>
                                <ArrowUp />
                                {t('tunnels.actionMoveUp')}
                              </button>
                              <button
                                onClick={() => move(rule, 1)}
                                disabled={
                                  !filtered[index + 1] ||
                                  !!filtered[index + 1].isFavorite !== !!rule.isFavorite
                                }
                              >
                                <ArrowDown />
                                {t('tunnels.actionMoveDown')}
                              </button>
                              <button onClick={() => setConfirm({ rule, remove: false })}>
                                <EyeOff />
                                {t('tunnels.actionArchive')}
                              </button>
                              <button
                                className="danger"
                                onClick={() => setConfirm({ rule, remove: true })}
                              >
                                <Trash2 />
                                {t('common.delete')}
                              </button>
                            </div>
                          </>
                        )}
                      </div>
                      {/* Enable switch */}
                      <button
                        type="button"
                        role="switch"
                        aria-label={rule.name}
                        aria-checked={rule.enabled}
                        onClick={() => void saveQuick({ ...rule, enabled: !rule.enabled })}
                        className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                          rule.enabled ? 'bg-zinc-200 border-zinc-200' : 'bg-[#1b1b20] border-[#2e2e36]'
                        }`}
                      >
                        <SwitchThumb checked={rule.enabled} muted />
                      </button>
                    </div>
                  </div>

                  {/* Smart Google Gemini conflict notice */}
                  {hasGoogleAiOverlap && (
                    <div
                      data-testid="tunnel-google-ai-conflict"
                      className="px-3.5 py-2.5 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2 text-xs text-amber-200/95 leading-relaxed"
                    >
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                      <span>{t('tunnels.googleAiConflict')}</span>
                    </div>
                  )}

                  <div className="effective">
                    <span className="truncate" title={targetLabel(state.servers, runtime?.effectiveTarget)}>
                      {!rule.enabled
                        ? t('tunnels.statusDisabled')
                        : !state.coreRunning
                          ? t('tunnels.statusCoreStopped')
                          : rule.routeMode === 'Direct'
                            ? t('common.direct')
                            : stripFlagEmojis(targetLabel(state.servers, runtime?.effectiveTarget)).replace(/^⭐\s*/, '') ||
                              getRouteModeLabel(rule.routeMode, language)}
                    </span>
                    {rule.alwaysOn && rule.enabled && (
                      <small>
                        <Lock size={12} /> {t('tunnels.alwaysOnBadge')}
                      </small>
                    )}
                    {rule.killSwitch && (
                      <small>
                        <ShieldAlert size={13} /> Kill-Switch
                      </small>
                    )}
                    <button
                      className="icon-btn"
                      aria-label={t('tunnels.detailsAria')}
                      aria-expanded={show}
                      onClick={() => setExpanded(show ? null : rule.id)}
                    >
                      <ChevronDown size={17} className={show ? 'rotate-180' : ''} />
                    </button>
                  </div>
                  {needsServer && (
                    <p className="text-xs muted">
                      {state.coreRunning && runtime?.isBlockedKillSwitch
                        ? t('tunnels.noMoscowBlockedPrefix')
                        : ''}
                      {t('tunnels.noMoscowHint')}
                    </p>
                  )}
                  <div className="quick-route">
                    <div className="relative">
                      <select
                        aria-label={t('tunnels.routeSelectAria', { name: rule.name })}
                        value={rule.routeMode}
                        onChange={(e) => handleRouteModeChange(rule, e.target.value as TunnelRouteMode)}
                        className="appearance-none bg-[#0a0a0d] hover:bg-[#15151a] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none rounded-xl pl-3 pr-8 py-2 text-xs font-medium text-zinc-200 cursor-pointer"
                      >
                        {ROUTE_MODES.filter(
                          (m) => m !== 'MoscowAuto' || state.hasMoscowServers || rule.routeMode === m,
                        ).map((m) => (
                          <option key={m} value={m} className="bg-[#121215]">
                            {getRouteModeLabel(m, language)}
                          </option>
                        ))}
                      </select>
                      <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2" />
                    </div>

                    {rule.routeMode === 'PinnedServer' && (
                      <InlineServerPicker
                        value={rule.targetKey}
                        servers={state.servers}
                        onChange={(srvName) => void saveQuick({ ...rule, targetKey: srvName })}
                      />
                    )}

                    {rule.routeMode === 'CountryAuto' && (
                      <div className="relative min-w-[200px]">
                        <select
                          aria-label={t('tunnels.countrySelectAria', { name: rule.name })}
                          value={rule.targetKey}
                          onChange={(e) =>
                            void saveQuick({
                              ...rule,
                              targetKey: e.target.value,
                            })
                          }
                          className="w-full appearance-none bg-[#0a0a0d] hover:bg-[#15151a] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none rounded-xl pl-3 pr-8 py-2 text-xs font-medium text-zinc-200 cursor-pointer"
                        >
                          {state.countries.map((c: CountrySummary) => (
                            <option key={c.countryCode} value={c.countryCode} className="bg-[#121215]">
                              {getCountryName(c.countryCode, c.countryNameRu)} ({c.countryCode})
                              {c.bestPingMs ? ` · ${formatPing(c.bestPingMs, language)}` : ''}
                            </option>
                          ))}
                        </select>
                        <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2" />
                      </div>
                    )}
                  </div>
                  <Disclosure open={show}>
                    <div className="flex flex-wrap gap-2 pt-3 pb-2">
                      {/* Matte Platinum / Graphite Pill Toggles */}
                      <button
                        type="button"
                        disabled={rule.routeMode === 'PinnedServer' && rule.targetKey.includes('-chain-')}
                        title={t('tunnels.killSwitchTitle')}
                        onClick={() => void saveQuick({ ...rule, killSwitch: !rule.killSwitch })}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition-colors cursor-pointer ${
                          rule.killSwitch
                            ? 'bg-zinc-200 text-zinc-950 border-zinc-200'
                            : 'bg-[#16161a] text-zinc-400 border-[#27272e] hover:text-zinc-200 hover:border-[#363640]'
                        }`}
                      >
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>Kill-Switch</span>
                      </button>

                      <button
                        type="button"
                        disabled={rule.routeMode === 'PinnedServer' && rule.targetKey.includes('-chain-')}
                        title={t('tunnels.alwaysOnTitle')}
                        onClick={() => void saveQuick({ ...rule, alwaysOn: !rule.alwaysOn })}
                        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition-colors cursor-pointer ${
                          rule.alwaysOn
                            ? 'bg-zinc-200 text-zinc-950 border-zinc-200'
                            : 'bg-[#16161a] text-zinc-400 border-[#27272e] hover:text-zinc-200 hover:border-[#363640]'
                        }`}
                      >
                        <Lock className="w-3.5 h-3.5" />
                        <span>{t('tunnels.alwaysOnBadge')}</span>
                      </button>
                    </div>

                    {/* Matched Processes & Domains Chips */}
                    {(rule.processes.length > 0 || !!rule.processPaths?.length ||
                      rule.domains.length > 0 ||
                      rule.ipCidrs.length > 0) && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        {[...rule.processes, ...(rule.processPaths ?? [])].map((proc) => (
                          <span
                            key={`p_${proc}`}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-[#18181d] text-zinc-300 border border-[#282830]"
                          >
                            <Terminal className="w-3 h-3 text-zinc-400" />
                            <span className="break-all">{proc}</span>
                          </span>
                        ))}
                        {rule.domains.map((dom) => (
                          <span
                            key={`d_${dom}`}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-[#18181d] text-zinc-300 border border-[#282830]"
                          >
                            <Globe className="w-3 h-3 text-zinc-400" />
                            <span>{dom}</span>
                          </span>
                        ))}
                        {rule.ipCidrs.map((cidr) => (
                          <span
                            key={`c_${cidr}`}
                            className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-mono bg-[#18181d] text-zinc-400 border border-[#282830]"
                          >
                            {cidr}
                          </span>
                        ))}
                      </div>
                    )}
                  </Disclosure>
                </div>
              </motion.div>
            );
          })}
        </AnimatePresence>
      </div>

      </div>
      {/* Add / Edit Modal */}
      <AnimatePresence>
        {modalRule !== undefined && (
          <TunnelModal
            key={modalRule?.id ?? 'new'}
            state={state}
            initialRule={modalRule}
            initialDraft={activeDraft}
            onDraftChange={onDraftChange}
            hasMoscowServers={state.hasMoscowServers}
            servers={state.servers}
            countries={state.countries}
            onLoadRunningApps={onLoadRunningApps}
            onSave={async (rule) => {
              const success = await onSaveTunnel(rule);
              if (success) {
                setConfirmed({ id: rule.id });
                setQuery('');
                setActiveDraft(null);
                onDraftChange?.(null);
              }
              return success;
            }}
            onClose={() => {
              setActiveDraft(null);
              onDraftChange?.(null);
              setModalRule(undefined);
            }}
          />
        )}
      </AnimatePresence>
    </div>
  );
});
