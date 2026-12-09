import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  EyeOff,
  Globe,
  Lock,
  Pencil,
  Plus,
  Search,
  ShieldAlert,
  Star,
  Terminal,
  Trash2,
} from 'lucide-react';
import type {
  AppStateSnapshot,
  CountrySummary,
  RunningAppInfo,
  ServerNodeDto,
  TunnelRouteMode,
  TunnelRule,
} from '../types';
import {
  formatPing,
  getPingTone,
  inferCountryCodeFromName,
  ROUTE_MODE_LABELS,
  stripFlagEmojis,
} from '../utils/formatters';
import { tunnelHasGoogleAiConflict } from '../utils/googleAiConflicts';
import { CountryFlag } from './CountryFlag';
import { TunnelIcon } from './TunnelIcon';
import { TunnelModal } from './TunnelModal';

interface TunnelsViewProps {
  state: AppStateSnapshot;
  onSaveTunnel: (rule: TunnelRule) => Promise<void> | void;
  onToggleFavorite: (rule: TunnelRule) => Promise<void> | void;
  onToggleHidden: (rule: TunnelRule) => Promise<void> | void;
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

const InlineServerPicker: React.FC<InlineServerPickerProps> = ({
  value,
  servers,
  onChange,
}) => {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');

  const selectedServer = useMemo(
    () => servers.find((s) => s.name === value) ?? null,
    [servers, value]
  );

  // Preserve exact subscription order, grouped into original subscription sections
  const filteredServers = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? servers.filter(
          (s) =>
            stripFlagEmojis(s.name).toLowerCase().includes(q) ||
            s.countryNameRu.toLowerCase().includes(q) ||
            s.countryCode.toLowerCase().includes(q) ||
            (s.section ?? '').toLowerCase().includes(q)
        )
      : servers;
    return list.slice(0, 250);
  }, [servers, search]);

  const flagCode =
    selectedServer?.countryCode || inferCountryCodeFromName(value);

  return (
    <div className="relative flex-1 min-w-[230px]">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-[#0a0a0d] hover:bg-[#15151a] border border-[#2a2a32] hover:border-[#3e3e48] text-xs text-zinc-200 transition-colors cursor-pointer"
      >
        <div className="flex items-center gap-2 min-w-0">
          <CountryFlag code={flagCode} size="xs" />
          <span className="truncate font-medium">
            {value ? stripFlagEmojis(value) : 'Выбрать сервер...'}
          </span>
        </div>
        <ChevronDown className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
      </button>

      {open && (
        <>
          <div
            className="fixed inset-0 z-30"
            onClick={() => setOpen(false)}
          />
          <div className="absolute left-0 right-0 mt-1.5 z-40 rounded-xl bg-[#131317] border border-[#303038] shadow-2xl overflow-hidden">
            <div className="p-2 border-b border-[#24242a]">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  autoFocus
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Поиск сервера или страны..."
                  className="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-[#0a0a0d] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                />
              </div>
            </div>
            <div className="max-h-64 overflow-y-auto p-1.5 space-y-0.5">
              {filteredServers.length === 0 ? (
                <div className="py-4 text-center text-xs text-zinc-500">
                  Ничего не найдено
                </div>
              ) : (
                filteredServers.map((srv, idx) => {
                  const prevSection = idx > 0 ? filteredServers[idx - 1].section : null;
                  const showSection = Boolean(srv.section && srv.section !== prevSection);
                  return (
                    <React.Fragment key={srv.name}>
                      {showSection && (
                        <div className="px-2 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 border-b border-[#222228] mb-0.5">
                          {srv.section}
                        </div>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          onChange(srv.name);
                          setOpen(false);
                        }}
                        className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-left text-xs transition-colors cursor-pointer ${
                          srv.name === value
                            ? 'bg-zinc-200 text-zinc-950 font-semibold'
                            : 'text-zinc-300 hover:bg-[#1c1c22]'
                        }`}
                      >
                        <div className="flex items-center gap-2 min-w-0">
                          <CountryFlag code={srv.countryCode} size="xs" />
                          <span className="truncate">{stripFlagEmojis(srv.name)}</span>
                        </div>
                        <span
                          className={`text-[11px] shrink-0 tabular-nums ${
                            srv.name === value ? 'text-zinc-800' : 'text-zinc-500'
                          }`}
                        >
                          {formatPing(srv.pingMs)}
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

export const TunnelsView: React.FC<TunnelsViewProps> = ({
  state,
  onSaveTunnel,
  onToggleFavorite,
  onToggleHidden,
  onReorderTunnels,
  onDeleteTunnel,
  onLoadRunningApps,
  onPingTunnelTarget,
}) => {
  const [modalRule, setModalRule] = useState<TunnelRule | null | undefined>(
    undefined
  );
  const [pingingTunnelIds, setPingingTunnelIds] = useState<Record<string, boolean>>({});
  const [draggingTunnelId, setDraggingTunnelId] = useState<string | null>(null);
  const [dragTunnelOrder, setDragTunnelOrder] = useState<string[] | null>(null);
  const tunnelRowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const suppressStarClickRef = useRef<string | null>(null);

  // Visual-only ordering: hidden tunnels are excluded; favorites stay grouped at the top without mutating routing rule priority.
  const orderedTunnels = useMemo(() => {
    const byId = new Map(state.tunnels.map((t) => [t.id, t]));
    const sourceRules: TunnelRule[] = dragTunnelOrder
      ? [
          ...dragTunnelOrder
            .map((id) => byId.get(id))
            .filter((r): r is TunnelRule => Boolean(r)),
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

  const handleStarClick = (rule: TunnelRule) => {
    if (suppressStarClickRef.current === rule.id) {
      suppressStarClickRef.current = null;
      return;
    }
    void onToggleFavorite(rule);
  };

  const handleStarPointerDown = (
    e: React.PointerEvent<HTMLButtonElement>,
    rule: TunnelRule
  ) => {
    if (e.button !== 0) return;
    e.preventDefault();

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
      const hiddenIds = state.tunnels
        .filter((t) => t.isHidden)
        .map((t) => t.id);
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

  const openCreateModal = () => setModalRule(null);

  const handleRouteModeChange = (
    rule: TunnelRule,
    nextMode: TunnelRouteMode
  ) => {
    let nextTarget = rule.targetKey;
    if (nextMode === 'CountryAuto') {
      const exists = state.countries.some(
        (c) => c.countryCode.toUpperCase() === nextTarget.toUpperCase()
      );
      if (!exists) nextTarget = state.countries[0]?.countryCode ?? 'DE';
    } else if (nextMode === 'PinnedServer') {
      const exists = state.servers.some((s) => s.name === nextTarget);
      if (!exists) {
        const moscow = state.servers.find((s) => s.countryCode === 'RU');
        nextTarget = moscow?.name ?? state.servers[0]?.name ?? '';
      }
    } else {
      nextTarget = '';
    }

    void onSaveTunnel({
      ...rule,
      routeMode: nextMode,
      targetKey: nextTarget,
    });
  };

  return (
    <div className="space-y-5 pb-8">
      {/* Header */}
      <div className="flex items-center justify-between gap-4">
        <h1 className="text-lg font-bold text-zinc-100">Мои туннели</h1>

        <button
          type="button"
          onClick={openCreateModal}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer shrink-0"
        >
          <Plus className="w-4 h-4" />
          <span>Добавить туннель</span>
        </button>
      </div>

      {/* Tunnels List */}
      <div className="space-y-3.5">
        {orderedTunnels.length === 0 && (
          <div className="rounded-2xl border border-[#24242a] bg-[#121215] p-6 text-center text-xs text-zinc-400">
            Нет активных туннелей. Создайте правило кнопкой выше или верните скрытые в разделе «Настройки».
          </div>
        )}
        {orderedTunnels.map((rule) => {
          const runtime = state.tunnelStatuses[rule.id];
          const isDragging = draggingTunnelId === rule.id;
          const hasGoogleAiOverlap =
            Boolean(state.geminiCalibration?.enabled) &&
            tunnelHasGoogleAiConflict(rule);

          return (
            <div
              key={rule.id}
              data-tunnel-card={rule.id}
              ref={(el) => {
                tunnelRowRefs.current[rule.id] = el;
              }}
              className={`rounded-2xl border p-4 sm:p-5 transition-colors space-y-4 ${
                isDragging
                  ? 'bg-[#1a1917] border-amber-400/60 ring-1 ring-amber-400/40 shadow-lg relative z-10'
                  : rule.enabled
                    ? 'bg-[#121215] border-[#25252b] hover:border-[#34343c]'
                    : 'bg-[#0e0e11] border-[#1f1f24] opacity-70'
              }`}
            >
              {/* Card Header */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0 border bg-[#19191e] text-zinc-200 border-[#2d2d35]">
                    <TunnelIcon icon={rule.icon} className="w-5 h-5" />
                  </div>

                  <div className="min-w-0 space-y-1">
                    <h3 className="text-sm font-bold text-zinc-100 truncate">
                      {rule.name}
                    </h3>

                    {runtime?.warning && (
                      <div className="flex items-center gap-1.5 text-[11px] text-amber-300">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                        <span>{runtime.warning}</span>
                      </div>
                    )}
                  </div>
                </div>

                {/* Right stats & action buttons */}
                <div className="flex items-center gap-2 shrink-0">
                  {runtime && runtime.activeConnectionsCount > 0 && (
                    <span className="px-2 py-1 rounded-lg text-[11px] font-medium bg-[#1b1b20] text-zinc-200 border border-[#2f2f37] tabular-nums">
                      {runtime.activeConnectionsCount} соед.
                    </span>
                  )}

                  {rule.routeMode !== 'Direct' && rule.routeMode !== 'Block' && (
                    <button
                      type="button"
                      onClick={() => void handlePingCard(rule)}
                      disabled={Boolean(pingingTunnelIds[rule.id])}
                      title="Нажмите, чтобы измерить пинг до выбранного сервера туннеля"
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold border tabular-nums transition-colors cursor-pointer ${getPingTone(
                        runtime?.pingMs
                      )}`}
                    >
                      {pingingTunnelIds[rule.id]
                        ? '...'
                        : runtime?.pingMs
                          ? formatPing(runtime.pingMs)
                          : 'Пинг'}
                    </button>
                  )}

                  <button
                    type="button"
                    onClick={() => handleStarClick(rule)}
                    onPointerDown={(e) => handleStarPointerDown(e, rule)}
                    aria-pressed={Boolean(rule.isFavorite)}
                    title={
                      rule.isFavorite
                        ? 'Открепить туннель от верха списка (или потяните для смены порядка)'
                        : 'Закрепить туннель вверху списка (или потяните для смены порядка)'
                    }
                    className={`w-8 h-8 rounded-lg border flex items-center justify-center transition-colors select-none touch-none cursor-grab active:cursor-grabbing ${
                      rule.isFavorite
                        ? 'bg-[#221d14] text-amber-300 border-[#453924] hover:bg-[#2a2318]'
                        : 'bg-transparent border-transparent text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22]'
                    }`}
                  >
                    <Star
                      className={`w-3.5 h-3.5 ${
                        rule.isFavorite ? 'fill-amber-300' : ''
                      }`}
                    />
                  </button>

                  <button
                    type="button"
                    onClick={() => void onToggleHidden(rule)}
                    title="Скрыть туннель в архив"
                    aria-label="Скрыть"
                    className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22] transition-colors cursor-pointer"
                  >
                    <EyeOff className="w-3.5 h-3.5" />
                  </button>

                  <button
                    type="button"
                    onClick={() => setModalRule(rule)}
                    title="Редактировать процессы, домены и имя"
                    className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22] transition-colors cursor-pointer"
                  >
                    <Pencil className="w-3.5 h-3.5" />
                  </button>

                  <button
                    type="button"
                    onClick={() => void onDeleteTunnel(rule.id)}
                    title="Удалить туннель"
                    className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-red-300 hover:bg-[#23191b] transition-colors cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>

                  {/* Enable switch */}
                  <button
                    type="button"
                    role="switch"
                    aria-checked={rule.enabled}
                    onClick={() =>
                      void onSaveTunnel({ ...rule, enabled: !rule.enabled })
                    }
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                      rule.enabled
                        ? 'bg-zinc-200 border-zinc-200'
                        : 'bg-[#1b1b20] border-[#2e2e36]'
                    }`}
                  >
                    <span
                      className={`inline-block h-4 w-4 transform rounded-full shadow transition-transform ${
                        rule.enabled
                          ? 'translate-x-5.5 bg-zinc-950'
                          : 'translate-x-1 bg-zinc-400'
                      }`}
                    />
                  </button>
                </div>
              </div>

              {/* Smart Google AI conflict notice */}
              {hasGoogleAiOverlap && (
                <div
                  data-testid="tunnel-google-ai-conflict"
                  className="px-3.5 py-2.5 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2 text-xs text-amber-200/95 leading-relaxed"
                >
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                  <span>
                    Включена Умная калибровка Google AI — трафик Google перехватывается ею. Чтобы задать свой сервер для Google, выключите её в Настройках.
                  </span>
                </div>
              )}

              {/* Inline Quick Controls */}
              <div className="flex flex-wrap items-center gap-2.5 pt-2 border-t border-[#212127]">
                <div className="relative">
                  <select
                    value={rule.routeMode}
                    onChange={(e) =>
                      handleRouteModeChange(
                        rule,
                        e.target.value as TunnelRouteMode
                      )
                    }
                    className="appearance-none bg-[#0a0a0d] hover:bg-[#15151a] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none rounded-xl pl-3 pr-8 py-2 text-xs font-medium text-zinc-200 cursor-pointer"
                  >
                    {ROUTE_MODES.map((m) => (
                      <option key={m} value={m} className="bg-[#121215]">
                        {ROUTE_MODE_LABELS[m]}
                      </option>
                    ))}
                  </select>
                  <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2" />
                </div>

                {rule.routeMode === 'PinnedServer' && (
                  <InlineServerPicker
                    value={rule.targetKey}
                    servers={state.servers}
                    onChange={(srvName) =>
                      void onSaveTunnel({ ...rule, targetKey: srvName })
                    }
                  />
                )}

                {rule.routeMode === 'CountryAuto' && (
                  <div className="relative min-w-[200px]">
                    <select
                      value={rule.targetKey}
                      onChange={(e) =>
                        void onSaveTunnel({
                          ...rule,
                          targetKey: e.target.value,
                        })
                      }
                      className="w-full appearance-none bg-[#0a0a0d] hover:bg-[#15151a] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none rounded-xl pl-3 pr-8 py-2 text-xs font-medium text-zinc-200 cursor-pointer"
                    >
                      {state.countries.map((c: CountrySummary) => (
                        <option
                          key={c.countryCode}
                          value={c.countryCode}
                          className="bg-[#121215]"
                        >
                          {c.countryNameRu} ({c.countryCode})
                          {c.bestPingMs ? ` · ${Math.round(c.bestPingMs)} мс` : ''}
                        </option>
                      ))}
                    </select>
                    <ChevronDown className="w-3.5 h-3.5 text-zinc-400 pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2" />
                  </div>
                )}

                {/* Matte Platinum / Graphite Pill Toggles */}
                <button
                  type="button"
                  title="Не пускать трафик мимо VPN, даже если целевой сервер недоступен"
                  onClick={() =>
                    void onSaveTunnel({ ...rule, killSwitch: !rule.killSwitch })
                  }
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
                  title="Туннель работает постоянно, даже когда Общий VPN выключен"
                  onClick={() =>
                    void onSaveTunnel({ ...rule, alwaysOn: !rule.alwaysOn })
                  }
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition-colors cursor-pointer ${
                    rule.alwaysOn
                      ? 'bg-zinc-200 text-zinc-950 border-zinc-200'
                      : 'bg-[#16161a] text-zinc-400 border-[#27272e] hover:text-zinc-200 hover:border-[#363640]'
                  }`}
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>Всегда включён</span>
                </button>
              </div>

              {/* Matched Processes & Domains Chips */}
              {(rule.processes.length > 0 ||
                rule.domains.length > 0 ||
                rule.ipCidrs.length > 0) && (
                <div className="flex flex-wrap items-center gap-1.5">
                  {rule.processes.map((proc) => (
                    <span
                      key={`p_${proc}`}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-medium bg-[#18181d] text-zinc-300 border border-[#282830]"
                    >
                      <Terminal className="w-3 h-3 text-zinc-400" />
                      <span>{proc}</span>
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
            </div>
          );
        })}
      </div>

      {/* Add / Edit Modal */}
      {modalRule !== undefined && (
        <TunnelModal
          initialRule={modalRule}
          servers={state.servers}
          countries={state.countries}
          geminiCalibrationEnabled={Boolean(state.geminiCalibration?.enabled)}
          onLoadRunningApps={onLoadRunningApps}
          onSave={onSaveTunnel}
          onToggleHidden={onToggleHidden}
          onClose={() => setModalRule(undefined)}
        />
      )}
    </div>
  );
};
