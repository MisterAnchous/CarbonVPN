import { serverId, serverLabel, targetLabel } from '../utils/servers';
import { RefreshGlyph } from '../motion';
import { Dialog } from './Controls';
import { createPortal } from 'react-dom';
import { motion, useIsPresent } from 'motion/react';
import { SaveLabel, usePresentationState } from '../motion';
import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  AppWindow,
  Check,
  Globe,
  Lock,
  Plus,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import type {
  CountrySummary,
  RunningAppInfo,
  ServerNodeDto,
  TunnelRouteMode,
  TunnelRule,
} from '../types';
import { cleanDomainInput, formatPing, ROUTE_MODE_LABELS, stripFlagEmojis } from '../utils/formatters';
import { hasGoogleAiConflict } from '../utils/googleAiConflicts';
import { CountryFlag } from './CountryFlag';
import { TUNNEL_ICON_OPTIONS, TunnelIcon } from './TunnelIcon';

interface TunnelModalProps {
  initialRule: TunnelRule | null;
  hasMoscowServers: boolean;
  servers: ServerNodeDto[];
  countries: CountrySummary[];
  geminiCalibrationEnabled?: boolean;
  onLoadRunningApps: () => Promise<RunningAppInfo[]>;
  onSave: (rule: TunnelRule) => Promise<boolean>;
  onClose: () => void;
}

const ROUTE_MODES: TunnelRouteMode[] = [
  'PinnedServer',
  'MoscowAuto',
  'CountryAuto',
  'MainVpn',
  'Direct',
  'Block',
];

export const TunnelModal: React.FC<TunnelModalProps> = ({
  initialRule,
  hasMoscowServers,
  servers,
  countries,
  geminiCalibrationEnabled = false,
  onLoadRunningApps,
  onSave,
  onClose,
}) => {
  const isEditing = Boolean(initialRule?.id);

  const [name, setName] = useState(initialRule?.name ?? '');
  const [icon, setIcon] = useState(initialRule?.icon ?? 'gamepad');
  const [enabled, setEnabled] = useState(initialRule?.enabled ?? true);
  const [alwaysOn, setAlwaysOn] = useState(initialRule?.alwaysOn ?? true);
  const [killSwitch, setKillSwitch] = useState(initialRule?.killSwitch ?? false);
  const [routeMode, setRouteMode] = useState<TunnelRouteMode>(
    initialRule?.routeMode ?? (hasMoscowServers ? 'MoscowAuto' : 'MainVpn'),
  );
  const [targetKey, setTargetKey] = useState(initialRule?.targetKey ?? '');
  const [processes, setProcesses] = useState<string[]>(initialRule?.processes ?? []);
  const [domains, setDomains] = useState<string[]>(initialRule?.domains ?? []);

  const [serverSearch, setServerSearch] = useState('');
  const [targetTab, setTargetTab] = useState<'apps' | 'domains'>('apps');

  const [runningApps, setRunningApps] = useState<RunningAppInfo[]>([]);
  const [isLoadingApps, setIsLoadingApps] = useState(false);
  const [appSearch, setAppSearch] = useState('');
  const [manualExe, setManualExe] = useState('');
  const [invalidDomain, setInvalidDomain] = useState(false);
  const [domainInput, setDomainInput] = useState('');
  const { enabled: animate } = usePresentationState();
  const present = useIsPresent();
  const [isSaving, setIsSaving] = useState(false);

  const hasGoogleAiOverlap = useMemo(
    () => Boolean(geminiCalibrationEnabled) && hasGoogleAiConflict(processes, domains),
    [geminiCalibrationEnabled, processes, domains],
  );

  const refreshApps = async () => {
    setIsLoadingApps(true);
    try {
      const list = await onLoadRunningApps();
      setRunningApps(list);
    } finally {
      setIsLoadingApps(false);
    }
  };

  useEffect(() => {
    void refreshApps();
  }, []);

  const [leaving, setLeaving] = useState(false);
  const changes = JSON.stringify({
    name,
    icon,
    routeMode,
    targetKey,
    enabled,
    alwaysOn,
    killSwitch,
    processes,
    domains,
    domainInput,
    manualExe,
  });
  const original = React.useRef(changes);
  const panel = React.useRef<HTMLDialogElement>(null);
  const form = React.useRef<HTMLFormElement>(null);
  useEffect(() => {
    const dialog = panel.current!;
    dialog.showModal();
    return () => dialog.close();
  }, []);
  const requestClose = () => {
    if (isSaving) return;
    if (original.current !== changes) setLeaving(true);
    else onClose();
  };
  const route =
    routeMode === 'CountryAuto'
      ? countries.find((c) => c.countryCode === targetKey)?.countryNameRu
      : routeMode === 'PinnedServer'
        ? stripFlagEmojis(targetLabel(servers, targetKey))
        : 'Москва · авто';
  const description = !enabled
    ? 'Правило выключено.'
    : routeMode === 'MainVpn'
      ? 'Приложения и сайты будут следовать основному маршруту.'
      : routeMode === 'Direct'
        ? 'Соединения пойдут напрямую, мимо VPN.'
        : (routeMode === 'Block'
            ? 'Соединения будут заблокированы.'
            : routeMode === 'MoscowAuto'
              ? hasMoscowServers
                ? 'Сервер в Москве выбирается автоматически.'
                : 'Нет серверов Москвы. Выберите другой маршрут, иначе правило заблокирует трафик.'
              : 'Выбранный маршрут — ' + (route || 'сервер') + '.') +
          (alwaysOn
            ? ' Правило действует и в режиме «Только туннели».'
            : ' Без основного VPN трафик пойдёт напрямую.') +
          (killSwitch && routeMode !== 'Block' ? ' При недоступной цели трафик блокируется.' : '');

  useEffect(() => {
    if (routeMode === 'CountryAuto') {
      const exists = countries.some((c) => c.countryCode.toUpperCase() === targetKey.toUpperCase());
      if (!exists && !targetKey) {
        setTargetKey(countries[0]?.countryCode ?? 'DE');
      }
    } else if (routeMode === 'PinnedServer') {
      const exists = servers.some((s) => serverId(s) === targetKey);
      if (!exists && !targetKey && servers.length > 0) {
        setTargetKey(serverId(servers[0]));
      }
    }
  }, [routeMode, countries, servers, targetKey]);

  // Preserve exact subscription order
  const orderedServers = useMemo(() => {
    const q = serverSearch.trim().toLowerCase();
    const filtered = q
      ? servers.filter(
          (s) =>
            stripFlagEmojis(serverLabel(s)).toLowerCase().includes(q) ||
            s.countryNameRu.toLowerCase().includes(q) ||
            s.countryCode.toLowerCase().includes(q) ||
            (s.section ?? '').toLowerCase().includes(q),
        )
      : servers;
    return filtered;
  }, [servers, serverSearch]);

  const filteredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    if (!q) return runningApps;
    return runningApps.filter(
      (a) => a.processName.toLowerCase().includes(q) || a.displayTitle.toLowerCase().includes(q),
    );
  }, [runningApps, appSearch]);

  const toggleProcess = (proc: string) => {
    const normalized = proc.trim();
    if (!normalized) return;
    setProcesses((prev) => {
      const exists = prev.some((p) => p.toLowerCase() === normalized.toLowerCase());
      if (exists) {
        return prev.filter((p) => p.toLowerCase() !== normalized.toLowerCase());
      }
      return [...prev, normalized];
    });
  };

  const addManualExe = () => {
    let val = manualExe.trim();
    if (!val) return;
    if (!val.toLowerCase().endsWith('.exe')) {
      val = `${val}.exe`;
    }
    if (!processes.some((p) => p.toLowerCase() === val.toLowerCase())) {
      setProcesses((prev) => [...prev, val]);
    }
    setManualExe('');
  };

  const addDomain = (rawInput?: string) => {
    const cleaned = cleanDomainInput(rawInput ?? domainInput);
    if (!cleaned || !cleaned.includes('.')) {
      setInvalidDomain(true);
      return;
    }
    setInvalidDomain(false);
    if (!domains.some((d) => d.toLowerCase() === cleaned)) {
      setDomains((prev) => [...prev, cleaned]);
    }
    setDomainInput('');
  };

  const handleDomainPaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData('text');
    if (pasted && (pasted.includes('://') || pasted.includes('/'))) {
      e.preventDefault();
      const cleaned = cleanDomainInput(pasted);
      setInvalidDomain(false);
      setDomainInput(cleaned);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) return;

    // Save text typed just before clicking the footer or leaving the drawer.
    let exe = manualExe.trim();
    if (exe && !exe.toLowerCase().endsWith('.exe')) exe += '.exe';
    const site = cleanDomainInput(domainInput);
    if (domainInput.trim() && !site.includes('.')) {
      setTargetTab('domains');
      setInvalidDomain(true);
      return;
    }
    const include = (entries: string[], value: string) =>
      value && !entries.some((x) => x.toLowerCase() === value.toLowerCase())
        ? [...entries, value]
        : entries;
    setIsSaving(true);
    try {
      const id =
        initialRule?.id || `custom_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

      const rule: TunnelRule = {
        id,
        name: trimmedName,
        icon,
        enabled,
        alwaysOn,
        killSwitch,
        routeMode,
        targetKey: routeMode === 'PinnedServer' || routeMode === 'CountryAuto' ? targetKey : '',
        processes: include(processes, exe),
        domains: include(domains, site),
        ipCidrs: initialRule?.ipCidrs ?? [],
        isBuiltInPreset: initialRule?.isBuiltInPreset ?? false,
        isFavorite: initialRule?.isFavorite ?? false,
        isHidden: initialRule?.isHidden ?? false,
      };
      if (await onSave(rule)) onClose();
    } finally {
      setIsSaving(false);
    }
  };

  return createPortal(
    <dialog
      aria-label={isEditing ? 'Изменить туннель' : 'Новый туннель'}
      ref={panel}
      className="drawer-shell"
      onCancel={(e) => {
        e.preventDefault();
        requestClose();
      }}
    >
      <motion.div
        inert={!present}
        initial={animate && { opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        transition={{ duration: animate ? 0.16 : 0 }}
        className="fixed inset-0 z-50 flex items-stretch justify-end bg-black/65 backdrop-blur-sm"
        onClick={(e) => {
          if (e.target === e.currentTarget) requestClose();
        }}
      >
        <motion.div
          initial={animate && { x: 65 }}
          animate={{ x: 0 }}
          exit={{ x: 65, transition: { duration: animate ? 0.14 : 0 } }}
          transition={animate ? { type: 'spring', stiffness: 500, damping: 38 } : { duration: 0 }}
          className="drawer"
        >
          {/* Header */}
          <div className="px-6 py-4 border-b border-[#232329] flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-[#2d2d36] flex items-center justify-center text-zinc-200">
                <TunnelIcon icon={icon} className="w-4 h-4" />
              </div>
              <div>
                <h3 className="text-base font-bold text-zinc-100">
                  {isEditing ? `Редактировать: ${initialRule?.name}` : 'Новый туннель'}
                </h3>
                <p className="text-xs text-zinc-400">Укажите маршрут и выберите приложения или сайты</p>
              </div>
            </div>
            <button
              type="button"
              aria-label="Закрыть"
              onClick={requestClose}
              className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22] transition-colors cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Form Body */}
          <form
            ref={form}
            id="tunnel-edit"
            onSubmit={handleSubmit}
            className="flex-1 overflow-y-auto p-6 space-y-5"
          >
            {hasGoogleAiOverlap && (
              <div
                data-testid="tunnel-modal-google-ai-conflict"
                className="p-3.5 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2.5 text-xs text-amber-200/95 leading-relaxed"
              >
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>
                  Для доменов Google AI действует отдельный маршрут. Изменить его можно в разделе
                  «Настройки → Маршруты».
                </span>
              </div>
            )}

            {/* Name & Icon */}
            <div className="grid gap-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">Название туннеля</label>
                <input
                  type="text"
                  required
                  aria-label="Название туннеля"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Например: Discord, YouTube или Моя игра"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#0a0a0d] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none text-sm text-zinc-100 placeholder:text-zinc-500"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">Иконка</label>
                <div className="grid grid-cols-12 gap-1 p-1.5 rounded-xl bg-[#0a0a0d] border border-[#2a2a32]">
                  {TUNNEL_ICON_OPTIONS.map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      title={opt.label}
                      onClick={() => setIcon(opt.key)}
                      className={`h-8 rounded-lg flex items-center justify-center transition-colors cursor-pointer ${
                        icon === opt.key
                          ? 'bg-zinc-200 text-zinc-950 border border-zinc-200'
                          : 'text-zinc-400 hover:text-zinc-200 hover:bg-[#18181d]'
                      }`}
                    >
                      <TunnelIcon icon={opt.key} className="w-4 h-4" />
                    </button>
                  ))}
                </div>
              </div>
            </div>

            {/* Route Mode & Target */}
            <div className="p-4 rounded-xl bg-[#0c0c0f] border border-[#24242a] space-y-3">
              <div className="grid grid-cols-1 gap-3">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Как направлять трафик?
                  </label>
                  <select
                    value={routeMode}
                    onChange={(e) => {
                      setTargetKey('');
                      setRouteMode(e.target.value as TunnelRouteMode);
                    }}
                    className="w-full px-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer"
                  >
                    {ROUTE_MODES.filter(
                      (m) => m !== 'MoscowAuto' || hasMoscowServers || routeMode === m,
                    ).map((m) => (
                      <option key={m} value={m}>
                        {ROUTE_MODE_LABELS[m]}
                      </option>
                    ))}
                  </select>
                </div>

                {routeMode === 'CountryAuto' && (
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-zinc-300">Целевая страна</label>
                    <select
                      value={targetKey}
                      onChange={(e) => setTargetKey(e.target.value)}
                      className="w-full px-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer"
                    >
                      {countries.map((c) => (
                        <option key={c.countryCode} value={c.countryCode}>
                          {c.countryNameRu} ({c.countryCode})
                          {c.bestPingMs ? ` — ${Math.round(c.bestPingMs)} мс` : ''}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {routeMode === 'PinnedServer' && (
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-zinc-300">Поиск сервера</label>
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={serverSearch}
                        onChange={(e) => setServerSearch(e.target.value)}
                        placeholder="Москва, Hysteria2, Германия..."
                        className="w-full pl-8 pr-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                      />
                    </div>
                  </div>
                )}
              </div>

              {routeMode === 'PinnedServer' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-400">
                    Выбор конкретного сервера (в порядке подписки, {servers.length} узлов)
                  </label>
                  <div className="max-h-40 overflow-y-auto rounded-xl bg-[#121215] border border-[#24242a] p-1 space-y-0.5">
                    {orderedServers.length === 0 ? (
                      <div className="p-3 text-xs text-zinc-500 text-center">
                        Серверы по запросу не найдены
                      </div>
                    ) : (
                      orderedServers.map((srv, idx) => {
                        const prevSection = idx > 0 ? orderedServers[idx - 1].section : null;
                        const showSection = Boolean(srv.section && srv.section !== prevSection);
                        const selected = targetKey === serverId(srv);
                        return (
                          <React.Fragment key={serverId(srv)}>
                            {showSection && (
                              <div className="px-2 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 border-b border-[#222228] mb-0.5">
                                {srv.section}
                              </div>
                            )}
                            <button
                              type="button"
                              onClick={() => setTargetKey(serverId(srv))}
                              className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-left text-xs transition-colors cursor-pointer ${
                                selected
                                  ? 'bg-zinc-200 text-zinc-950 font-semibold'
                                  : 'text-zinc-300 hover:bg-[#1a1a20]'
                              }`}
                            >
                              <div className="flex items-center gap-2 min-w-0">
                                <CountryFlag code={srv.countryCode} size="xs" />
                                <span className="truncate">{stripFlagEmojis(serverLabel(srv))}</span>
                              </div>
                              <span
                                className={`text-[11px] shrink-0 tabular-nums ${
                                  selected ? 'text-zinc-800' : 'text-zinc-500'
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
              )}

              <details>
                <summary>Дополнительные параметры</summary>
                <div className="flex flex-wrap gap-2 pt-1">
                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#141418] border border-[#26262e] cursor-pointer hover:border-[#363640] transition-colors">
                    <input
                      type="checkbox"
                      checked={killSwitch}
                      onChange={(e) => setKillSwitch(e.target.checked)}
                      className="accent-zinc-200 w-4 h-4 rounded"
                    />
                    <ShieldAlert className="w-3.5 h-3.5 text-zinc-300" />
                    <span className="text-xs font-medium text-zinc-200">
                      Блокировать при недоступности сервера (Kill-Switch)
                    </span>
                  </label>

                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#141418] border border-[#26262e] cursor-pointer hover:border-[#363640] transition-colors">
                    <input
                      type="checkbox"
                      checked={alwaysOn}
                      onChange={(e) => setAlwaysOn(e.target.checked)}
                      className="accent-zinc-200 w-4 h-4 rounded"
                    />
                    <Lock className="w-3.5 h-3.5 text-zinc-300" />
                    <span className="text-xs font-medium text-zinc-200">
                      И в режиме «Только туннели»
                    </span>
                  </label>

                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#141418] border border-[#26262e] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={enabled}
                      onChange={(e) => setEnabled(e.target.checked)}
                      className="accent-zinc-200 w-4 h-4 rounded"
                    />
                    <span className="text-xs font-medium text-zinc-200">Правило активно</span>
                  </label>
                </div>
              </details>
            </div>

            {/* Target Selection Tabs: Running Apps / Domains */}
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="inline-flex p-1 rounded-xl bg-[#0a0a0d] border border-[#24242a]">
                  <button
                    type="button"
                    onClick={() => setTargetTab('apps')}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                      targetTab === 'apps'
                        ? 'bg-[#1c1c22] text-zinc-100'
                        : 'text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    <AppWindow className="w-3.5 h-3.5" />
                    <span>Программы ({processes.length})</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setTargetTab('domains')}
                    className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                      targetTab === 'domains'
                        ? 'bg-[#1c1c22] text-zinc-100'
                        : 'text-zinc-400 hover:text-zinc-200'
                    }`}
                  >
                    <Globe className="w-3.5 h-3.5" />
                    <span>Сайты ({domains.length})</span>
                  </button>
                </div>
              </div>

              {targetTab === 'apps' ? (
                <div className="space-y-3 p-4 rounded-xl bg-[#0c0c0f] border border-[#24242a]">
                  {processes.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {processes.map((proc) => (
                        <span
                          key={proc}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium bg-[#1d1d23] text-zinc-200 border border-[#32323a]"
                        >
                          <span>{proc}</span>
                          <button
                            type="button"
                            onClick={() => toggleProcess(proc)}
                            className="text-zinc-400 hover:text-white cursor-pointer"
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="grid grid-cols-1 gap-2.5">
                    <div className="flex gap-1.5">
                      <input
                        type="text"
                        value={manualExe}
                        onChange={(e) => setManualExe(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            addManualExe();
                          }
                        }}
                        placeholder="Вручную: например app.exe"
                        className="flex-1 px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                      />
                      <button
                        type="button"
                        onClick={addManualExe}
                        aria-label="Добавить приложение"
                        className="px-3 py-2 rounded-xl bg-[#1e1e24] hover:bg-[#282830] text-xs font-medium text-zinc-200 cursor-pointer"
                      >
                        <Plus className="w-4 h-4" />
                      </button>
                    </div>

                    <div className="flex gap-1.5">
                      <div className="relative flex-1">
                        <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
                        <input
                          type="text"
                          value={appSearch}
                          onChange={(e) => setAppSearch(e.target.value)}
                          placeholder="Поиск среди запущенных..."
                          className="w-full pl-8 pr-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                        />
                      </div>
                      <button
                        type="button"
                        onClick={refreshApps}
                        disabled={isLoadingApps}
                        title="Обновить список запущенных программ"
                        className="px-2.5 py-2 rounded-xl bg-[#141418] hover:bg-[#1c1c22] border border-[#2b2b33] text-zinc-300 cursor-pointer"
                      >
                        <RefreshGlyph busy={isLoadingApps} size={15} />
                      </button>
                    </div>
                  </div>

                  <div className="max-h-48 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 pr-1">
                    {filteredApps.map((app) => {
                      const isAdded = processes.some(
                        (p) => p.toLowerCase() === app.processName.toLowerCase(),
                      );
                      return (
                        <button
                          key={`${app.processName}_${app.displayTitle}`}
                          type="button"
                          onClick={() => toggleProcess(app.processName)}
                          className={`flex items-center justify-between gap-2.5 p-2 rounded-xl border text-left transition-colors cursor-pointer ${
                            isAdded
                              ? 'bg-[#202026] border-zinc-400/60 text-zinc-100'
                              : 'bg-[#141418] hover:bg-[#1a1a20] border-[#24242a] text-zinc-200'
                          }`}
                        >
                          <div className="flex items-center gap-2.5 min-w-0">
                            {app.iconBase64 ? (
                              <img
                                src={`data:image/png;base64,${app.iconBase64}`}
                                alt=""
                                className="w-6 h-6 rounded shrink-0 object-contain"
                              />
                            ) : (
                              <div className="w-6 h-6 rounded bg-[#1d1d22] flex items-center justify-center shrink-0 text-zinc-400">
                                <AppWindow className="w-3.5 h-3.5" />
                              </div>
                            )}
                            <div className="min-w-0">
                              <div className="text-xs font-medium truncate">
                                {app.displayTitle || app.processName}
                              </div>
                              <div className="text-[11px] text-zinc-500 truncate">{app.processName}</div>
                            </div>
                          </div>

                          {isAdded && <Check className="w-4 h-4 text-zinc-100 shrink-0" />}
                        </button>
                      );
                    })}
                    {filteredApps.length === 0 && (
                      <div className="col-span-2 py-6 text-center text-xs text-zinc-500">
                        {isLoadingApps
                          ? 'Сканируем запущенные программы...'
                          : 'Программы не найдены. Введите имя .exe вручную выше.'}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="space-y-3 p-4 rounded-xl bg-[#0c0c0f] border border-[#24242a]">
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={domainInput}
                      aria-invalid={invalidDomain}
                      onChange={(e) => {
                        setInvalidDomain(false);
                        setDomainInput(e.target.value);
                      }}
                      onPaste={handleDomainPaste}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault();
                          addDomain();
                        }
                      }}
                      placeholder="Вставьте ссылку или домен (например https://www.youtube.com/watch?v=...)"
                      className="flex-1 px-3.5 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                    />
                    <button
                      type="button"
                      onClick={() => addDomain()}
                      className="px-4 py-2 rounded-xl bg-zinc-200 hover:bg-white text-xs font-semibold text-zinc-950 cursor-pointer"
                    >
                      Добавить
                    </button>
                  </div>
                  <p className="text-[11px] text-zinc-500">
                    {invalidDomain && (
                      <span role="alert" className="text-red-300">
                        Введите домен или IP-адрес.{' '}
                      </span>
                    )}
                    Из ссылки сохраняется только домен. Правило распространяется и на его поддомены.
                  </p>

                  {domains.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {domains.map((dom) => (
                        <span
                          key={dom}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium bg-[#1d1d23] text-zinc-200 border border-[#32323a]"
                        >
                          <span>{dom}</span>
                          <button
                            type="button"
                            onClick={() => setDomains((prev) => prev.filter((d) => d !== dom))}
                            className="text-zinc-400 hover:text-white cursor-pointer"
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <div className="py-4 text-center text-xs text-zinc-500">
                      Список доменов пока пуст
                    </div>
                  )}
                </div>
              )}
            </div>
          </form>
          <footer>
            <p className="muted" aria-live="polite">
              {description}
            </p>
            <div className="flex items-center justify-end gap-3 mt-4">
              <button type="button" className="soft" onClick={requestClose}>
                Отмена
              </button>
              <button
                className="primary"
                type="submit"
                form="tunnel-edit"
                disabled={isSaving || !name.trim()}
              >
                <SaveLabel busy={isSaving}>
                  {isSaving ? 'Сохранение…' : isEditing ? 'Сохранить изменения' : 'Создать туннель'}
                </SaveLabel>
              </button>
            </div>
          </footer>
          {leaving && (
            <Dialog title="Сохранить изменения?" close={() => setLeaving(false)}>
              <div className="flex flex-wrap gap-2">
                <button className="soft" onClick={() => setLeaving(false)}>
                  Продолжить
                </button>
                <button className="soft danger" onClick={onClose}>
                  Не сохранять
                </button>
                <button
                  className="primary"
                  disabled={!name.trim()}
                  onClick={() => {
                    setLeaving(false);
                    form.current?.requestSubmit();
                  }}
                >
                  Сохранить
                </button>
              </div>
            </Dialog>
          )}
        </motion.div>
      </motion.div>
    </dialog>,
    document.body,
  );
};
