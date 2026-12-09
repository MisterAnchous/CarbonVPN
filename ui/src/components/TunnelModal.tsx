import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  AppWindow,
  Check,
  EyeOff,
  Globe,
  Lock,
  Plus,
  RefreshCw,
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
import {
  cleanDomainInput,
  formatPing,
  ROUTE_MODE_LABELS,
  stripFlagEmojis,
} from '../utils/formatters';
import { hasGoogleAiConflict } from '../utils/googleAiConflicts';
import { CountryFlag } from './CountryFlag';
import { TUNNEL_ICON_OPTIONS, TunnelIcon } from './TunnelIcon';

interface TunnelModalProps {
  initialRule: TunnelRule | null;
  servers: ServerNodeDto[];
  countries: CountrySummary[];
  geminiCalibrationEnabled?: boolean;
  onLoadRunningApps: () => Promise<RunningAppInfo[]>;
  onSave: (rule: TunnelRule) => Promise<void> | void;
  onToggleHidden?: (rule: TunnelRule) => Promise<void> | void;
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
  servers,
  countries,
  geminiCalibrationEnabled = false,
  onLoadRunningApps,
  onSave,
  onToggleHidden,
  onClose,
}) => {
  const isEditing = Boolean(initialRule?.id);

  const [name, setName] = useState(initialRule?.name ?? '');
  const [icon, setIcon] = useState(initialRule?.icon ?? 'gamepad');
  const [enabled, setEnabled] = useState(initialRule?.enabled ?? true);
  const [alwaysOn, setAlwaysOn] = useState(initialRule?.alwaysOn ?? true);
  const [killSwitch, setKillSwitch] = useState(initialRule?.killSwitch ?? false);
  const [routeMode, setRouteMode] = useState<TunnelRouteMode>(
    initialRule?.routeMode ?? 'MoscowAuto'
  );
  const [targetKey, setTargetKey] = useState(initialRule?.targetKey ?? '');
  const [processes, setProcesses] = useState<string[]>(
    initialRule?.processes ?? []
  );
  const [domains, setDomains] = useState<string[]>(initialRule?.domains ?? []);

  const [serverSearch, setServerSearch] = useState('');
  const [targetTab, setTargetTab] = useState<'apps' | 'domains'>('apps');

  const [runningApps, setRunningApps] = useState<RunningAppInfo[]>([]);
  const [isLoadingApps, setIsLoadingApps] = useState(false);
  const [appSearch, setAppSearch] = useState('');
  const [manualExe, setManualExe] = useState('');
  const [domainInput, setDomainInput] = useState('');
  const [isSaving, setIsSaving] = useState(false);

  const hasGoogleAiOverlap = useMemo(
    () =>
      Boolean(geminiCalibrationEnabled) &&
      hasGoogleAiConflict(processes, domains),
    [geminiCalibrationEnabled, processes, domains]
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

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  useEffect(() => {
    if (routeMode === 'CountryAuto') {
      const exists = countries.some(
        (c) => c.countryCode.toUpperCase() === targetKey.toUpperCase()
      );
      if (!exists) {
        setTargetKey(countries[0]?.countryCode ?? 'DE');
      }
    } else if (routeMode === 'PinnedServer') {
      const exists = servers.some((s) => s.name === targetKey);
      if (!exists && servers.length > 0) {
        setTargetKey(servers[0].name);
      }
    }
  }, [routeMode, countries, servers, targetKey]);

  // Preserve exact subscription order
  const orderedServers = useMemo(() => {
    const q = serverSearch.trim().toLowerCase();
    const filtered = q
      ? servers.filter(
          (s) =>
            stripFlagEmojis(s.name).toLowerCase().includes(q) ||
            s.countryNameRu.toLowerCase().includes(q) ||
            s.countryCode.toLowerCase().includes(q) ||
            (s.section ?? '').toLowerCase().includes(q)
        )
      : servers;
    return filtered.slice(0, 250);
  }, [servers, serverSearch]);

  const filteredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    if (!q) return runningApps;
    return runningApps.filter(
      (a) =>
        a.processName.toLowerCase().includes(q) ||
        a.displayTitle.toLowerCase().includes(q)
    );
  }, [runningApps, appSearch]);

  const toggleProcess = (proc: string) => {
    const normalized = proc.trim();
    if (!normalized) return;
    setProcesses((prev) => {
      const exists = prev.some(
        (p) => p.toLowerCase() === normalized.toLowerCase()
      );
      if (exists) {
        return prev.filter(
          (p) => p.toLowerCase() !== normalized.toLowerCase()
        );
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
    if (!cleaned || !cleaned.includes('.')) return;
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
      setDomainInput(cleaned);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) return;

    setIsSaving(true);
    try {
      const id =
        initialRule?.id ||
        `custom_${Date.now().toString(36)}_${Math.random()
          .toString(36)
          .slice(2, 6)}`;

      const rule: TunnelRule = {
        id,
        name: trimmedName,
        icon,
        enabled,
        alwaysOn,
        killSwitch,
        routeMode,
        targetKey:
          routeMode === 'PinnedServer' || routeMode === 'CountryAuto'
            ? targetKey
            : '',
        processes,
        domains,
        ipCidrs: initialRule?.ipCidrs ?? [],
        isBuiltInPreset: initialRule?.isBuiltInPreset ?? false,
        isFavorite: initialRule?.isFavorite ?? false,
        isHidden: initialRule?.isHidden ?? false,
      };
      await onSave(rule);
      onClose();
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-2xl max-h-[90vh] flex flex-col rounded-2xl bg-[#121215] border border-[#2d2d35] shadow-2xl overflow-hidden">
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
              <p className="text-xs text-zinc-400">
                Выберите маршрут и программы или сайты для этого правила
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="w-8 h-8 rounded-lg flex items-center justify-center text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto p-6 space-y-5">
          {hasGoogleAiOverlap && (
            <div
              data-testid="tunnel-modal-google-ai-conflict"
              className="p-3.5 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2.5 text-xs text-amber-200/95 leading-relaxed"
            >
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                Включена Умная калибровка Google AI — трафик Google перехватывается ею. Чтобы задать свой сервер для Google, выключите её в Настройках.
              </span>
            </div>
          )}

          {/* Name & Icon */}
          <div className="grid grid-cols-1 sm:grid-cols-12 gap-4">
            <div className="sm:col-span-7 space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Название туннеля
              </label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Например: Discord, YouTube или Моя игра"
                className="w-full px-3.5 py-2.5 rounded-xl bg-[#0a0a0d] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none text-sm text-zinc-100 placeholder:text-zinc-500"
              />
            </div>

            <div className="sm:col-span-5 space-y-1.5">
              <label className="block text-xs font-medium text-zinc-300">
                Иконка
              </label>
              <div className="grid grid-cols-6 gap-1.5 p-1.5 rounded-xl bg-[#0a0a0d] border border-[#2a2a32]">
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
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  Режим маршрута
                </label>
                <select
                  value={routeMode}
                  onChange={(e) => setRouteMode(e.target.value as TunnelRouteMode)}
                  className="w-full px-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer"
                >
                  {ROUTE_MODES.map((m) => (
                    <option key={m} value={m}>
                      {ROUTE_MODE_LABELS[m]}
                    </option>
                  ))}
                </select>
              </div>

              {routeMode === 'CountryAuto' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-300">
                    Целевая страна
                  </label>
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
                  <label className="block text-xs font-medium text-zinc-300">
                    Поиск сервера
                  </label>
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
                      const selected = targetKey === srv.name;
                      return (
                        <React.Fragment key={srv.name}>
                          {showSection && (
                            <div className="px-2 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 border-b border-[#222228] mb-0.5">
                              {srv.section}
                            </div>
                          )}
                          <button
                            type="button"
                            onClick={() => setTargetKey(srv.name)}
                            className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-left text-xs transition-colors cursor-pointer ${
                              selected
                                ? 'bg-zinc-200 text-zinc-950 font-semibold'
                                : 'text-zinc-300 hover:bg-[#1a1a20]'
                            }`}
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <CountryFlag code={srv.countryCode} size="xs" />
                              <span className="truncate">
                                {stripFlagEmojis(srv.name)}
                              </span>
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

            {/* Kill-Switch & Always-On */}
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
                  Kill-Switch (не пускать мимо VPN)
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
                  Всегда включён
                </span>
              </label>

              <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#141418] border border-[#26262e] cursor-pointer">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="accent-zinc-200 w-4 h-4 rounded"
                />
                <span className="text-xs font-medium text-zinc-200">
                  Правило активно
                </span>
              </label>
            </div>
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
                  <span>Запущенные программы ({processes.length})</span>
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
                  <span>Сайты / Домены ({domains.length})</span>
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

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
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
                      <RefreshCw
                        className={`w-3.5 h-3.5 ${
                          isLoadingApps ? 'animate-spin' : ''
                        }`}
                      />
                    </button>
                  </div>
                </div>

                <div className="max-h-48 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 pr-1">
                  {filteredApps.map((app) => {
                    const isAdded = processes.some(
                      (p) => p.toLowerCase() === app.processName.toLowerCase()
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
                            <div className="text-[11px] text-zinc-500 truncate">
                              {app.processName}
                            </div>
                          </div>
                        </div>

                        {isAdded && (
                          <Check className="w-4 h-4 text-zinc-100 shrink-0" />
                        )}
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
                    onChange={(e) => setDomainInput(e.target.value)}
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
                  Вставленный URL автоматически очистится до чистого домена (например, youtube.com) и покроет все поддомены.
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
                          onClick={() =>
                            setDomains((prev) => prev.filter((d) => d !== dom))
                          }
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

          {/* Footer Actions */}
          <div className="flex items-center justify-between gap-2.5 pt-2 border-t border-[#232329]">
            <div>
              {isEditing && initialRule && onToggleHidden && (
                <button
                  type="button"
                  disabled={isSaving}
                  onClick={async () => {
                    setIsSaving(true);
                    try {
                      await onToggleHidden(initialRule);
                      onClose();
                    } finally {
                      setIsSaving(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold text-zinc-400 hover:text-zinc-100 hover:bg-[#1c1c22] border border-transparent hover:border-[#2e2e36] transition-colors cursor-pointer disabled:opacity-50"
                >
                  <EyeOff className="w-3.5 h-3.5" />
                  <span>{initialRule.isHidden ? 'Вернуть из архива' : 'Скрыть'}</span>
                </button>
              )}
            </div>

            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-xl text-xs font-semibold text-zinc-300 hover:bg-[#1c1c22] transition-colors cursor-pointer"
              >
                Отмена
              </button>
              <button
                type="submit"
                disabled={isSaving || !name.trim()}
                className="px-5 py-2 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer disabled:opacity-50"
              >
                {isSaving
                  ? 'Сохранение...'
                  : isEditing
                    ? 'Сохранить изменения'
                    : 'Создать туннель'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
};
