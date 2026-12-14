import { serverId, serverLabel, targetLabel } from '../utils/servers';
import type { TunnelDraftState } from '../bridge';
import { RefreshGlyph } from '../motion';
import { Dialog, useBackdropClick } from './Controls';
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
import { matchesCountryQuery, useI18n } from '../i18n';
import { cleanDomainInput, formatPing, getRouteModeLabel, stripFlagEmojis } from '../utils/formatters';
import { RoutePreview, useReport } from './RouteTools';
import type { AppStateSnapshot } from '../types';
import { CountryFlag } from './CountryFlag';
import { TUNNEL_ICON_OPTIONS, TunnelIcon } from './TunnelIcon';

interface TunnelModalProps {
  initialRule: TunnelRule | null;
  initialDraft?: TunnelDraftState | null;
  onDraftChange?: (draft: TunnelDraftState | null) => void;
  hasMoscowServers: boolean;
  servers: ServerNodeDto[];
  countries: CountrySummary[];
  state: AppStateSnapshot;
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
  initialDraft = null,
  onDraftChange,
  hasMoscowServers,
  servers,
  countries,
  state,
  onLoadRunningApps,
  onSave,
  onClose,
}) => {
  const { t, language, getCountryName } = useI18n();
  const isEditing = Boolean(initialRule?.id);
  const defaultRouteMode: TunnelRouteMode = initialRule?.routeMode ?? (hasMoscowServers ? 'MoscowAuto' : 'MainVpn');

  const [name, setName] = useState(initialDraft?.name ?? initialRule?.name ?? '');
  const [icon, setIcon] = useState(initialDraft?.icon ?? initialRule?.icon ?? 'gamepad');
  const [enabled, setEnabled] = useState(initialDraft?.enabled ?? initialRule?.enabled ?? true);
  const [alwaysOn, setAlwaysOn] = useState(initialDraft?.alwaysOn ?? initialRule?.alwaysOn ?? true);
  const [killSwitch, setKillSwitch] = useState(initialDraft?.killSwitch ?? initialRule?.killSwitch ?? false);
  const [routeMode, setRouteMode] = useState<TunnelRouteMode>(initialDraft?.routeMode ?? defaultRouteMode);
  const [targetKey, setTargetKey] = useState(initialDraft?.targetKey ?? initialRule?.targetKey ?? '');
  const originalApps = [...(initialRule?.processes ?? []), ...(initialRule?.processPaths ?? [])];
  const [processes, setProcesses] = useState<string[]>(initialDraft?.processes ?? originalApps);
  const [byPath, setByPath] = useState(initialDraft?.byPath ?? !!initialRule?.processPaths?.length);
  const [preview, setPreview] = useState(false);
  const isPath = (value: string) => /[\\/:]/.test(value);
  const [domains, setDomains] = useState<string[]>(initialDraft?.domains ?? initialRule?.domains ?? []);

  const [serverSearch, setServerSearch] = useState(initialDraft?.serverSearch ?? '');
  const [targetTab, setTargetTab] = useState<'apps' | 'domains'>(initialDraft?.targetTab ?? 'apps');

  const [runningApps, setRunningApps] = useState<RunningAppInfo[]>([]);
  const [isLoadingApps, setIsLoadingApps] = useState(false);
  const [appSearch, setAppSearch] = useState(initialDraft?.appSearch ?? '');
  const [manualExe, setManualExe] = useState(initialDraft?.manualExe ?? '');
  const badPath = byPath && !!manualExe.trim() && !/^[a-z]:[\\/]/i.test(manualExe.trim());
  const [invalidDomain, setInvalidDomain] = useState(false);
  const [domainInput, setDomainInput] = useState(initialDraft?.domainInput ?? '');
  const { enabled: animate } = usePresentationState();
  const present = useIsPresent();
  const [isSaving, setIsSaving] = useState(false);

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
  const original = React.useRef(
    JSON.stringify({
      name: initialRule?.name ?? '',
      icon: initialRule?.icon ?? 'gamepad',
      routeMode: defaultRouteMode,
      targetKey: initialRule?.targetKey ?? '',
      enabled: initialRule?.enabled ?? true,
      alwaysOn: initialRule?.alwaysOn ?? true,
      killSwitch: initialRule?.killSwitch ?? false,
      processes: originalApps,
      domains: initialRule?.domains ?? [],
      domainInput: '',
      manualExe: '',
    }),
  );

  useEffect(() => {
    if (!onDraftChange) return;
    onDraftChange({
      mode: isEditing ? 'edit' : 'create',
      initialRule,
      name,
      icon,
      enabled,
      alwaysOn,
      killSwitch,
      routeMode,
      targetKey,
      processes,
      domains,
      targetTab,
      byPath,
      manualExe,
      domainInput,
      serverSearch,
      appSearch,
    });
  }, [
    onDraftChange,
    isEditing,
    initialRule,
    name,
    icon,
    enabled,
    alwaysOn,
    killSwitch,
    routeMode,
    targetKey,
    processes,
    domains,
    targetTab,
    byPath,
    manualExe,
    domainInput,
    serverSearch,
    appSearch,
  ]);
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
  const backdrop = useBackdropClick(requestClose);
  const targetCountry = countries.find((c) => c.countryCode === targetKey);
  const route =
    routeMode === 'CountryAuto'
      ? targetCountry
        ? getCountryName(targetCountry.countryCode, targetCountry.countryNameRu)
        : undefined
      : routeMode === 'PinnedServer'
        ? stripFlagEmojis(targetLabel(servers, targetKey))
        : t('tunnelModal.moscowAutoShort');
  const mandatoryChain = routeMode === 'PinnedServer' && targetKey.includes('-chain-');
  const description = !enabled
    ? t('tunnelModal.descDisabled')
    : routeMode === 'MainVpn'
      ? t('tunnelModal.descMainVpn')
      : routeMode === 'Direct'
        ? t('tunnelModal.descDirect')
        : (routeMode === 'Block'
            ? t('tunnelModal.descBlock')
            : routeMode === 'MoscowAuto'
              ? hasMoscowServers
                ? t('tunnelModal.descMoscowAuto')
                : t('tunnelModal.descNoMoscow')
              : t('tunnelModal.descSelectedRoute', { route: route || t('tunnelModal.serverFallback') })) +
          (mandatoryChain || alwaysOn ? t('tunnelModal.descAlwaysOn') : t('tunnelModal.descOnlyWithMain')) +
          ((mandatoryChain || killSwitch) && routeMode !== 'Block' ? t('tunnelModal.descKillSwitch') : '');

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
            matchesCountryQuery(s.countryCode, s.countryNameRu, q, language) ||
            (s.section ?? '').toLowerCase().includes(q),
        )
      : servers;
    return filtered;
  }, [servers, serverSearch, language]);

  const filteredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    if (!q) return runningApps;
    return runningApps.filter(
      (a) => a.processName.toLowerCase().includes(q) || a.displayTitle.toLowerCase().includes(q) || a.executablePath?.toLowerCase().includes(q),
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
    if (!val || badPath) return;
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

  const [id] = useState(() => initialRule?.id || `custom_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`);
  const buildRule = (): TunnelRule => {
    let exe = manualExe.trim();
    if (exe && !exe.toLowerCase().endsWith('.exe')) exe += '.exe';
    const site = cleanDomainInput(domainInput);
    const include = (entries: string[], value: string) =>
      value && !entries.some((x) => x.toLowerCase() === value.toLowerCase())
        ? [...entries, value]
        : entries;
    const apps = include(processes, exe);
    return {
      id, name: name.trim(), icon, enabled, alwaysOn: mandatoryChain || alwaysOn, killSwitch: mandatoryChain || killSwitch, routeMode,
      targetKey: routeMode === 'PinnedServer' || routeMode === 'CountryAuto' ? targetKey : '',
      processes: apps.filter(a => !isPath(a)),
      processPaths: apps.filter(isPath),
      domains: include(domains, site),
      ipCidrs: initialRule?.ipCidrs ?? [],
      isBuiltInPreset: initialRule?.isBuiltInPreset ?? false,
      isFavorite: initialRule?.isFavorite ?? false,
      isHidden: initialRule?.isHidden ?? false,
    };
  };
  const rule = buildRule();
  const diagnostics = useReport({ tunnel: rule }, state, !!state.geminiCalibration?.enabled && !preview);
  const hasGoogleAiOverlap = diagnostics?.conflicts.some(c => c.loser === id && c.source === 'Gemini');
  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || badPath) return;
    const site = cleanDomainInput(domainInput);
    if (domainInput.trim() && !site.includes('.')) {
      setTargetTab('domains');
      setInvalidDomain(true);
      return;
    }
    setIsSaving(true);
    try {
      if (await onSave(rule)) onClose();
    } finally {
      setIsSaving(false);
    }
  };

  return createPortal(
    <dialog
      aria-label={isEditing ? t('tunnelModal.editAria') : t('tunnelModal.newTitle')}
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
        {...backdrop}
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
                  {isEditing
                    ? t('tunnelModal.editTitle', { name: initialRule?.name ?? '' })
                    : t('tunnelModal.newTitle')}
                </h3>
                <p className="text-xs text-zinc-400">{t('tunnelModal.subtitle')}</p>
              </div>
            </div>
            <button
              type="button"
              aria-label={t('common.close')}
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
                <span>{t('tunnels.googleAiConflict')}</span>
              </div>
            )}

            {/* Name & Icon */}
            <div className="grid gap-3">
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  {t('tunnelModal.nameLabel')}
                </label>
                <input
                  type="text"
                  required
                  aria-label={t('tunnelModal.nameLabel')}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t('tunnelModal.namePlaceholder')}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-[#0a0a0d] border border-[#2a2a32] focus:border-zinc-500 focus:outline-none text-sm text-zinc-100 placeholder:text-zinc-500"
                />
              </div>

              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-zinc-300">
                  {t('tunnelModal.iconLabel')}
                </label>
                <div className="grid grid-cols-12 gap-1 p-1.5 rounded-xl bg-[#0a0a0d] border border-[#2a2a32]">
                  {TUNNEL_ICON_OPTIONS.map((opt) => (
                    <button
                      key={opt.key}
                      type="button"
                      title={t(opt.labelKey)}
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
                    {t('tunnelModal.routeModeLabel')}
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
                        {getRouteModeLabel(m, language)}
                      </option>
                    ))}
                  </select>
                </div>

                {routeMode === 'CountryAuto' && (
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-zinc-300">
                      {t('tunnelModal.countryLabel')}
                    </label>
                    <select
                      value={targetKey}
                      onChange={(e) => setTargetKey(e.target.value)}
                      className="w-full px-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer"
                    >
                      {countries.map((c) => (
                        <option key={c.countryCode} value={c.countryCode}>
                          {getCountryName(c.countryCode, c.countryNameRu)} ({c.countryCode})
                          {c.bestPingMs ? ` — ${formatPing(c.bestPingMs, language)}` : ''}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {routeMode === 'PinnedServer' && (
                  <div className="space-y-1.5">
                    <label className="block text-xs font-medium text-zinc-300">
                      {t('tunnelModal.serverSearchLabel')}
                    </label>
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
                      <input
                        type="text"
                        value={serverSearch}
                        onChange={(e) => setServerSearch(e.target.value)}
                        placeholder={t('tunnelModal.serverSearchPlaceholder')}
                        className="w-full pl-8 pr-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                      />
                    </div>
                  </div>
                )}
              </div>

              {routeMode === 'PinnedServer' && (
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-zinc-400">
                    {t('tunnelModal.serverListLabel', { count: servers.length })}
                  </label>
                  <div className="max-h-40 overflow-y-auto rounded-xl bg-[#121215] border border-[#24242a] p-1 space-y-0.5">
                    {orderedServers.length === 0 ? (
                      <div className="p-3 text-xs text-zinc-500 text-center">
                        {t('tunnelModal.serversEmpty')}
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
                                <CountryFlag code={srv.countryCode} serverName={srv.name} size="xs" />
                                <span className="truncate">{stripFlagEmojis(serverLabel(srv))}</span>
                              </div>
                              <span
                                className={`text-[11px] shrink-0 tabular-nums ${
                                  selected ? 'text-zinc-800' : 'text-zinc-500'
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
              )}

              <details>
                <summary>{t('tunnelModal.extraParams')}</summary>
                <div className="flex flex-wrap gap-2 pt-1">
                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#141418] border border-[#26262e] cursor-pointer hover:border-[#363640] transition-colors">
                    <input
                      type="checkbox"
                      disabled={mandatoryChain}
                      checked={mandatoryChain || killSwitch}
                      onChange={(e) => setKillSwitch(e.target.checked)}
                      className="accent-zinc-200 w-4 h-4 rounded"
                    />
                    <ShieldAlert className="w-3.5 h-3.5 text-zinc-300" />
                    <span className="text-xs font-medium text-zinc-200">
                      {t('tunnelModal.killSwitchLabel')}
                    </span>
                  </label>

                  <label className="flex items-center gap-2 px-3 py-2 rounded-xl bg-[#141418] border border-[#26262e] cursor-pointer hover:border-[#363640] transition-colors">
                    <input
                      type="checkbox"
                      disabled={mandatoryChain}
                      checked={mandatoryChain || alwaysOn}
                      onChange={(e) => setAlwaysOn(e.target.checked)}
                      className="accent-zinc-200 w-4 h-4 rounded"
                    />
                    <Lock className="w-3.5 h-3.5 text-zinc-300" />
                    <span className="text-xs font-medium text-zinc-200">
                      {t('tunnels.alwaysOnBadge')}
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
                      {t('tunnelModal.ruleActiveLabel')}
                    </span>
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
                    <span>{t('tunnelModal.tabApps', { count: processes.length })}</span>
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
                    <span>{t('tunnelModal.tabDomains', { count: domains.length })}</span>
                  </button>
                </div>
              </div>

              {targetTab === 'apps' ? (
                <div className="space-y-3 p-4 rounded-xl bg-[#0c0c0f] border border-[#24242a]">
                  <label className="flex items-center gap-2 text-xs">
                    <input type="checkbox" checked={byPath} onChange={e => setByPath(e.target.checked)} />
                    {t('route.bind')}
                  </label>
                  {badPath && <p role="alert" className="text-amber-300 text-xs">{t('route.rejectPath')}</p>}
                  {processes.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {processes.map((proc) => (
                        <span
                          key={proc}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium bg-[#1d1d23] text-zinc-200 border border-[#32323a]"
                        >
                          <span className="break-all">{proc}</span>
                          <button
                            type="button"
                            aria-label={t('common.delete') + ' ' + proc}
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
                        aria-label={t('route.app')} placeholder={t(byPath ? 'route.path' : 'tunnelModal.manualExePlaceholder')}
                        className="flex-1 px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                      />
                      <button
                        type="button"
                        onClick={addManualExe}
                        aria-label={t('tunnelModal.addAppAria')}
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
                          placeholder={t('tunnelModal.searchRunningPlaceholder')}
                          className="w-full pl-8 pr-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                        />
                      </div>
                      <button
                        type="button"
                        onClick={refreshApps}
                        disabled={isLoadingApps}
                        title={t('tunnelModal.refreshRunningTitle')}
                        className="px-2.5 py-2 rounded-xl bg-[#141418] hover:bg-[#1c1c22] border border-[#2b2b33] text-zinc-300 cursor-pointer"
                      >
                        <RefreshGlyph busy={isLoadingApps} size={15} />
                      </button>
                    </div>
                  </div>

                  <div className="max-h-48 overflow-y-auto grid grid-cols-1 sm:grid-cols-2 gap-1.5 pr-1">
                    {filteredApps.map((app) => {
                      const match = byPath ? app.executablePath ?? '' : app.processName;
                      const isAdded = processes.some(
                        (p) => p.toLowerCase() === match.toLowerCase(),
                      );
                      return (
                        <button
                          key={app.executablePath || app.processName}
                          title={app.executablePath || app.processName}
                          disabled={!match}
                          type="button"
                          onClick={() => toggleProcess(match)}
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
                              <div className="text-[11px] text-zinc-500 truncate">{app.executablePath || app.processName}</div>
                            </div>
                          </div>

                          {isAdded && <Check className="w-4 h-4 text-zinc-100 shrink-0" />}
                        </button>
                      );
                    })}
                    {filteredApps.length === 0 && (
                      <div className="col-span-2 py-6 text-center text-xs text-zinc-500">
                        {isLoadingApps
                          ? t('tunnelModal.scanningApps')
                          : t('tunnelModal.noAppsFound')}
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
                      placeholder={t('tunnelModal.domainPlaceholder')}
                      className="flex-1 px-3.5 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                    />
                    <button
                      type="button"
                      onClick={() => addDomain()}
                      className="px-4 py-2 rounded-xl bg-zinc-200 hover:bg-white text-xs font-semibold text-zinc-950 cursor-pointer"
                    >
                      {t('common.add')}
                    </button>
                  </div>
                  <p className="text-[11px] text-zinc-500">
                    {invalidDomain && (
                      <span role="alert" className="text-red-300">
                        {t('tunnelModal.invalidDomain')}{' '}
                      </span>
                    )}
                    {t('tunnelModal.domainHint')}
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
                      {t('tunnelModal.domainsEmpty')}
                    </div>
                  )}
                </div>
              )}
            </div>
            <button type="button" className="soft" aria-expanded={preview}
              onClick={() => setPreview(!preview)}>{t('route.preview')}</button>
            {preview && <RoutePreview state={state} request={{ tunnel: rule }} />}
          </form>
          <footer>
            <p className="muted" aria-live="polite">
              {description}
            </p>
            <div className="flex items-center justify-end gap-3 mt-4">
              <button type="button" className="soft" onClick={requestClose}>
                {t('common.cancel')}
              </button>
              <button
                className="primary"
                type="submit"
                form="tunnel-edit"
                disabled={isSaving || badPath || !name.trim()}
              >
                <SaveLabel busy={isSaving}>
                  {isSaving
                    ? t('common.saving')
                    : isEditing
                      ? t('tunnelModal.saveChanges')
                      : t('tunnelModal.createTunnel')}
                </SaveLabel>
              </button>
            </div>
          </footer>
          {leaving && (
            <Dialog title={t('tunnelModal.unsavedTitle')} close={() => setLeaving(false)}>
              <div className="flex flex-wrap gap-2">
                <button className="soft" onClick={() => setLeaving(false)}>
                  {t('tunnelModal.continueEditing')}
                </button>
                <button className="soft danger" onClick={onClose}>
                  {t('tunnelModal.discardChanges')}
                </button>
                <button
                  className="primary"
                  disabled={!name.trim()}
                  onClick={() => {
                    setLeaving(false);
                    form.current?.requestSubmit();
                  }}
                >
                  {t('common.save')}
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
