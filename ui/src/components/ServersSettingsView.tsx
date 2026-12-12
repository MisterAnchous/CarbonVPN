import { Appearance } from './Controls';
import { SwitchThumb, SaveLabel, Disclosure, ActionIcon } from '../motion';
import React, { useMemo, useState } from 'react';
import {
  Timer,
  AlertCircle,
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronDown,
  Download,
  ExternalLink,
  Gamepad2,
  KeyRound,
  MonitorCog,
  RefreshCw,
  RotateCcw,
  Orbit,
} from 'lucide-react';
import type { AppStateSnapshot, TunnelRule } from '../types';
import { formatBytes, formatUpdatedTime, stripFlagEmojis } from '../utils/formatters';
import { findConflictingActiveTunnels } from '../utils/googleAiConflicts';
import { TunnelIcon } from './TunnelIcon';

interface ServersSettingsViewProps {
  state: AppStateSnapshot;
  category: number;
  onCategory: (n: number) => void;
  refreshDone: number;
  isRefreshingSub: boolean;
  onToggleHidden: (rule: TunnelRule) => Promise<void> | void;
  onSetAutostart: (enabled: boolean, startMinimized: boolean) => void;
  onSetChromeCompatibility: (enabled: boolean) => void;
  onSetAutoPing: (enabled: boolean) => void;
  onSetAutoUpdateSubscription: (enabled: boolean, intervalHours?: number) => void;
  onSetFaceitRoutingSettings: (
    enabled: boolean,
    moscowServer: string | null,
    farServer: string | null,
  ) => Promise<void> | void;
  onSetGeminiCalibrationSettings: (enabled: boolean) => Promise<void> | void;
  onRunGeminiCalibration: () => Promise<void> | void;
  onSetSubscriptionUrl: (url: string) => Promise<boolean>;
  onRefreshSubscription: () => Promise<void> | void;
  onCheckAppUpdate: () => Promise<void> | void;
  onInstallAppUpdate: () => Promise<void> | void;
  onOpenReleasePage: (url: string) => void;
}

export const ServersSettingsView: React.FC<ServersSettingsViewProps> = ({
  state,
  category,
  onCategory,
  refreshDone,
  isRefreshingSub,
  onToggleHidden,
  onSetAutostart,
  onSetChromeCompatibility,
  onSetAutoPing,
  onSetAutoUpdateSubscription,
  onSetFaceitRoutingSettings,
  onSetGeminiCalibrationSettings,
  onRunGeminiCalibration,
  onSetSubscriptionUrl,
  onRefreshSubscription,
  onCheckAppUpdate,
  onInstallAppUpdate,
  onOpenReleasePage,
}) => {
  const [showSmartCalibration, setShowSmartCalibration] = useState(false);
  const [showFaceitRouting, setShowFaceitRouting] = useState(state.faceitWebBlocked);
  const [showArchive, setShowArchive] = useState(false);
  const [showSubEditor, setShowSubEditor] = useState(!state.subscription.hasSourceUrl);
  const [subUrlInput, setSubUrlInput] = useState('');
  const [subError, setSubError] = useState(false);
  const [isSavingSub, setIsSavingSub] = useState(false);

  const appUpdate = state.appUpdate ?? {
    currentVersion: '1.1.1',
    latestVersion: null,
    updateAvailable: false,
    status: 'idle',
    downloadProgress: null,
    downloadedBytes: 0,
    totalBytes: 0,
    assetName: null,
    assetKind: null,
    downloadUrl: null,
    expectedSha256: null,
    releaseUrl: null,
    releaseNotes: null,
    publishedAt: null,
    checkedAt: null,
    error: null,
  };
  const isCheckingUpdate = appUpdate.status === 'checking';
  const isDownloadingUpdate = appUpdate.status === 'downloading';
  const isInstallingUpdate = appUpdate.status === 'installing';
  const isUpdateBusy = isCheckingUpdate || isDownloadingUpdate || isInstallingUpdate;

  const [stalled, setStalled] = useState(false);
  React.useEffect(() => {
    setStalled(false);
    if (!isDownloadingUpdate || appUpdate.downloadProgress === 100) return;
    const timer = window.setTimeout(() => setStalled(true), 4500);
    return () => window.clearTimeout(timer);
  }, [isDownloadingUpdate, appUpdate.downloadedBytes, appUpdate.downloadProgress]);

  const hiddenTunnels = useMemo(() => state.tunnels.filter((t) => Boolean(t.isHidden)), [state.tunnels]);

  const conflictingGoogleTunnels = useMemo(
    () => findConflictingActiveTunnels(state.tunnels),
    [state.tunnels],
  );

  const faceitEnabled = Boolean(state.faceitMoscowWhitelistEnabled);
  const faceitMoscowServer = state.faceitMoscowServer ?? '';
  const faceitFarServer = state.faceitFarServer ?? '';

  const faceitServerGroups = useMemo(() => {
    const groups = new Map<string, typeof state.servers>();
    for (const s of state.servers) {
      const label = s.countryNameRu || s.countryCode || 'Другие';
      const list = groups.get(label);
      if (list) {
        list.push(s);
      } else {
        groups.set(label, [s]);
      }
    }
    return Array.from(groups.entries()).sort(([a], [b]) => {
      if (a === 'Россия') return -1;
      if (b === 'Россия') return 1;
      return a.localeCompare(b, 'ru');
    });
  }, [state.servers]);

  const faceitFarServerGroups = useMemo(() => {
    const farPrimary = new Set(['AU', 'NZ', 'AR', 'CL', 'BR', 'PE']);
    const farSecondary = new Set(['US', 'CA', 'SG', 'JP']);
    const rank = (servers: typeof state.servers): number => {
      const cc = (servers[0]?.countryCode ?? '').toUpperCase();
      if (farPrimary.has(cc)) return 0;
      if (farSecondary.has(cc)) return 1;
      if (cc === 'RU') return 3;
      return 2;
    };
    return [...faceitServerGroups].sort(([aLabel, aList], [bLabel, bList]) => {
      const rDiff = rank(aList) - rank(bList);
      if (rDiff !== 0) return rDiff;
      return aLabel.localeCompare(bLabel, 'ru');
    });
  }, [faceitServerGroups]);

  const faceitHasAutoFarUdpNodes = useMemo(() => {
    if (typeof state.faceitHasAutoFarUdpNodes === 'boolean') {
      return state.faceitHasAutoFarUdpNodes;
    }
    const udpProtos = new Set(['hysteria2', 'hy2', 'tuic']);
    const farCountries = new Set(['AU', 'NZ', 'AR', 'CL', 'BR', 'PE', 'US', 'CA', 'SG', 'JP']);
    return state.servers.some(
      (s) => udpProtos.has(s.protocol.toLowerCase()) && farCountries.has(s.countryCode.toUpperCase()),
    );
  }, [state.faceitHasAutoFarUdpNodes, state.servers]);

  const faceitMoscowServerMissing = useMemo(
    () =>
      Boolean(
        faceitMoscowServer &&
          faceitMoscowServer.toUpperCase() !== 'DIRECT' &&
          !state.servers.some((s) => s.name === faceitMoscowServer),
      ),
    [faceitMoscowServer, state.servers],
  );

  const faceitFarServerMissing = useMemo(
    () => Boolean(faceitFarServer && !state.servers.some((s) => s.name === faceitFarServer)),
    [faceitFarServer, state.servers],
  );

  const geminiCalibration = state.geminiCalibration ?? {
    enabled: false,
    status: 'idle',
    activeNode: null,
    activeNodePingMs: null,
    reserveCount: 0,
    reserveNodes: [],
    probedCount: 0,
    totalCandidates: 0,
    lastCheckedAt: null,
    lastSwitchedAt: null,
    lastError: null,
  };
  const hasSubscription = Boolean(state.subscription.hasSourceUrl || state.servers.length > 0);
  const isCalibratingGemini = geminiCalibration.status === 'calibrating';
  const hasGeminiError =
    !isCalibratingGemini &&
    (geminiCalibration.status === 'error' || Boolean(geminiCalibration.lastError));
  const canRecalibrateGemini =
    hasSubscription && geminiCalibration.enabled && state.coreRunning && !isCalibratingGemini;
  const showGeminiStatusRow =
    isCalibratingGemini ||
    hasGeminiError ||
    geminiCalibration.enabled ||
    Boolean(geminiCalibration.activeNode);

  const handleSaveSubscriptionUrl = async (e: React.FormEvent) => {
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
      setShowSubEditor(false);
    } finally {
      setIsSavingSub(false);
    }
  };

  return (
    <div className="space-y-5 pb-8">
      {/* Header */}
      <div>
        <h1 className="text-lg font-bold text-zinc-100">Настройки</h1>
      </div>

      <nav className="categories">
        {['Общие', 'Внешний вид', 'Подписка', 'Маршруты', 'Обновления'].map((name, i) => (
          <button
            key={i}
            aria-current={category === i ? 'page' : undefined}
            onClick={() => onCategory(i)}
          >
            {name}
          </button>
        ))}
      </nav>
      <div className="settings-group space-y-4" key={category}>
        {category === 1 && <Appearance />}
        {category === 0 && (
          <>
            {/* Autostart & Tray Card */}
            <div className="p-5 rounded-2xl bg-[#121215] border border-zinc-800/80 space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-700/80 flex items-center justify-center text-zinc-200">
                  <MonitorCog className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="text-sm font-bold text-zinc-100">Автозапуск и трей</h2>
                  <p className="text-xs text-zinc-400">Запуск приложения при входе в систему</p>
                </div>
              </div>

              <div className="space-y-3 pt-1">
                <div className="flex items-center justify-between gap-4 p-3 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
                  <div>
                    <div className="text-xs font-semibold text-zinc-200">Запускать вместе с Windows</div>
                    <div className="text-[11px] text-zinc-400">
                      При входе в систему запускает CarbonVPN и применяет сохранённые правила.
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={state.autostartEnabled}
                    onClick={() => onSetAutostart(!state.autostartEnabled, state.startMinimizedToTray)}
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                      state.autostartEnabled
                        ? 'bg-zinc-200 border-zinc-100'
                        : 'bg-zinc-800 border-zinc-700'
                    }`}
                  >
                    <SwitchThumb checked={state.autostartEnabled} />
                  </button>
                </div>

                <div className="flex items-center justify-between gap-4 p-3 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
                  <div>
                    <div className="text-xs font-semibold text-zinc-200">
                      Сворачивать в трей при запуске
                    </div>
                    <div className="text-[11px] text-zinc-400">
                      Окно можно открыть через значок CarbonVPN в области уведомлений.
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={state.startMinimizedToTray}
                    onClick={() => onSetAutostart(state.autostartEnabled, !state.startMinimizedToTray)}
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                      state.startMinimizedToTray
                        ? 'bg-zinc-200 border-zinc-100'
                        : 'bg-zinc-800 border-zinc-700'
                    }`}
                  >
                    <SwitchThumb checked={state.startMinimizedToTray} />
                  </button>
                </div>
              </div>
            </div>

            {/* Background Auto-Ping Card */}
            <div className="p-5 rounded-2xl bg-[#121215] border border-zinc-800/80 space-y-4">
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-700/80 flex items-center justify-center text-zinc-200">
                  <Timer className="w-4 h-4" />
                </div>
                <div>
                  <h2 className="text-sm font-bold text-zinc-100">Мониторинг задержки</h2>
                  <p className="text-xs text-zinc-400">
                    Проверка выполняется каждые 20 минут, пока ядро запущено.
                  </p>
                </div>
              </div>

              <div className="flex items-center justify-between gap-4 p-3 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
                <div>
                  <div className="text-xs font-semibold text-zinc-200">Проверять пинг автоматически</div>
                  <div className="text-[11px] text-zinc-400">
                    {state.servers.length > 60
                      ? 'Проверяются избранные серверы, текущий и закреплённый узлы, а также первые 40 серверов подписки.'
                      : 'Проверяются все серверы подписки.'}
                    {state.autoPingEnabled && state.coreRunning && state.lastAutoPingAt && (
                      <div className="mt-1 tabular-nums">
                        Последняя проверка в {formatUpdatedTime(state.lastAutoPingAt)} · серверов{' '}
                        {state.lastAutoPingCount}
                      </div>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label="Проверять пинг автоматически"
                  aria-checked={state.autoPingEnabled}
                  onClick={() => onSetAutoPing(!state.autoPingEnabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.autoPingEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                  }`}
                >
                  <SwitchThumb checked={state.autoPingEnabled} />
                </button>
              </div>
            </div>
            <div className="flex items-center justify-between gap-4 p-5 rounded-2xl bg-[#121215] border border-zinc-800/80">
              <div className="space-y-1">
                <h2 className="text-sm font-bold text-zinc-100">Совместимость с Chrome</h2>
                <p className="text-xs text-zinc-400 leading-relaxed">
                  Помогает, если сайты не открываются с ошибкой ERR_QUIC_PROTOCOL_ERROR.
                  На основном маршруте VPN блокирует UDP на порту 443 только для Chrome,
                  чтобы браузер мог перейти на TCP. После изменения обновите страницу.
                </p>
              </div>
              <button
                type="button"
                role="switch"
                aria-label="Совместимость с Chrome"
                aria-checked={state.chromeCompatibilityEnabled}
                onClick={() => onSetChromeCompatibility(!state.chromeCompatibilityEnabled)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                  state.chromeCompatibilityEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                }`}
              >
                <SwitchThumb checked={state.chromeCompatibilityEnabled} />
              </button>
            </div>
          </>
        )}
        {category === 2 && (
          <>
            {/* Subscription URL Card */}
            <div className="p-5 rounded-2xl bg-[#121215] border border-zinc-800/80 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-700/80 flex items-center justify-center text-zinc-200">
                    <KeyRound className="w-4 h-4" />
                  </div>
                  <div>
                    <h2 className="text-sm font-bold text-zinc-100">
                      {state.subscription.title || 'Подписка VPN'}
                    </h2>
                    <p className="text-xs text-zinc-400">
                      {state.subscription.updatedAt
                        ? 'Обновлено в ' + formatUpdatedTime(state.subscription.updatedAt)
                        : 'Ещё не обновлялась'}{' '}
                      · {state.subscription.nodeCount} серверов
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={isRefreshingSub}
                    onClick={() => void onRefreshSubscription()}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-200 border border-zinc-700/80 cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      <ActionIcon busy={isRefreshingSub} done={refreshDone} /> Обновить сейчас
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowSubEditor((v) => !v)}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#1f1f25] hover:bg-[#282830] text-zinc-100 border border-zinc-600/70 cursor-pointer"
                  >
                    {showSubEditor ? 'Скрыть' : 'Изменить ссылку'}
                  </button>
                </div>
              </div>

              <div className="px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 flex items-center justify-between gap-3">
                <span className="text-xs font-mono text-zinc-400 truncate">
                  {state.subscription.hasSourceUrl
                    ? state.subscription.maskedSourceUrl || 'https://*** (скрыто)'
                    : 'Ссылка подписки не задана'}
                </span>
                <span
                  className={`text-[11px] font-semibold shrink-0 ${
                    state.subscription.hasSourceUrl ? 'text-zinc-200' : 'text-amber-300'
                  }`}
                >
                  {state.subscription.hasSourceUrl ? 'Подключена' : 'Не задана'}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 space-y-3">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <div className="text-xs font-semibold text-zinc-200">Автообновление подписки</div>
                    <div className="text-[11px] text-zinc-400">
                      Обновляет список серверов по расписанию, пока CarbonVPN запущен.
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-label="Автообновление подписки"
                    aria-checked={Boolean(state.autoUpdateSubscriptionEnabled)}
                    onClick={() =>
                      onSetAutoUpdateSubscription(
                        !state.autoUpdateSubscriptionEnabled,
                        state.autoUpdateSubscriptionIntervalHours ?? 12,
                      )
                    }
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                      state.autoUpdateSubscriptionEnabled
                        ? 'bg-zinc-200 border-zinc-100'
                        : 'bg-zinc-800 border-zinc-700'
                    }`}
                  >
                    <SwitchThumb checked={Boolean(state.autoUpdateSubscriptionEnabled)} />
                  </button>
                </div>

                {state.autoUpdateSubscriptionEnabled && (
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-zinc-800/70">
                    <span className="text-[11px] text-zinc-400">Интервал обновления</span>
                    <div
                      role="group"
                      aria-label="Интервал обновления"
                      className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-lg bg-[#141418] border border-zinc-800"
                    >
                      {[1, 3, 6, 12, 24, 48].map((hours) => {
                        const active = (state.autoUpdateSubscriptionIntervalHours ?? 12) === hours;
                        return (
                          <button
                            key={hours}
                            aria-pressed={active}
                            type="button"
                            onClick={() => onSetAutoUpdateSubscription(true, hours)}
                            className={`px-2.5 py-1 rounded-md text-[11px] font-semibold transition-colors cursor-pointer ${
                              active ? 'bg-zinc-100 text-zinc-950' : 'text-zinc-400 hover:text-zinc-200'
                            }`}
                          >
                            {hours} ч
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              <p className="muted">
                {formatBytes(state.subscription.uploadBytes + state.subscription.downloadBytes)}{' '}
                использовано{' '}
                {state.subscription.totalBytes > 0
                  ? 'из ' + formatBytes(state.subscription.totalBytes)
                  : ''}{' '}
                {state.subscription.expireUnix > 0
                  ? ' · До ' + new Date(state.subscription.expireUnix * 1000).toLocaleDateString('ru-RU')
                  : ''}
              </p>
              <Disclosure open={showSubEditor}>
                <form
                  onSubmit={handleSaveSubscriptionUrl}
                  className="flex flex-col sm:flex-row gap-2 pt-1"
                >
                  <input
                    type="password"
                    aria-invalid={subError}
                    value={subUrlInput}
                    onChange={(e) => {
                      setSubError(false);
                      setSubUrlInput(e.target.value);
                    }}
                    autoComplete="off"
                    placeholder="Вставьте новую ссылку подписки (https://...)"
                    className="flex-1 px-3.5 py-2 rounded-xl bg-[#09090b] border border-zinc-700 focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500"
                  />
                  <button
                    type="submit"
                    disabled={isSavingSub || !subUrlInput.trim()}
                    className="px-4 py-2 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 cursor-pointer disabled:opacity-50"
                  >
                    <SaveLabel busy={isSavingSub}>
                      {isSavingSub ? 'Сохранение...' : 'Сохранить и загрузить'}
                    </SaveLabel>
                  </button>
                </form>
              </Disclosure>

              {state.subscription.announceText && (
                <div className="p-3 rounded-xl bg-[#16161b] border border-zinc-800 text-xs text-zinc-300 leading-relaxed">
                  {state.subscription.announceText}
                </div>
              )}

              {state.subscription.lastError && (
                <div className="p-3 rounded-xl bg-[#1c1012] border border-red-900/50 text-xs text-red-200">
                  Ошибка подписки: {state.subscription.lastError}
                </div>
              )}
            </div>
          </>
        )}
        {category === 4 && (
          <>
            {/* App Self-Update Card (On-Demand Only) */}
            <div
              data-testid="app-update-card"
              className="p-5 rounded-2xl bg-[#121215] border border-zinc-800/80 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-xl bg-[#1a1a1f] border border-zinc-700/80 flex items-center justify-center text-zinc-200">
                    <Download className="w-4 h-4" />
                  </div>
                  <div>
                    <h2 className="text-sm font-bold text-zinc-100">Обновление приложения</h2>
                    <p className="text-xs text-zinc-400">
                      Текущая версия: v{appUpdate.currentVersion}
                      {appUpdate.checkedAt
                        ? ` · Проверено в ${formatUpdatedTime(appUpdate.checkedAt)}`
                        : ' · Ручная проверка'}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => void onCheckAppUpdate()}
                  disabled={isUpdateBusy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-200 border border-zinc-700/80 transition-colors cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isCheckingUpdate ? 'animate-spin' : ''}`} />
                  <span>{isCheckingUpdate ? 'Проверка...' : 'Проверить обновления'}</span>
                </button>
              </div>

              {appUpdate.status === 'up_to_date' && (
                <div className="px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 flex items-center gap-2 text-xs text-zinc-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>Установлена актуальная версия CarbonVPN (v{appUpdate.currentVersion}).</span>
                </div>
              )}

              {!isUpdateBusy && appUpdate.updateAvailable && (
                <div className="p-3.5 rounded-xl bg-[#16161d] border border-zinc-600/60 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <div className="text-xs font-bold text-zinc-100">
                        Доступна новая версия v{appUpdate.latestVersion}
                      </div>
                      <div className="text-[11px] text-zinc-400">
                        {appUpdate.assetName || 'Пакет обновления'}
                        {appUpdate.totalBytes > 0 ? ` · ${formatBytes(appUpdate.totalBytes)}` : ''}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {appUpdate.releaseUrl && (
                        <button
                          type="button"
                          onClick={() => onOpenReleasePage(appUpdate.releaseUrl!)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-[11px] font-medium bg-[#18181c] hover:bg-[#232329] text-zinc-300 border border-zinc-700/80 transition-colors cursor-pointer"
                        >
                          <span>GitHub</span>
                          <ExternalLink className="w-3 h-3" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void onInstallAppUpdate()}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>
                          {!state.isElevated && !state.coreRunning
                            ? 'Продолжить от имени администратора'
                            : appUpdate.error ? 'Повторить загрузку' : 'Обновить сейчас'}
                        </span>
                      </button>
                    </div>
                  </div>

                  {!state.isElevated && !state.coreRunning && (
                    <p className="text-xs muted">
                      После подтверждения Windows приложение откроется снова. Нажмите «Обновить сейчас».
                    </p>
                  )}
                  {appUpdate.releaseNotes && (
                    <div className="p-2.5 rounded-lg bg-[#0d0d11] border border-zinc-800/80 text-[11px] text-zinc-300 whitespace-pre-line max-h-32 overflow-y-auto leading-relaxed">
                      {appUpdate.releaseNotes}
                    </div>
                  )}
                </div>
              )}

              {isDownloadingUpdate && (
                <div className="p-3.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 space-y-2">
                  <div className="flex items-center justify-between text-xs text-zinc-200 tabular-nums">
                    <span role="status">
                      {appUpdate.downloadProgress === 100
                        ? 'Проверяем файл…'
                        : stalled
                          ? 'Ждём данные от GitHub. Загрузка продолжится автоматически…'
                          : `Загрузка обновления v${appUpdate.latestVersion}…`}
                    </span>
                    <span className="shrink-0">
                      {appUpdate.totalBytes > 0
                        ? `${appUpdate.downloadProgress ?? 0}% · ${formatBytes(appUpdate.downloadedBytes)} / ${formatBytes(appUpdate.totalBytes)}`
                        : formatBytes(appUpdate.downloadedBytes)}
                    </span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-zinc-800 overflow-hidden">
                    <div
                      className="h-full bg-zinc-100 transition-all duration-150"
                      style={{
                        width: appUpdate.totalBytes
                          ? `${Math.min(100, (100 * appUpdate.downloadedBytes) / appUpdate.totalBytes)}%`
                          : 0,
                      }}
                    />
                  </div>
                </div>
              )}

              {isInstallingUpdate && (
                <div className="px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-700/80 flex items-center gap-2 text-xs text-zinc-200">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-zinc-300 shrink-0" />
                  <span>
                    Обновление загружено. CarbonVPN перезапустится для установки новой версии...
                  </span>
                </div>
              )}

              {appUpdate.error && (
                <div className="p-3 rounded-xl bg-[#1c1012] border border-red-900/50 text-xs text-red-200">
                  {appUpdate.error}
                  {!appUpdate.updateAvailable && (
                    <button
                      className="ml-2 underline"
                      onClick={() =>
                        onOpenReleasePage('https://github.com/MisterAnchous/CarbonVPN/releases/latest')
                      }
                    >
                      Открыть GitHub
                    </button>
                  )}
                </div>
              )}
            </div>
          </>
        )}
        {category === 3 && (
          <>
            {/* Smart Calibration (collapsed by default) */}
            <div
              data-testid="smart-calibration-card"
              className="rounded-2xl bg-[#101013] border border-zinc-800/70 overflow-hidden"
            >
              <button
                type="button"
                data-testid="smart-calibration-toggle"
                aria-expanded={showSmartCalibration}
                onClick={() => setShowSmartCalibration((v) => !v)}
                className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#15151a] transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <Orbit className="w-4 h-4 text-zinc-500 shrink-0" />
                  <span className="text-xs font-medium text-zinc-400">Google AI и Gemini</span>
                  {geminiCalibration.enabled && (
                    <span className="px-2 py-0.5 rounded-md text-[10px] font-semibold bg-[#18181f] text-zinc-300 border border-zinc-700/70">
                      Вкл.
                    </span>
                  )}
                </div>
                <ChevronDown
                  className={`w-4 h-4 text-zinc-500 transition-transform shrink-0 ${
                    showSmartCalibration ? 'rotate-180' : ''
                  }`}
                />
              </button>

              <Disclosure open={showSmartCalibration}>
                <div
                  data-testid="smart-calibration-panel"
                  className="px-5 pb-4 pt-3 border-t border-zinc-800/60 space-y-3"
                >
                  {/* Main standalone Google AI & Gemini toggle */}
                  <div className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-semibold text-zinc-100">
                        Автоматический выбор сервера
                      </div>
                      <div className="text-[11px] text-zinc-400 leading-relaxed">
                        Для сервисов Google AI и Gemini выбирается доступный сервер с низкой задержкой.
                        Основной маршрут остаётся прежним.
                      </div>
                      {!hasSubscription && (
                        <div
                          data-testid="gemini-no-subscription-hint"
                          className="text-[11px] font-medium text-amber-300/90 pt-0.5"
                        >
                          Сначала добавьте ссылку подписки
                        </div>
                      )}
                    </div>
                    <button
                      type="button"
                      role="switch"
                      data-testid="gemini-calibration-switch"
                      aria-label="Google AI и Gemini"
                      aria-checked={geminiCalibration.enabled}
                      disabled={!hasSubscription}
                      onClick={() => void onSetGeminiCalibrationSettings(!geminiCalibration.enabled)}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border disabled:opacity-45 disabled:cursor-not-allowed ${
                        geminiCalibration.enabled
                          ? 'bg-zinc-200 border-zinc-100'
                          : 'bg-zinc-800 border-zinc-700'
                      }`}
                    >
                      <SwitchThumb checked={geminiCalibration.enabled} />
                    </button>
                  </div>

                  {/* Compact live status row + recalibrate button */}
                  {showGeminiStatusRow && (
                    <div data-testid="gemini-calibration-status" className="space-y-2.5">
                      <div className="flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
                        <div className="flex items-center gap-2 text-xs text-zinc-300 min-w-0 flex-1">
                          {isCalibratingGemini ? (
                            <>
                              <RefreshCw className="w-3.5 h-3.5 animate-spin text-zinc-300 shrink-0" />
                              <span className="text-zinc-200 tabular-nums">
                                Проверка доступности · проверено {geminiCalibration.probedCount}
                              </span>
                            </>
                          ) : hasGeminiError ? (
                            <div
                              data-testid="gemini-calibration-error"
                              className="flex items-start gap-2 text-red-200 leading-relaxed"
                            >
                              <AlertCircle className="w-4 h-4 text-red-300 shrink-0 mt-0.5" />
                              <span>
                                {geminiCalibration.lastError ||
                                  'Нет доступных серверов для Google AI. Обновите подписку и повторите проверку.'}
                              </span>
                            </div>
                          ) : geminiCalibration.enabled && geminiCalibration.activeNode ? (
                            <>
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                              <div
                                className="truncate tabular-nums"
                                title={geminiCalibration.activeNode}
                              >
                                <span className="text-zinc-200 font-medium">Работает</span>
                                <span className="text-zinc-500"> · </span>
                                <span
                                  data-testid="gemini-active-node"
                                  className="text-zinc-100 font-medium"
                                >
                                  {stripFlagEmojis(geminiCalibration.activeNode)}
                                </span>
                                {geminiCalibration.activeNodePingMs != null &&
                                  geminiCalibration.activeNodePingMs > 0 && (
                                    <>
                                      <span className="text-zinc-500"> · </span>
                                      <span
                                        data-testid="gemini-active-node-ping"
                                        className="text-zinc-300"
                                      >
                                        {geminiCalibration.activeNodePingMs} мс
                                      </span>
                                    </>
                                  )}
                                <span className="text-zinc-500"> · </span>
                                <span className="text-zinc-400">
                                  резерв:{' '}
                                  <span data-testid="gemini-reserve-count">
                                    {geminiCalibration.reserveCount}
                                  </span>
                                </span>
                              </div>
                            </>
                          ) : geminiCalibration.enabled && !state.coreRunning ? (
                            <span className="text-zinc-400">
                              Подбор сервера начнётся после запуска ядра.
                            </span>
                          ) : geminiCalibration.enabled ? (
                            <span className="text-zinc-400">
                              Сервер пока не выбран. Запустите проверку.
                            </span>
                          ) : geminiCalibration.activeNode ? (
                            <span className="text-zinc-400 truncate tabular-nums">
                              Выключено · сохранён сервер{' '}
                              <span className="text-zinc-300">
                                {stripFlagEmojis(geminiCalibration.activeNode)}
                              </span>{' '}
                              (резерв: {geminiCalibration.reserveCount})
                            </span>
                          ) : null}
                        </div>

                        {geminiCalibration.enabled && (
                          <button
                            type="button"
                            data-testid="gemini-recalibrate-btn"
                            disabled={!canRecalibrateGemini}
                            onClick={() => void onRunGeminiCalibration()}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-100 border border-zinc-700/80 transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed shrink-0"
                          >
                            <RefreshCw
                              className={`w-3.5 h-3.5 ${isCalibratingGemini ? 'animate-spin' : ''}`}
                            />
                            <span>{isCalibratingGemini ? 'Поиск...' : 'Проверить серверы'}</span>
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  {/* Conflict warning when active manual tunnels overlap Google AI */}
                  {geminiCalibration.enabled && conflictingGoogleTunnels.length > 0 && (
                    <div
                      data-testid="gemini-conflict-warning"
                      className="p-3.5 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2.5 text-xs text-amber-200/95 leading-relaxed"
                    >
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      <span>
                        Для доменов Google AI автоматический выбор сервера имеет приоритет перед
                        правилами {conflictingGoogleTunnels.map((t) => `«${t.name}»`).join(', ')}.
                      </span>
                    </div>
                  )}
                </div>
              </Disclosure>
            </div>

            {/* FACEIT Gaming Routing (collapsed by default) */}
            <div
              data-testid="faceit-routing-card"
              className="rounded-2xl bg-[#101013] border border-zinc-800/70 overflow-hidden"
            >
              <button
                type="button"
                data-testid="faceit-routing-toggle"
                aria-expanded={showFaceitRouting}
                onClick={() => setShowFaceitRouting((v) => !v)}
                className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#15151a] transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <Gamepad2 className="w-4 h-4 text-zinc-500 shrink-0" />
                  <span className="text-xs font-medium text-zinc-400">FACEIT для CS2</span>
                  {faceitEnabled && (
                    <span
                      data-testid="faceit-routing-badge"
                      className="px-2 py-0.5 rounded-md text-[10px] font-semibold bg-[#18181f] text-zinc-300 border border-zinc-700/70"
                    >
                      {state.faceitWebBlocked ? 'Нужен сервер' : 'Вкл.'}
                    </span>
                  )}
                </div>
                <ChevronDown
                  className={`w-4 h-4 text-zinc-500 transition-transform shrink-0 ${
                    showFaceitRouting ? 'rotate-180' : ''
                  }`}
                />
              </button>

              <Disclosure open={showFaceitRouting}>
                <div
                  data-testid="faceit-routing-panel"
                  className="px-5 pb-4 pt-3 border-t border-zinc-800/60 space-y-3"
                >
                  <div className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-semibold text-zinc-100">Приоритет Москвы</div>
                      <div className="text-[11px] text-zinc-400 leading-relaxed">
                        При подборе матча в CS2 проверки задержки до Москвы идут напрямую, до других
                        регионов — через отдельный сервер. Регион матча определяет FACEIT.
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      data-testid="faceit-routing-switch"
                      aria-label="Приоритет Москвы"
                      disabled={
                        !faceitEnabled &&
                        !state.hasMoscowServers &&
                        (!faceitMoscowServer || faceitMoscowServerMissing)
                      }
                      aria-checked={faceitEnabled}
                      onClick={() =>
                        void onSetFaceitRoutingSettings(
                          !faceitEnabled,
                          faceitMoscowServer || null,
                          faceitFarServer || null,
                        )
                      }
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed border ${
                        faceitEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                      }`}
                    >
                      <SwitchThumb checked={faceitEnabled} />
                    </button>
                  </div>

                  {!state.hasMoscowServers && (!faceitMoscowServer || faceitMoscowServerMissing) && (
                    <p className="text-xs muted leading-relaxed">
                      В подписке нет серверов Москвы.{' '}
                      {faceitEnabled
                        ? state.coreRunning
                          ? 'Доступ к сайту и API FACEIT заблокирован. Выберите сервер ниже или выключите «Приоритет Москвы».'
                          : 'При подключении сайт и API FACEIT будут заблокированы. Выберите сервер ниже или выключите «Приоритет Москвы».'
                        : 'Перед включением выберите сервер для сайта и API FACEIT.'}
                    </p>
                  )}
                  {(faceitEnabled || !state.hasMoscowServers) && (
                    <div
                      data-testid="faceit-routing-selectors"
                      className="space-y-3 p-3.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80"
                    >
                      <div className="space-y-1.5">
                        <label
                          htmlFor="faceit-moscow-server-select"
                          className="block text-[11px] font-semibold text-zinc-300"
                        >
                          Сайт и API FACEIT, московский домен проверки задержки
                        </label>
                        <select
                          id="faceit-moscow-server-select"
                          data-testid="faceit-moscow-server-select"
                          value={faceitMoscowServer}
                          onChange={(e) =>
                            void onSetFaceitRoutingSettings(
                              faceitEnabled,
                              e.target.value || null,
                              faceitFarServer || null,
                            )
                          }
                          className="w-full px-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer"
                        >
                          <option value="" disabled={!state.hasMoscowServers}>
                            {state.hasMoscowServers ? 'Авто-Москва (лучший пинг)' : 'Выберите сервер'}
                          </option>
                          <option value="DIRECT">Напрямую (без VPN)</option>
                          {faceitMoscowServerMissing && (
                            <option value={faceitMoscowServer}>
                              Нет в подписке (авто): {stripFlagEmojis(faceitMoscowServer)}
                            </option>
                          )}
                          {faceitServerGroups.map(([countryLabel, servers]) => (
                            <optgroup key={countryLabel} label={countryLabel}>
                              {servers.map((s) => (
                                <option key={s.name} value={s.name}>
                                  {stripFlagEmojis(s.name)} [{s.protocol.toUpperCase()}]
                                  {s.pingMs != null && s.pingMs > 0 ? ` · ${s.pingMs} мс` : ''}
                                </option>
                              ))}
                            </optgroup>
                          ))}
                        </select>
                      </div>

                      <div className="space-y-1.5">
                        <label
                          htmlFor="faceit-far-server-select"
                          className="block text-[11px] font-semibold text-zinc-300"
                        >
                          Проверки задержки в других регионах
                        </label>
                        <select
                          id="faceit-far-server-select"
                          data-testid="faceit-far-server-select"
                          value={faceitFarServer}
                          onChange={(e) =>
                            void onSetFaceitRoutingSettings(
                              faceitEnabled,
                              faceitMoscowServer || null,
                              e.target.value || null,
                            )
                          }
                          className="w-full px-3 py-2.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer"
                        >
                          <option value="">Автовыбор · Hysteria2 или TUIC</option>
                          {faceitFarServerMissing && (
                            <option value={faceitFarServer}>
                              Нет в подписке (авто): {stripFlagEmojis(faceitFarServer)}
                            </option>
                          )}
                          {faceitFarServerGroups.map(([countryLabel, servers]) => (
                            <optgroup key={countryLabel} label={countryLabel}>
                              {servers.map((s) => (
                                <option key={s.name} value={s.name}>
                                  {stripFlagEmojis(s.name)} [{s.protocol.toUpperCase()}]
                                  {s.pingMs != null && s.pingMs > 0 ? ` · ${s.pingMs} мс` : ''}
                                </option>
                              ))}
                            </optgroup>
                          ))}
                        </select>
                      </div>

                      {faceitEnabled && !faceitFarServer && !faceitHasAutoFarUdpNodes && (
                        <div
                          data-testid="faceit-no-far-udp-hint"
                          className="p-3 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2 text-[11px] text-amber-200/95 leading-relaxed"
                        >
                          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                          <span>
                            Нет подходящего сервера для автовыбора. Проверки других регионов
                            заблокированы до выбора сервера.
                          </span>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </Disclosure>
            </div>

            {/* Hidden Tunnels Archive (collapsed by default) */}
            <div className="rounded-2xl bg-[#101013] border border-zinc-800/70 overflow-hidden">
              <button
                type="button"
                aria-expanded={showArchive}
                onClick={() => setShowArchive((v) => !v)}
                className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#15151a] transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-2.5">
                  <Archive className="w-4 h-4 text-zinc-500" />
                  <span className="text-xs font-medium text-zinc-400">
                    Архив туннелей ({hiddenTunnels.length})
                  </span>
                </div>
                <ChevronDown
                  className={`w-4 h-4 text-zinc-500 transition-transform ${
                    showArchive ? 'rotate-180' : ''
                  }`}
                />
              </button>

              <Disclosure open={showArchive}>
                <div className="px-5 pb-4 pt-2 border-t border-zinc-800/60 space-y-2">
                  {hiddenTunnels.length === 0 ? (
                    <div className="py-2 text-xs text-zinc-500">Скрытых туннелей нет</div>
                  ) : (
                    hiddenTunnels.map((t) => (
                      <div
                        key={t.id}
                        className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <TunnelIcon icon={t.icon} className="w-4 h-4 text-zinc-400 shrink-0" />
                          <span className="text-xs font-medium text-zinc-300 truncate">{t.name}</span>
                        </div>

                        <button
                          type="button"
                          onClick={() => void onToggleHidden(t)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[#18181c] hover:bg-[#232329] text-zinc-200 border border-zinc-700/80 transition-colors cursor-pointer shrink-0"
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>Вернуть</span>
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </Disclosure>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
