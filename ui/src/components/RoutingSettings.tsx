import React, { useMemo, useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, ChevronDown, Gamepad2 } from 'lucide-react';
import { useI18n } from '../i18n';
import { RefreshGlyph, SwitchThumb, Disclosure } from '../motion';
import type { AppStateSnapshot } from '../types';
import { formatPing, formatProtocolLabel, stripFlagEmojis } from '../utils/formatters';
import { serverId, serverLabel, targetLabel } from '../utils/servers';
import { SpeedLimits } from './SpeedLimits';
import { SmartRulesCard } from './SmartRulesCard';

export interface RoutingSettingsProps {
  state: AppStateSnapshot;
  onSnapshot: (state: AppStateSnapshot) => void;
  isBusyCore: boolean;
  onSetProviderRules: (enabled: boolean, reviewed?: string[]) => void;
  onSetFaceitRoutingSettings: (
    enabled: boolean,
    moscowServer: string | null,
    farServer: string | null,
  ) => Promise<void> | void;
  onSetGeminiCalibrationSettings: (enabled: boolean) => Promise<void> | void;
  onRunGeminiCalibration: (switchServer: boolean) => Promise<void> | void;
}

interface Props extends RoutingSettingsProps {
  active: boolean;
}

export function RoutingSettings({
  state,
  onSnapshot,
  isBusyCore,
  onSetProviderRules,
  onSetFaceitRoutingSettings,
  onSetGeminiCalibrationSettings,
  onRunGeminiCalibration,
  active,
}: Props) {
  const { t, language, locale, getCountryName } = useI18n();
  const [googleCommand, setGoogleCommand] = useState<'switch' | 'check' | null>(null);
  const runGoogleCommand = async (command: 'switch' | 'check') => {
    if (googleCommand) return;
    setGoogleCommand(command);
    try {
      if (command === 'check') await onRunGeminiCalibration(canSwitchServer);
      else await onSetGeminiCalibrationSettings(!state.geminiCalibration?.enabled);
    } finally {
      setGoogleCommand(null);
    }
  };
  const [showSmartCalibration, setShowSmartCalibration] = useState(false);
  const [showFaceitRouting, setShowFaceitRouting] = useState(state.faceitWebBlocked);
  // The dashboard sends blocked FACEIT users directly to the server picker.
  const faceitCard = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (!active || !state.faceitWebBlocked) return;
    setShowFaceitRouting(true);
  }, [active, state.faceitWebBlocked]);
  React.useEffect(() => {
    if (!active || !state.faceitWebBlocked) return;
    // App resets the main scroll position on navigation. Reveal the picker afterwards.
    const frame = requestAnimationFrame(() => faceitCard.current?.scrollIntoView({ block: 'start' }));
    return () => cancelAnimationFrame(frame);
  }, [active, state.faceitWebBlocked]);


  const conflictingGoogleTunnels = useMemo(
    () => state.tunnels.filter(t => state.geminiConflicts?.includes(t.id)),
    [state.tunnels, state.geminiConflicts],
  );

  const faceitEnabled = Boolean(state.faceitMoscowWhitelistEnabled);
  const faceitMoscowServer = state.faceitMoscowServer ?? '';
  const faceitFarServer = state.faceitFarServer ?? '';

  const faceitServerGroups = useMemo(() => {
    const groups = new Map<string, { label: string; code: string; servers: typeof state.servers }>();
    for (const s of state.servers) {
      const code = (s.countryCode || 'OTHER').toUpperCase();
      const label = getCountryName(code, s.countryNameRu);
      const entry = groups.get(code);
      if (entry) {
        entry.servers.push(s);
      } else {
        groups.set(code, { label, code, servers: [s] });
      }
    }
    return Array.from(groups.values())
      .sort((a, b) => {
        if (a.code === 'RU') return -1;
        if (b.code === 'RU') return 1;
        return a.label.localeCompare(b.label, locale);
      })
      .map((entry): [string, typeof state.servers] => [entry.label, entry.servers]);
  }, [state.servers, getCountryName, locale]);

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
      return aLabel.localeCompare(bLabel, locale);
    });
  }, [faceitServerGroups, locale]);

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
          !state.servers.some((s) => serverId(s) === faceitMoscowServer),
      ),
    [faceitMoscowServer, state.servers],
  );

  const faceitFarServerMissing = useMemo(
    () => Boolean(faceitFarServer && !state.servers.some((s) => serverId(s) === faceitFarServer)),
    [faceitFarServer, state.servers],
  );

  const faceitNeedsAttention = faceitEnabled && (
    faceitMoscowServerMissing || faceitFarServerMissing || (!faceitFarServer && !faceitHasAutoFarUdpNodes)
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
  const web = geminiCalibration.webCheck;
  const preparingStandby = Boolean(web?.activeNode && (web.state === 'checking' || web.state === 'seeking'));
  const canSwitchServer = Boolean(web?.activeNode && (web.standby || preparingStandby));
  const webVerified = Boolean(web?.activeNode && ['ready', 'empty', 'exhausted'].includes(web.state));
  const isCalibratingGemini = googleCommand === 'check' || (web
    ? !preparingStandby && (web.state === 'checking' || web.state === 'recovering')
    : geminiCalibration.status === 'calibrating');
  const checkNotice = () => {
    const check = [geminiCalibration.webCheck, geminiCalibration.codeCheck].find(item => item && item.state !== 'ready');
    switch (check?.state) {
      case 'empty': return t('routes.googleAiEmpty');
      case 'exhausted': return t('routes.googleAiExhausted', { total: check.total });
      case 'waiting': return t('routes.googleAiWaiting');
      case 'policy': return t('routes.googleAiPolicy');
      case 'limited': return t('routes.googleAiLimited');
      case 'access': return t('routes.googleAiAccess');
      case 'unchanged': return t('routes.googleAiUnchanged');
      case 'retry': return t('routes.googleAiRetry');
      default: return t('routes.googleAiNotSelected');
    }
  };
  const hasGeminiError =
    !isCalibratingGemini &&
    (geminiCalibration.status === 'error' || Boolean(geminiCalibration.lastError));
  const canRecalibrateGemini =
    hasSubscription && geminiCalibration.enabled && state.coreRunning && !isCalibratingGemini && !googleCommand;
  const showGeminiStatusRow =
    googleCommand === 'switch' || isCalibratingGemini ||
    hasGeminiError ||
    geminiCalibration.enabled ||
    Boolean(geminiCalibration.activeNode);

  if (!active) return null;

  return (
    <div className="studio"><div className="stack routelist">
      <SmartRulesCard state={state} onSnapshot={onSnapshot} busy={isBusyCore}
        onSetProviderRules={onSetProviderRules} />
      <SpeedLimits state={state} onSnapshot={onSnapshot} busy={isBusyCore} />
      <section className="card pad route-services">
        <SmartRulesCard regional state={state} onSnapshot={onSnapshot} busy={isBusyCore}
          onSetProviderRules={onSetProviderRules} />
      <div
        data-testid="smart-calibration-card"
        className="route-fold"
      >
        <button
          type="button"
          data-testid="smart-calibration-toggle"
          aria-expanded={showSmartCalibration}
          onClick={() => setShowSmartCalibration((v) => !v)}
          className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#15151a] transition-colors cursor-pointer"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="route-symbol" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="21" height="21" fill="currentColor" stroke="var(--rail)" strokeWidth="0.85">
                <path d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.19 3.32l3.57 2.76c2.09-1.92 3.26-4.74 3.26-8.09Z" />
                <path d="M12 23c2.97 0 5.46-.98 7.3-2.66l-3.57-2.76c-.99.66-2.25 1.06-3.73 1.06-2.86 0-5.29-1.93-6.16-4.53l-3.66 2.84A11 11 0 0 0 12 23Z" />
                <path d="M5.84 14.11a6.6 6.6 0 0 1 0-4.22L2.18 7.05a11 11 0 0 0 0 9.9Z" />
                <path d="M12 5.36c1.62 0 3.06.56 4.2 1.64l3.15-3.15C17.45 2.08 14.97 1 12 1a11 11 0 0 0-9.82 6.05l3.66 2.84C6.71 7.29 9.14 5.36 12 5.36Z" />
              </svg>
            </span>
            <span className="text-xs font-semibold text-zinc-100">{t('routes.googleAiTitle')}</span>
          </div>
          <span className="service-state" data-enabled={geminiCalibration.enabled}
            data-warning={hasGeminiError || (geminiCalibration.enabled && conflictingGoogleTunnels.length > 0)}>
            {hasGeminiError ? t('routes.checkSettings')
              : isCalibratingGemini ? t('routes.googleAiSearching')
              : geminiCalibration.enabled && conflictingGoogleTunnels.length > 0 ? t('routes.conflict')
              : geminiCalibration.enabled ? t('common.enabled') : t('common.off')}
          </span>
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
            {/* Main standalone Google Gemini toggle */}
            <div className="flex items-center justify-between gap-4 p-3.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80">
              <div className="space-y-1 min-w-0">
                <div className="text-xs font-semibold text-zinc-100">
                  {t('routes.googleAiAutoTitle')}
                </div>
                <div className="text-xs text-zinc-400 leading-normal" data-gemini-scope="">
                  {t('routes.googleAiAutoDesc')}
                  {canSwitchServer && (
                    <p className="mt-1 text-zinc-300">
                      {t('routes.googleAiRegionHelp')}
                    </p>
                  )}
                </div>
                {!hasSubscription && (
                  <div
                    data-testid="gemini-no-subscription-hint"
                    className="text-[11px] font-medium text-amber-300/90 pt-0.5"
                  >
                    {t('routes.googleAiNeedSub')}
                  </div>
                )}
              </div>
              <button
                type="button"
                role="switch"
                data-testid="gemini-calibration-switch"
                aria-label={t('routes.googleAiTitle')}
                aria-checked={geminiCalibration.enabled}
                disabled={!hasSubscription || googleCommand === 'switch'}
                aria-busy={googleCommand === 'switch'}
                onClick={() => void runGoogleCommand('switch')}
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
                  <div className="flex items-center gap-2 text-xs text-zinc-300 min-w-0 flex-1" role="status">
                    {googleCommand === 'switch' ? (
                      <><RefreshGlyph busy size={14} />{t('routes.googleAiApplying')}</>
                    ) : isCalibratingGemini ? (
                      <>
                        <RefreshGlyph busy size={14} />
                        <span className="text-zinc-200 tabular-nums">
                          {googleCommand === 'check' || !geminiCalibration.probedCount
                            ? t('routes.googleAiChecking')
                            : t('routes.googleAiProbing', { count: geminiCalibration.probedCount })}
                        </span>
                      </>
                    ) : hasGeminiError ? (
                      <div
                        data-testid="gemini-calibration-error"
                        className="flex items-start gap-2 text-red-200 leading-relaxed"
                      >
                        <AlertCircle className="w-4 h-4 text-red-300 shrink-0 mt-0.5" />
                        <span>
                          {geminiCalibration.lastError || t('routes.googleAiNoServersError')}
                        </span>
                      </div>
                    ) : geminiCalibration.enabled && preparingStandby ? (
                      <><RefreshGlyph busy size={14} />
                        <span>{t('routes.googleAiChecking')}</span>
                        <span className="shrink-0">{t('routes.googleAiReserve')}<span data-testid="gemini-reserve-count">{geminiCalibration.reserveCount}</span></span>
                      </>
                    ) : geminiCalibration.enabled && web && !webVerified ? (
                      <span className="text-zinc-400">{checkNotice()}</span>
                    ) : geminiCalibration.enabled && geminiCalibration.activeNode ? (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        <div
                          className="flex items-center gap-1 min-w-0 tabular-nums"
                          title={targetLabel(state.servers, geminiCalibration.activeNode)}
                        >
                          <span className="shrink-0 text-zinc-200 font-medium">{t('routes.googleAiWorking')}</span>
                          <span className="text-zinc-500"> · </span>
                          <span
                            data-testid="gemini-active-node"
                            className="truncate text-zinc-100 font-medium"
                          >
                            {stripFlagEmojis(targetLabel(state.servers, geminiCalibration.activeNode))}
                          </span>
                          {geminiCalibration.activeNodePingMs != null &&
                            geminiCalibration.activeNodePingMs > 0 && (
                              <>
                                <span className="text-zinc-500"> · </span>
                                <span
                                  data-testid="gemini-active-node-ping"
                                  className="text-zinc-300"
                                >
                                  {formatPing(geminiCalibration.activeNodePingMs, language)}
                                </span>
                              </>
                            )}
                          <span className="text-zinc-500"> · </span>
                          <span className="shrink-0 text-zinc-400">
                            {t('routes.googleAiReserve')}
                            <span data-testid="gemini-reserve-count">
                              {geminiCalibration.reserveCount}
                            </span>
                          </span>
                        </div>
                      </>
                    ) : geminiCalibration.enabled && !state.coreRunning ? (
                      <span className="text-zinc-400">{t('routes.googleAiWaitCore')}</span>
                    ) : geminiCalibration.enabled ? (
                      <span className="text-zinc-400">{t('routes.googleAiNotSelected')}</span>
                    ) : geminiCalibration.activeNode ? (
                      <span className="text-zinc-400 truncate tabular-nums">
                        {t('routes.googleAiDisabledSaved')}
                        <span className="text-zinc-300">
                          {stripFlagEmojis(targetLabel(state.servers, geminiCalibration.activeNode))}
                        </span>
                        {t('routes.googleAiDisabledReserve', { count: geminiCalibration.reserveCount })}
                      </span>
                    ) : null}
                  </div>

                  {geminiCalibration.enabled && (
                    <button
                      type="button"
                      data-testid="gemini-recalibrate-btn"
                      disabled={!canRecalibrateGemini}
                      aria-busy={isCalibratingGemini}
                      onClick={() => void runGoogleCommand('check')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-100 border border-zinc-700/80 transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed shrink-0"
                    >
                      <RefreshGlyph busy={isCalibratingGemini} size={15} />
                      <span>
                        {isCalibratingGemini ? t('routes.googleAiSearching')
                          : canSwitchServer ? t('routes.googleAiSwitchBtn') : t('routes.googleAiCheckBtn')}
                      </span>
                    </button>
                  )}
                </div>
              </div>
            )}

            {/* Conflict warning when active manual tunnels overlap Google Gemini */}
            {geminiCalibration.enabled && conflictingGoogleTunnels.length > 0 && (
              <div
                data-testid="gemini-conflict-warning"
                className="p-3.5 rounded-xl bg-[#18140d] border border-amber-800/60 flex items-start gap-2.5 text-xs text-amber-200/95 leading-relaxed"
              >
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>
                  {t('routes.googleAiConflictWarning', {
                    tunnels: conflictingGoogleTunnels.map((tunnel) => `«${tunnel.name}»`).join(', '),
                  })}
                </span>
              </div>
            )}
          </div>
        </Disclosure>
      </div>

      <div
        ref={faceitCard}
        data-testid="faceit-routing-card"
        className="route-fold"
      >
        <button
          type="button"
          data-testid="faceit-routing-toggle"
          aria-expanded={showFaceitRouting}
          onClick={() => setShowFaceitRouting((v) => !v)}
          className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#15151a] transition-colors cursor-pointer"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="route-symbol"><Gamepad2 size={18} aria-hidden /></span>
            <span className="text-xs font-semibold text-zinc-100">{t('routes.faceitTitle')}</span>
          </div>
          <span className="service-state" data-testid="faceit-routing-badge"
            data-enabled={faceitEnabled} data-warning={state.faceitWebBlocked || faceitNeedsAttention}>
            {state.faceitWebBlocked ? t('routes.faceitNeedServer')
              : faceitNeedsAttention ? t('routes.checkSettings')
              : faceitEnabled ? t('common.enabled') : t('common.off')}
          </span>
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
                <div className="text-xs font-semibold text-zinc-100">{t('routes.faceitPriorityTitle')}</div>
                <div className="text-[11px] text-zinc-400 leading-relaxed">
                  {t('routes.faceitPriorityDesc')}
                  <span className="block mt-1" data-service-scope="">{t('route.serviceScope')} {t('route.manualService')}</span>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                data-testid="faceit-routing-switch"
                aria-label={t('routes.faceitPriorityTitle')}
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
                {t('routes.faceitNoMoscowLead')}
                {faceitEnabled
                  ? state.coreRunning
                    ? t('routes.faceitNoMoscowBlockedRunning')
                    : t('routes.faceitNoMoscowBlockedStopped')
                  : t('routes.faceitNoMoscowBeforeEnable')}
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
                    {t('routes.faceitMoscowLabel')}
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
                      {state.hasMoscowServers ? t('routes.faceitMoscowAuto') : t('routes.faceitSelectServer')}
                    </option>
                    <option value="DIRECT" disabled={state.guardEnabled}>{t('common.directNoVpn')}</option>
                    {faceitMoscowServerMissing && (
                      <option value={faceitMoscowServer}>
                        {t('routes.faceitMissingInSub', {
                          name: stripFlagEmojis(targetLabel(state.servers, faceitMoscowServer)),
                        })}
                      </option>
                    )}
                    {faceitServerGroups.map(([countryLabel, servers]) => (
                      <optgroup key={countryLabel} label={countryLabel}>
                        {servers.map((s) => (
                          <option key={serverId(s)} value={serverId(s)}>
                            {stripFlagEmojis(serverLabel(s))} [{formatProtocolLabel(s.protocol)}]
                            {s.pingMs != null && s.pingMs > 0 ? ` · ${formatPing(s.pingMs, language)}` : ''}
                          </option>
                        ))}
                      </optgroup>
                    ))}
                  </select>
                  {state.guardEnabled && faceitMoscowServer === 'DIRECT' && (
                    <p
                      data-testid="faceit-guard-direct-hint"
                      className="text-[11px] leading-relaxed text-amber-300/90"
                    >
                      {t('routes.faceitDirectBlockedByGuard')}
                    </p>
                  )}
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor="faceit-far-server-select"
                    className="block text-[11px] font-semibold text-zinc-300"
                  >
                    {t('routes.faceitFarLabel')}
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
                    <option value="">{t('routes.faceitFarAuto')}</option>
                    {faceitFarServerMissing && (
                      <option value={faceitFarServer}>
                        {t('routes.faceitMissingInSub', {
                          name: stripFlagEmojis(targetLabel(state.servers, faceitFarServer)),
                        })}
                      </option>
                    )}
                    {faceitFarServerGroups.map(([countryLabel, servers]) => (
                      <optgroup key={countryLabel} label={countryLabel}>
                        {servers.map((s) => (
                          <option key={serverId(s)} value={serverId(s)}>
                            {stripFlagEmojis(serverLabel(s))} [{formatProtocolLabel(s.protocol)}]
                            {s.pingMs != null && s.pingMs > 0 ? ` · ${formatPing(s.pingMs, language)}` : ''}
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
                    <span>{t('routes.faceitNoFarHint')}</span>
                  </div>
                )}
              </div>
            )}
          </div>
        </Disclosure>
      </div>

      </section>
    </div></div>
  );
}
