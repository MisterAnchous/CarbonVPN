import { SettingsFold } from './SettingsFold';
import { Profiles } from './Profiles';
import { BackupCard } from './BackupCard';
import { Diagnostics } from './Diagnostics';
import { GuardCard } from './GuardCard';
import { SmartRulesCard } from './SmartRulesCard';
import { serverId, serverLabel, targetLabel } from '../utils/servers';
import { RefreshGlyph } from '../motion';
import { Appearance } from './Controls';
import { SwitchThumb, Disclosure } from '../motion';
import React, { useMemo, useState } from 'react';
import {
  Server,
  ShieldCheck,
  Check,
  AlertCircle,
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronDown,
  Download,
  ExternalLink,
  Gamepad2,
  Globe,
  Languages,
  Power,
  PanelBottomClose,
  Network,
  RotateCcw,
  Orbit,
} from 'lucide-react';
import { LANGUAGE_META, SUPPORTED_LANGUAGES, useI18n } from '../i18n';
import type { AntiDpiSettingsPayload, AppStateSnapshot, ConnectionMode, EditSubscription, TunnelRule } from '../types';
import { formatBytes, formatPing, formatProtocolLabel, formatUpdatedTime, stripFlagEmojis } from '../utils/formatters';
import { TunnelIcon } from './TunnelIcon';

interface ServersSettingsViewProps {
  state: AppStateSnapshot;
  category: number;
  onCategory: (n: number) => void;
  refreshDone: number;
  profileBusy: string | null;
  lastRefresh?: string;
  editSubscription: EditSubscription;
  onSnapshot: (state: AppStateSnapshot) => void;
  onToggleHidden: (rule: TunnelRule) => Promise<void> | void;
  isBusyCore: boolean;
  onSetConnectionMode: (mode: ConnectionMode, startCore?: boolean, bypassForeignCheck?: boolean) => Promise<void> | void;
  onSetAutostart: (enabled: boolean, startMinimized: boolean) => void;
  onSetChromeCompatibility: (enabled: boolean) => void;
  onSetProviderRules: (enabled: boolean) => void;
  onSetDnsSettings: (params: {
    dnsPreset?: string;
    customDnsServers?: string[];
    regionalDnsPreset?: string;
  }) => Promise<void> | void;
  onSetDnsFakeIp: (enabled: boolean) => void;
  onSetIpv6Enabled: (enabled: boolean) => void;
  onSetAllowLan: (enabled: boolean) => void;
  onSetHideDeviceHwid: (enabled: boolean) => void;
  onSetAntiDpiSettings: (params: AntiDpiSettingsPayload) => Promise<void> | void;
  onOpenSubscriptionUrl: (id: string, kind: 'renew' | 'support') => Promise<void> | void;
  onSetAutoPing: (enabled: boolean) => void;
  onSetFaceitRoutingSettings: (
    enabled: boolean,
    moscowServer: string | null,
    farServer: string | null,
  ) => Promise<void> | void;
  onSetGeminiCalibrationSettings: (enabled: boolean) => Promise<void> | void;
  onRunGeminiCalibration: () => Promise<void> | void;
  onCheckAppUpdate: () => Promise<void> | void;
  onInstallAppUpdate: () => Promise<void> | void;
  onOpenReleasePage: (url: string) => void;
}

export const ServersSettingsView: React.FC<ServersSettingsViewProps> = React.memo(({
  state,
  category,
  onCategory,
  refreshDone,
  profileBusy,
  lastRefresh,
  editSubscription,
  onSnapshot,
  onToggleHidden,
  isBusyCore,
  onSetConnectionMode,
  onSetAutostart,
  onSetChromeCompatibility,
  onSetProviderRules,
  onSetDnsSettings,
  onSetDnsFakeIp,
  onSetIpv6Enabled,
  onSetAllowLan,
  onSetHideDeviceHwid,
  onSetAntiDpiSettings,
  onOpenSubscriptionUrl,
  onSetAutoPing,
  onSetFaceitRoutingSettings,
  onSetGeminiCalibrationSettings,
  onRunGeminiCalibration,
  onCheckAppUpdate,
  onInstallAppUpdate,
  onOpenReleasePage,
}) => {
  const { t, language, locale, setLanguage, savingLanguage, getCountryName } = useI18n();
  const [showSmartCalibration, setShowSmartCalibration] = useState(false);
  const [scenarios, setScenarios] = useState(state.faceitWebBlocked);
  const [showFaceitRouting, setShowFaceitRouting] = useState(state.faceitWebBlocked);
  const [showArchive, setShowArchive] = useState(false);
  // The dashboard sends blocked FACEIT users directly to the server picker.
  const faceitCard = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (category !== 3 || !state.faceitWebBlocked) return;
    setScenarios(true);
    setShowFaceitRouting(true);
  }, [category, state.faceitWebBlocked]);
  React.useEffect(() => {
    if (category !== 3 || !state.faceitWebBlocked || !scenarios) return;
    // App resets the main scroll position on navigation. Reveal the picker afterwards.
    const frame = requestAnimationFrame(() => faceitCard.current?.scrollIntoView({ block: 'start' }));
    return () => cancelAnimationFrame(frame);
  }, [category, state.faceitWebBlocked, scenarios]);

  const appUpdate = state.appUpdate ?? {
    currentVersion: '2.1.0',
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

  const isSystemProxy = state.connectionMode === 'SystemProxy';
  const proxyModeBlockedByGuard = Boolean(state.guardEnabled);

  const savedDnsPreset = state.dnsPreset || 'auto';
  const savedCustomDnsText = (state.customDnsServers ?? []).join('\n');
  const [selectedDnsPreset, setSelectedDnsPreset] = useState(savedDnsPreset);
  const [customDnsText, setCustomDnsText] = useState(savedCustomDnsText);
  const [dnsError, setDnsError] = useState<string | null>(null);
  const [dnsSaving, setDnsSaving] = useState(false);

  const savedEchQuery = state.echQueryServerName ?? '';
  const [echQueryInput, setEchQueryInput] = useState(savedEchQuery);
  const [antiDpiError, setAntiDpiError] = useState<string | null>(null);
  const [antiDpiSaving, setAntiDpiSaving] = useState(false);

  React.useEffect(() => {
    setEchQueryInput(savedEchQuery);
  }, [savedEchQuery]);

  const applyAntiDpi = async (params: AntiDpiSettingsPayload) => {
    setAntiDpiError(null);
    setAntiDpiSaving(true);
    try {
      await onSetAntiDpiSettings(params);
    } catch (err) {
      setAntiDpiError(err instanceof Error ? err.message : t('advanced.antiDpiError'));
    } finally {
      setAntiDpiSaving(false);
    }
  };

  React.useEffect(() => {
    setSelectedDnsPreset(savedDnsPreset);
  }, [savedDnsPreset]);

  React.useEffect(() => {
    setCustomDnsText(savedCustomDnsText);
  }, [savedCustomDnsText]);

  const activeLanIp = useMemo(
    () =>
      state.networkAdapters.find((a) => a.isUp && a.hasInternetAccess && a.ipAddress)?.ipAddress ??
      state.networkAdapters.find((a) => a.isUp && a.ipAddress)?.ipAddress ??
      null,
    [state.networkAdapters],
  );
  const effectiveMixedPort = state.mixedPort && state.mixedPort > 0 ? state.mixedPort : 28757;

  const handleDnsPresetChange = async (nextPreset: string) => {
    setDnsError(null);
    setSelectedDnsPreset(nextPreset);
    if (nextPreset === 'custom') {
      return;
    }
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ dnsPreset: nextPreset });
    } catch (err) {
      setSelectedDnsPreset(savedDnsPreset);
      setDnsError(err instanceof Error ? err.message : t('advanced.dnsApplyError'));
    } finally {
      setDnsSaving(false);
    }
  };

  const handleSaveCustomDns = async () => {
    const entries = customDnsText
      .split(/[\r\n,;]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (entries.length === 0) {
      setDnsError(t('advanced.customDnsEmptyError'));
      return;
    }
    setDnsError(null);
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ dnsPreset: 'custom', customDnsServers: entries });
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : t('advanced.dnsSaveError'));
    } finally {
      setDnsSaving(false);
    }
  };

  const handleRegionalDnsChange = async (nextRegional: string) => {
    setDnsError(null);
    setDnsSaving(true);
    try {
      await onSetDnsSettings({ regionalDnsPreset: nextRegional });
    } catch (err) {
      setDnsError(err instanceof Error ? err.message : t('advanced.regionalDnsError'));
    } finally {
      setDnsSaving(false);
    }
  };

  const categories = [
    { id: 0, label: t('settings.catGeneral') },
    { id: 1, label: t('settings.catAppearance') },
    { id: 2, label: t('settings.catSubscriptions') },
    { id: 3, label: t('settings.catRoutes') },
    { id: 5, label: t('advanced.title') },
    { id: 4, label: t('settings.catUpdates') },
  ];
  const dnsPresets: Record<string, string> = {
    auto: t('advanced.dnsPresetAuto'),
    cloudflare: t('advanced.dnsPresetCloudflare'),
    'cloudflare-dot': t('advanced.dnsPresetCloudflareDot'),
    google: t('advanced.dnsPresetGoogle'),
    quad9: t('advanced.dnsPresetQuad9'),
    adguard: t('advanced.dnsPresetAdguard'),
    custom: t('advanced.dnsPresetCustom'),
  };
  const enabledSummary = (items: (string | false | undefined)[]) =>
    items.filter(Boolean).join(' · ') || t('common.off');

  return (
    <div className="space-y-5 pb-8" data-settings-page={category}>
      <div>
        <h1 className="text-lg font-bold text-zinc-100">{t('settings.title')}</h1>
      </div>
      <nav className="categories">
        {categories.map(({ id, label }) => (
          <button key={id} data-settings-cat={id}
            aria-current={category === id ? 'page' : undefined}
            onClick={() => onCategory(id)}>
            {label}
          </button>
        ))}
      </nav>
      <div className="settings-group space-y-4" key={category}>
        {category === 1 && <Appearance />}
        {category === 0 && (
          <>
            <section className="general-app material" aria-label={t('settings.app')}>
              <div data-testid="language-card" className="preference-line" title={t('settings.languageSubtitle')}>
                <Languages size={17} aria-hidden />
                <h2>{t('settings.languageTitle')}</h2>
                <div
                  className="segmented shrink-0"
                  role="group"
                  aria-label={t('settings.languageGroupAria')}
                >
                  {SUPPORTED_LANGUAGES.map((code) => (
                    <button
                      key={code}
                      type="button"
                      data-testid={`language-option-${code}`}
                      aria-pressed={language === code}
                      disabled={savingLanguage}
                      onClick={() => void setLanguage(code)}
                    >
                      {LANGUAGE_META[code].nativeLabel}
                    </button>
                  ))}
                </div>
              </div>
              <label className="preference-line" title={t('settings.autostartWindowsDesc')}>
                <Power size={17} aria-hidden />
                <span>{t('settings.autostartWindows')}</span>
                <button className="cv-toggle" type="button" role="switch"
                  aria-label={t('settings.autostartWindows')} aria-checked={state.autostartEnabled}
                  onClick={() => onSetAutostart(!state.autostartEnabled, state.startMinimizedToTray)}>
                  <SwitchThumb checked={state.autostartEnabled} />
                </button>
              </label>
              <label className="preference-line" title={t('settings.autostartMinimizedDesc')}>
                <PanelBottomClose size={17} aria-hidden />
                <span>{t('settings.autostartMinimized')}</span>
                <button className="cv-toggle" type="button" role="switch"
                  aria-label={t('settings.autostartMinimized')} aria-checked={state.startMinimizedToTray}
                  onClick={() => onSetAutostart(state.autostartEnabled, !state.startMinimizedToTray)}>
                  <SwitchThumb checked={state.startMinimizedToTray} />
                </button>
              </label>
            </section>

            <section className="general-connection material" data-testid="connection-mode-card">
              <h2>{t('settings.connModeTitle')}</h2>
              <div className="connection-options">
                {(['Tun', 'SystemProxy'] as const).map((mode) => {
                  const tun = mode === 'Tun';
                  const selected = tun ? !isSystemProxy : isSystemProxy;
                  const Icon = tun ? Network : Globe;
                  return (
                    <button key={mode} type="button" className="connection-option"
                      data-testid={tun ? 'connection-mode-tun' : 'connection-mode-proxy'}
                      aria-pressed={selected} disabled={isBusyCore || (!tun && proxyModeBlockedByGuard)}
                      onClick={() => { if (!selected) void onSetConnectionMode(mode); }}>
                      <span className="mode-title">
                        <Icon size={16} aria-hidden />
                        {t(tun ? 'settings.connModeTun' : 'settings.connModeProxy')}
                        <span className="mode-indicator" aria-hidden>{selected && <Check size={12} strokeWidth={3} />}</span>
                      </span>
                      <span className="setting-hint">{t(tun ? 'settings.connModeTunDesc' : 'settings.connModeProxyDesc')}</span>
                    </button>
                  );
                })}
              </div>
              {state.coreRunning && isSystemProxy && state.systemProxyActive && state.systemProxyPort && (
                <div
                  data-testid="system-proxy-status-line"
                  className="px-3.5 py-2 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 flex items-center gap-2 text-xs text-zinc-300 tabular-nums"
                >
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>{t('settings.connModeProxyActive', { port: state.systemProxyPort })}</span>
                </div>
              )}

              {proxyModeBlockedByGuard && (
                <p className="text-xs text-zinc-400 leading-relaxed">
                  {t('settings.connModeProxyBlockedByGuard')}
                </p>
              )}
              <GuardCard state={state} onSnapshot={onSnapshot} />
            </section>
            <BackupCard state={state} onSnapshot={onSnapshot} />
          </>
        )}
        {category === 5 && (
          <section className="advanced-groups" data-testid="advanced-settings" aria-label={t('advanced.title')}>
            <SettingsFold id="dns" icon={Globe} title={t('advanced.dnsGroup')} hint={t('advanced.dnsHint')}
              status={enabledSummary([
                dnsPresets[savedDnsPreset] ?? savedDnsPreset,
                state.dnsFakeIpEnabled && 'Fake-IP',
              ])} warning={dnsError}>
              <div
                data-testid="advanced-dns-card"
                className="advanced-line space-y-3"
              >
                <div className="space-y-1">
                  <label
                    htmlFor="advanced-dns-preset"
                    className="block text-xs font-semibold text-zinc-200"
                  >
                    {t('advanced.dnsTitle')}
                  </label>
                  <p className="text-[12px] text-zinc-400 leading-relaxed">
                    {t('advanced.dnsDesc')}
                  </p>
                </div>

                <select
                  id="advanced-dns-preset"
                  aria-label={t('advanced.dnsSelectAria')}
                  data-testid="dns-preset-select"
                  disabled={dnsSaving}
                  value={selectedDnsPreset}
                  onChange={(e) => void handleDnsPresetChange(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer disabled:opacity-60"
                >
                  {Object.entries(dnsPresets).map(([value, name]) => (
                    <option key={value} value={value}>{name}</option>
                  ))}
                </select>

                {selectedDnsPreset === 'custom' && (
                  <div className="space-y-2 pt-0.5">
                    <textarea
                      aria-label={t('advanced.customDnsAria')}
                      data-testid="custom-dns-input"
                      rows={2}
                      value={customDnsText}
                      onChange={(e) => {
                        setCustomDnsText(e.target.value);
                        if (dnsError) setDnsError(null);
                      }}
                      placeholder={t('advanced.customDnsPlaceholder')}
                      className="w-full px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500 resize-y font-mono"
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[12px] text-zinc-400">
                        {t('advanced.customDnsHint')}
                      </span>
                      <button
                        type="button"
                        data-testid="custom-dns-save"
                        disabled={dnsSaving}
                        onClick={() => void handleSaveCustomDns()}
                        className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer disabled:opacity-50 shrink-0"
                      >
                        {dnsSaving ? t('common.applying') : t('advanced.customDnsApply')}
                      </button>
                    </div>
                  </div>
                )}

                {dnsError && (
                  <div
                    role="alert"
                    data-testid="custom-dns-error"
                    className="px-3 py-2 rounded-lg bg-[#1c1012] border border-red-900/50 text-[12px] text-red-200"
                  >
                    {dnsError}
                  </div>
                )}


              </div>
              {/* Fake-IP toggle */}
              <div className="flex items-center justify-between gap-4 advanced-line">
                <div className="space-y-1 min-w-0">
                  <h3 className="text-xs font-semibold text-zinc-200">{t('advanced.fakeIpTitle')}</h3>
                  <p id="fake-ip-help" className="text-[12px] text-zinc-400 leading-relaxed">
                    {t('advanced.fakeIpDesc')}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label={t('advanced.fakeIpTitle')}
                  aria-describedby="fake-ip-help"
                  aria-checked={Boolean(state.dnsFakeIpEnabled)}
                  onClick={() => onSetDnsFakeIp(!state.dnsFakeIpEnabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.dnsFakeIpEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                  }`}
                >
                  <SwitchThumb checked={Boolean(state.dnsFakeIpEnabled)} />
                </button>
              </div>
            </SettingsFold>

            <SettingsFold id="network" icon={Network} title={t('advanced.network')} hint={t('advanced.networkHint')}
              status={enabledSummary([state.chromeCompatibilityEnabled && 'Chrome', state.ipv6Enabled && 'IPv6',
                state.allowLanEnabled && 'LAN'])}
              warning={state.allowLanEnabled && state.guardEnabled ? t('advanced.lanGuardNote') : null}>
              <div className="flex items-center justify-between gap-4 advanced-line">
                <div className="space-y-1">
                  <h2 className="text-sm font-bold text-zinc-100">{t('settings.chromeTitle')}</h2>
                  <p className="text-xs text-zinc-400 leading-relaxed">{t('settings.chromeDesc')}</p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label={t('settings.chromeTitle')}
                  aria-checked={state.chromeCompatibilityEnabled}
                  onClick={() => onSetChromeCompatibility(!state.chromeCompatibilityEnabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.chromeCompatibilityEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                  }`}
                >
                  <SwitchThumb checked={state.chromeCompatibilityEnabled} />
                </button>
              </div>
              {/* IPv6 toggle */}
              <div className="flex items-center justify-between gap-4 advanced-line">
                <div className="space-y-1 min-w-0">
                  <h3 className="text-xs font-semibold text-zinc-200">{t('advanced.ipv6Title')}</h3>
                  <p id="ipv6-help" className="text-[12px] text-zinc-400 leading-relaxed">
                    {t('advanced.ipv6Desc')}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label={t('advanced.ipv6Title')}
                  aria-describedby="ipv6-help"
                  aria-checked={Boolean(state.ipv6Enabled)}
                  onClick={() => onSetIpv6Enabled(!state.ipv6Enabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.ipv6Enabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                  }`}
                >
                  <SwitchThumb checked={Boolean(state.ipv6Enabled)} />
                </button>
              </div>

              {/* Allow-LAN toggle */}
              <div className="advanced-line space-y-2.5">
                <div className="flex items-center justify-between gap-4">
                  <div className="space-y-1 min-w-0">
                    <h3 className="text-xs font-semibold text-zinc-200">{t('advanced.lanTitle')}</h3>
                    <p id="allow-lan-help" className="text-[12px] text-zinc-400 leading-relaxed">
                      {t('advanced.lanDesc')}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-label={t('advanced.lanAria')}
                    aria-describedby="allow-lan-help"
                    aria-checked={Boolean(state.allowLanEnabled)}
                    onClick={() => onSetAllowLan(!state.allowLanEnabled)}
                    className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                      state.allowLanEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                    }`}
                  >
                    <SwitchThumb checked={Boolean(state.allowLanEnabled)} />
                  </button>
                </div>

                {state.allowLanEnabled && (
                  <div
                    data-testid="allow-lan-address"
                    className="px-3 py-2 rounded-lg bg-[#141418] border border-zinc-800/80 text-[12px] text-zinc-300 tabular-nums"
                  >
                    {activeLanIp
                      ? t('advanced.lanAddressWithIp', { ip: activeLanIp, port: effectiveMixedPort })
                      : t('advanced.lanAddressPortOnly', { port: effectiveMixedPort })}
                  </div>
                )}

                {state.allowLanEnabled && state.guardEnabled && (
                  <div
                    data-testid="allow-lan-guard-note"
                    className="px-3 py-2 rounded-lg bg-[#18140d] border border-amber-800/60 flex items-start gap-2 text-[12px] text-amber-200/95 leading-relaxed"
                  >
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                    <span>{t('advanced.lanGuardNote')}</span>
                  </div>
                )}
              </div>
            </SettingsFold>

            <SettingsFold id="servers" icon={Server} title={t('advanced.servers')} hint={t('advanced.serversHint')}
              status={enabledSummary([state.autoPingEnabled && t('advanced.pingOn'), state.hideDeviceHwid && t('advanced.hwidHidden')])}>
              <div className="flex items-center justify-between gap-4 advanced-line">
                <div>
                  <div className="text-xs font-semibold text-zinc-200">{t('settings.autoPingSwitch')}</div>
                  <p className="text-xs text-zinc-400">{t('settings.autoPingSubtitle')}</p>
                  <div className="text-[12px] text-zinc-400">
                    {state.servers.length > 60
                      ? t('settings.autoPingLargeDesc')
                      : t('settings.autoPingSmallDesc')}
                    {state.autoPingEnabled && state.coreRunning && state.lastAutoPingAt && (
                      <div className="mt-1 tabular-nums">
                        {t('settings.autoPingLastRun', {
                          time: formatUpdatedTime(state.lastAutoPingAt, language),
                          count: state.lastAutoPingCount ?? 0,
                        })}
                      </div>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label={t('settings.autoPingSwitch')}
                  aria-checked={state.autoPingEnabled}
                  onClick={() => onSetAutoPing(!state.autoPingEnabled)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.autoPingEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                  }`}
                >
                  <SwitchThumb checked={state.autoPingEnabled} />
                </button>
              </div>
              {/* Hide x-hwid privacy toggle */}
              <div className="flex items-center justify-between gap-4 advanced-line">
                <div className="space-y-1 min-w-0">
                  <h3 className="text-xs font-semibold text-zinc-200">{t('advanced.hwidTitle')}</h3>
                  <p id="hide-hwid-help" className="text-[12px] text-zinc-400 leading-relaxed">
                    {t('advanced.hwidDesc')}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-label={t('advanced.hwidAria')}
                  aria-describedby="hide-hwid-help"
                  aria-checked={Boolean(state.hideDeviceHwid)}
                  onClick={() => onSetHideDeviceHwid(!state.hideDeviceHwid)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                    state.hideDeviceHwid ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                  }`}
                >
                  <SwitchThumb checked={Boolean(state.hideDeviceHwid)} />
                </button>
              </div>
            </SettingsFold>

            <SettingsFold id="antidpi" icon={ShieldCheck} title={t('advanced.antiDpiTitle')}
              hint={t('advanced.antiDpiHint')} warning={antiDpiError}
              status={enabledSummary([state.tlsFragmentEnabled && 'TLS', state.echEnabled && 'ECH', state.smuxEnabled && 'smux'])}>
              <div
                data-testid="advanced-antidpi-card"
                className="advanced-line space-y-3"
              >
                <p className="text-[12px] text-zinc-400 leading-relaxed">
                  {t('advanced.antiDpiDesc')}
                </p>
                {/* TLS ClientHello Fragmentation */}
                <div className="pt-2.5 border-t border-zinc-800/70 space-y-2.5">
                  <div className="flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-semibold text-zinc-200">
                        {t('advanced.tlsFragTitle')}
                      </div>
                      <p id="tls-fragment-help" className="text-[12px] text-zinc-400 leading-relaxed">
                        {t('advanced.tlsFragDesc')}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      data-testid="antidpi-tls-fragment-switch"
                      aria-label={t('advanced.tlsFragAria')}
                      aria-describedby="tls-fragment-help"
                      disabled={antiDpiSaving}
                      aria-checked={Boolean(state.tlsFragmentEnabled)}
                      onClick={() => void applyAntiDpi({ tlsFragmentEnabled: !state.tlsFragmentEnabled })}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border disabled:opacity-60 ${
                        state.tlsFragmentEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                      }`}
                    >
                      <SwitchThumb checked={Boolean(state.tlsFragmentEnabled)} />
                    </button>
                  </div>

                  {state.tlsFragmentEnabled && (
                    <div className="space-y-1.5">
                      <label
                        htmlFor="antidpi-tls-fragment-preset"
                        className="block text-[12px] font-medium text-zinc-300"
                      >
                        {t('advanced.tlsFragProfileLabel')}
                      </label>
                      <select
                        id="antidpi-tls-fragment-preset"
                        aria-label={t('advanced.tlsFragProfileAria')}
                        data-testid="antidpi-tls-fragment-preset"
                        disabled={antiDpiSaving}
                        value={state.tlsFragmentPreset || 'balanced'}
                        onChange={(e) => void applyAntiDpi({ tlsFragmentPreset: e.target.value })}
                        className="w-full px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer disabled:opacity-60"
                      >
                        <option value="balanced">{t('advanced.tlsFragBalanced')}</option>
                        <option value="aggressive">{t('advanced.tlsFragAggressive')}</option>
                        <option value="fast">{t('advanced.tlsFragFast')}</option>
                      </select>
                    </div>
                  )}
                </div>

                {/* ECH (Encrypted Client Hello) */}
                <div className="pt-2.5 border-t border-zinc-800/70 space-y-2.5">
                  <div className="flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-semibold text-zinc-200">
                        {t('advanced.echTitle')}
                      </div>
                      <p id="ech-help" className="text-[12px] text-zinc-400 leading-relaxed">
                        {t('advanced.echDesc')}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      data-testid="antidpi-ech-switch"
                      aria-label={t('advanced.echTitle')}
                      aria-describedby="ech-help"
                      disabled={antiDpiSaving}
                      aria-checked={Boolean(state.echEnabled)}
                      onClick={() => void applyAntiDpi({ echEnabled: !state.echEnabled })}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border disabled:opacity-60 ${
                        state.echEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                      }`}
                    >
                      <SwitchThumb checked={Boolean(state.echEnabled)} />
                    </button>
                  </div>

                  {state.echEnabled && (
                    <div className="space-y-1.5">
                      <label
                        htmlFor="antidpi-ech-query-input"
                        className="block text-[12px] font-medium text-zinc-300"
                      >
                        {t('advanced.echDomainLabel')}{' '}
                        <span className="text-zinc-500">· {t('common.optional')}</span>
                      </label>
                      <div className="flex items-center gap-2">
                        <input
                          id="antidpi-ech-query-input"
                          aria-label={t('advanced.echDomainLabel')}
                          data-testid="antidpi-ech-query-input"
                          type="text"
                          spellCheck={false}
                          value={echQueryInput}
                          onChange={(e) => {
                            setEchQueryInput(e.target.value);
                            if (antiDpiError) setAntiDpiError(null);
                          }}
                          placeholder={t('advanced.echDomainPlaceholder')}
                          className="flex-1 min-w-0 px-3 py-1.5 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs text-zinc-100 placeholder:text-zinc-500 font-mono"
                        />
                        <button
                          type="button"
                          data-testid="antidpi-ech-save"
                          disabled={antiDpiSaving}
                          onClick={() => void applyAntiDpi({ echEnabled: true, echQueryServerName: echQueryInput.trim() })}
                          className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-zinc-100 hover:bg-white text-zinc-950 transition-colors cursor-pointer disabled:opacity-50 shrink-0"
                        >
                          {t('common.apply')}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* smux (Stream Multiplexing) */}
                <div className="pt-2.5 border-t border-zinc-800/70 space-y-2.5">
                  <div className="flex items-center justify-between gap-4">
                    <div className="space-y-1 min-w-0">
                      <div className="text-xs font-semibold text-zinc-200">
                        {t('advanced.smuxTitle')}
                      </div>
                      <p id="smux-help" className="text-[12px] text-zinc-400 leading-relaxed">
                        {t('advanced.smuxDesc')}
                      </p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      data-testid="antidpi-smux-switch"
                      aria-label={t('advanced.smuxAria')}
                      aria-describedby="smux-help"
                      disabled={antiDpiSaving}
                      aria-checked={Boolean(state.smuxEnabled)}
                      onClick={() => void applyAntiDpi({ smuxEnabled: !state.smuxEnabled })}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border disabled:opacity-60 ${
                        state.smuxEnabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
                      }`}
                    >
                      <SwitchThumb checked={Boolean(state.smuxEnabled)} />
                    </button>
                  </div>

                  {state.smuxEnabled && (
                    <div className="space-y-2">
                      <select
                        aria-label={t('advanced.smuxProtocolAria')}
                        data-testid="antidpi-smux-protocol"
                        disabled={antiDpiSaving}
                        value={state.smuxProtocol || 'h2mux'}
                        onChange={(e) => void applyAntiDpi({ smuxProtocol: e.target.value })}
                        className="w-full px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer disabled:opacity-60"
                      >
                        <option value="h2mux">{t('advanced.smuxH2mux')}</option>
                        <option value="yamux">{t('advanced.smuxYamux')}</option>
                        <option value="smux">{t('advanced.smuxSmux')}</option>
                      </select>
                      <div className="flex flex-wrap items-center gap-4 pt-0.5 text-[12px] text-zinc-300">
                        <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                          <input
                            type="checkbox"
                            data-testid="antidpi-smux-padding"
                            disabled={antiDpiSaving}
                            checked={state.smuxPadding ?? true}
                            onChange={(e) => void applyAntiDpi({ smuxPadding: e.target.checked })}
                            className="rounded accent-zinc-200"
                          />
                          <span>{t('advanced.smuxPadding')}</span>
                        </label>
                        <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                          <input
                            type="checkbox"
                            data-testid="antidpi-smux-only-tcp"
                            disabled={antiDpiSaving}
                            checked={Boolean(state.smuxOnlyTcp)}
                            onChange={(e) => void applyAntiDpi({ smuxOnlyTcp: e.target.checked })}
                            className="rounded accent-zinc-200"
                          />
                          <span>{t('advanced.smuxOnlyTcp')}</span>
                        </label>
                      </div>
                    </div>
                  )}
                </div>

                {antiDpiError && (
                  <div
                    role="alert"
                    data-testid="antidpi-error"
                    className="px-3 py-2 rounded-lg bg-[#1c1012] border border-red-900/50 text-[12px] text-red-200"
                  >
                    {antiDpiError}
                  </div>
                )}
              </div>
            </SettingsFold>
          </section>
        )}
        {category === 2 && (
          <Profiles state={state} edit={editSubscription} busy={profileBusy}
            done={refreshDone} lastRefresh={lastRefresh}
            onOpenSubscriptionUrl={onOpenSubscriptionUrl} />
        )}
        {category === 4 && (
          <>
            <Diagnostics />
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
                    <h2 className="text-sm font-bold text-zinc-100">{t('updates.title')}</h2>
                    <p className="text-xs text-zinc-400">
                      {t('updates.currentVersion', { version: appUpdate.currentVersion })}
                      {appUpdate.checkedAt
                        ? t('updates.checkedAt', { time: formatUpdatedTime(appUpdate.checkedAt, language) })
                        : t('updates.manualCheck')}
                    </p>
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => void onCheckAppUpdate()}
                  disabled={isUpdateBusy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-200 border border-zinc-700/80 transition-colors cursor-pointer disabled:opacity-50"
                >
                  <RefreshGlyph busy={isCheckingUpdate} size={15} />
                  <span>{isCheckingUpdate ? t('updates.checking') : t('updates.checkBtn')}</span>
                </button>
              </div>

              {appUpdate.status === 'up_to_date' && (
                <div className="px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80 flex items-center gap-2 text-xs text-zinc-300">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>{t('updates.upToDate', { version: appUpdate.currentVersion })}</span>
                </div>
              )}

              {!isUpdateBusy && appUpdate.updateAvailable && (
                <div className="p-3.5 rounded-xl bg-[#16161d] border border-zinc-600/60 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <div className="text-xs font-bold text-zinc-100">
                        {t('updates.availableTitle', { version: appUpdate.latestVersion ?? '' })}
                      </div>
                      <div className="text-[11px] text-zinc-400">
                        {appUpdate.assetName || t('updates.defaultAssetName')}
                        {appUpdate.totalBytes > 0 ? ` · ${formatBytes(appUpdate.totalBytes, language)}` : ''}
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
                          {appUpdate.error ? t('updates.retryDownload') : t('updates.updateNow')}
                        </span>
                      </button>
                    </div>
                  </div>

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
                        ? t('updates.verifyingFile')
                        : stalled
                          ? t('updates.stalled')
                          : t('updates.downloading', { version: appUpdate.latestVersion ?? '' })}
                    </span>
                    <span className="shrink-0">
                      {appUpdate.totalBytes > 0
                        ? `${appUpdate.downloadProgress ?? 0}% · ${formatBytes(appUpdate.downloadedBytes, language)} / ${formatBytes(appUpdate.totalBytes, language)}`
                        : formatBytes(appUpdate.downloadedBytes, language)}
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
                  <RefreshGlyph busy size={14} />
                  <span>{t('updates.installing')}</span>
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
                      {t('updates.openGithub')}
                    </button>
                  )}
                </div>
              )}
            </div>
          </>
        )}
        {category === 3 && (
          <>
            <SmartRulesCard state={state} onSnapshot={onSnapshot} busy={isBusyCore}
              onSetProviderRules={onSetProviderRules} />
            <section className="space-y-3">
              <button type="button" className="service-card w-full px-5 py-4 flex items-center justify-between text-sm font-semibold"
                data-testid="scenarios" aria-expanded={scenarios} onClick={() => setScenarios(!scenarios)}>
                {t('start.scenarios')}<ChevronDown size={16} className={scenarios ? 'rotate-180' : ''} />
              </button>
              {scenarios && <>
              <SmartRulesCard regional state={state} onSnapshot={onSnapshot} busy={isBusyCore}
                onSetProviderRules={onSetProviderRules}>
                <div className="pt-2.5 border-t border-zinc-800/70 space-y-1.5">
                  <label
                    htmlFor="regional-dns-preset"
                    className="block text-[12px] font-semibold text-zinc-300"
                  >
                    {t('advanced.regionalDnsTitle')}
                  </label>
                  <p className="text-[12px] text-zinc-400 leading-relaxed">
                    {t('advanced.regionalDnsDesc')}
                  </p>
                  <select
                    id="regional-dns-preset"
                    aria-label={t('advanced.regionalDnsAria')}
                    data-testid="regional-dns-select"
                    disabled={dnsSaving}
                    value={state.regionalDnsPreset || 'none'}
                    onChange={(e) => void handleRegionalDnsChange(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] focus:border-zinc-500 focus:outline-none text-xs font-medium text-zinc-100 cursor-pointer disabled:opacity-60"
                  >
                    <option value="none">{t('advanced.regionalDnsUniversal')}</option>
                    <option value="ru">{t('advanced.regionalDnsRu')}</option>
                  </select>
                </div>
                {dnsError && <p role="alert" className="error-box">{dnsError}</p>}
              </SmartRulesCard>
            {/* Smart Calibration (collapsed by default) */}
            <div
              data-testid="smart-calibration-card"
              className="service-card overflow-hidden"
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
                      <div className="text-[11px] text-zinc-400 leading-relaxed">
                        {t('routes.googleAiAutoDesc')}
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
                              <RefreshGlyph busy size={14} />
                              <span className="text-zinc-200 tabular-nums">
                                {t('routes.googleAiProbing', { count: geminiCalibration.probedCount })}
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
                          ) : geminiCalibration.enabled && geminiCalibration.activeNode ? (
                            <>
                              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                              <div
                                className="truncate tabular-nums"
                                title={targetLabel(state.servers, geminiCalibration.activeNode)}
                              >
                                <span className="text-zinc-200 font-medium">{t('routes.googleAiWorking')}</span>
                                <span className="text-zinc-500"> · </span>
                                <span
                                  data-testid="gemini-active-node"
                                  className="text-zinc-100 font-medium"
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
                                <span className="text-zinc-400">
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
                            onClick={() => void onRunGeminiCalibration()}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold bg-[#18181c] hover:bg-[#222228] text-zinc-100 border border-zinc-700/80 transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed shrink-0"
                          >
                            <RefreshGlyph busy={isCalibratingGemini} size={15} />
                            <span>
                              {isCalibratingGemini ? t('routes.googleAiSearching') : t('routes.googleAiCheckBtn')}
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

            {/* FACEIT Gaming Routing (collapsed by default) */}
            <div
              ref={faceitCard}
              data-testid="faceit-routing-card"
              className="service-card overflow-hidden"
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
                          <option value="DIRECT">{t('common.directNoVpn')}</option>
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

              </>}
            </section>

            {/* Hidden Tunnels Archive (collapsed by default) */}
            <div className="route-archive overflow-hidden">
              <button
                type="button"
                aria-expanded={showArchive}
                onClick={() => setShowArchive((v) => !v)}
                className="w-full px-5 py-3.5 flex items-center justify-between gap-3 text-left hover:bg-[#15151a] transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-2.5">
                  <Archive className="w-4 h-4 text-zinc-500" />
                  <span className="text-xs font-medium text-zinc-400">
                    {t('routes.archiveTitle', { count: hiddenTunnels.length })}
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
                    <div className="py-2 text-xs text-zinc-500">{t('routes.archiveEmpty')}</div>
                  ) : (
                    hiddenTunnels.map((tunnel) => (
                      <div
                        key={tunnel.id}
                        className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-[#0c0c0f] border border-zinc-800/80"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <TunnelIcon icon={tunnel.icon} className="w-4 h-4 text-zinc-400 shrink-0" />
                          <span className="text-xs font-medium text-zinc-300 truncate">{tunnel.name}</span>
                        </div>

                        <button
                          type="button"
                          onClick={() => void onToggleHidden(tunnel)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-[#18181c] hover:bg-[#232329] text-zinc-200 border border-zinc-700/80 transition-colors cursor-pointer shrink-0"
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>{t('routes.archiveRestore')}</span>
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
});
