import React, { useMemo, useState } from 'react';
import { Server, ShieldCheck, AlertTriangle, Globe, Network } from 'lucide-react';
import { useI18n } from '../i18n';
import { SwitchThumb } from '../motion';
import type { AntiDpiSettingsPayload, AppStateSnapshot } from '../types';
import { formatUpdatedTime } from '../utils/formatters';
import { SettingsFold } from './SettingsFold';
import type { DnsSettings } from './useDnsSettings';

export interface AdvancedSettingsProps {
  state: AppStateSnapshot;
  onSetChromeCompatibility: (enabled: boolean) => void;
  onSetDnsFakeIp: (enabled: boolean) => void;
  onSetIpv6Enabled: (enabled: boolean) => void;
  onSetAllowLan: (enabled: boolean) => void;
  onSetHideDeviceHwid: (enabled: boolean) => void;
  onSetAntiDpiSettings: (params: AntiDpiSettingsPayload) => Promise<void> | void;
  onToggleHotspotLte: (enabled: boolean, interfaceName?: string | null) => void;
  onSetAutoPing: (enabled: boolean) => void;
}

interface Props extends AdvancedSettingsProps {
  dns: DnsSettings;
  active: boolean;
}

export function AdvancedSettings({
  state,
  onSetChromeCompatibility,
  onSetDnsFakeIp,
  onSetIpv6Enabled,
  onSetAllowLan,
  onSetHideDeviceHwid,
  onSetAntiDpiSettings,
  onSetAutoPing,
  onToggleHotspotLte,
  dns,
  active,
}: Props) {
  const { t, language } = useI18n();
  const {
    savedDnsPreset, selectedDnsPreset, customDnsText, setCustomDnsText, dnsSaving, dnsError,
    setDnsError, handleRegionalDnsChange, handleDnsPresetChange, handleSaveCustomDns,
  } = dns;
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

  const activeLanIp = useMemo(
    () =>
      state.networkAdapters.find((a) => a.isUp && a.hasInternetAccess && a.ipAddress)?.ipAddress ??
      state.networkAdapters.find((a) => a.isUp && a.ipAddress)?.ipAddress ??
      null,
    [state.networkAdapters],
  );
  const effectiveMixedPort = state.mixedPort && state.mixedPort > 0 ? state.mixedPort : 28757;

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

  if (!active) return null;

  return (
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

          <p className="setting-hint">{t('route.dnsUndoHint')}</p>
          <button type="button" className="soft" data-dns-restore="" disabled={dnsSaving ||
            (selectedDnsPreset === 'auto' && savedDnsPreset === 'auto' && (state.regionalDnsPreset || 'none') === 'none')}
            onClick={() => void dns.restoreDnsDefaults()}>{t('route.dnsUndo')}</button>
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
                  className="px-3 py-1.5 rounded-xl text-xs font-semibold primary transition-colors cursor-pointer disabled:opacity-50 shrink-0"
                >
                  {dnsSaving ? t('common.applying') : t('advanced.customDnsApply')}
                </button>
              </div>
            </div>
          )}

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
        status={enabledSummary([state.hotspotLteMode && 'LTE', state.chromeCompatibilityEnabled && 'Chrome', state.ipv6Enabled && 'IPv6',
          state.allowLanEnabled && 'LAN'])}
        warning={state.allowLanEnabled && state.guardEnabled ? t('advanced.lanGuardNote') : null}>
        <div className="advanced-line" data-testid="hotspot-setting">
          <div className="flex items-center justify-between gap-4">
            <div className="space-y-1 min-w-0">
              <h2 className="font-bold text-zinc-100">{t('dashboard.lteTitle')}</h2>
              {state.servers.some(s => s.isLte) &&
                <p className="text-xs text-zinc-400 leading-relaxed" data-metered-permission="">{t('dashboard.ltePermission')}</p>}
              {state.hotspotLteMode && isDeadAdapterSelected &&
                <p className="text-xs text-zinc-400">{t(state.networkAdapters.length
                  ? 'dashboard.lteAdapterUnavailable' : 'dashboard.lteNoAdapters')}</p>}
            </div>
            <button
              type="button"
              role="switch"
              aria-label={t('dashboard.lteTitle')}
              aria-checked={state.hotspotLteMode}
              onClick={() => onToggleHotspotLte(!state.hotspotLteMode, selectedInterface || null)}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer border ${
                state.hotspotLteMode ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
              }`}
            >
              <SwitchThumb checked={state.hotspotLteMode} />
            </button>
          </div>
          {state.hotspotLteMode && state.networkAdapters.length > 0 && (
            <select
              value={selectedInterface}
              onChange={e => onToggleHotspotLte(true, e.target.value)}
              className="w-full mt-3 px-3 py-2 rounded-xl bg-[#141418] border border-[#2b2b33] text-xs font-medium text-zinc-100 cursor-pointer truncate"
              aria-label={t('dashboard.lteAdapterSelectTitle')}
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
          )}
        </div>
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
              {t('settings.autoPingScope')}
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
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold primary transition-colors cursor-pointer disabled:opacity-50 shrink-0"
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
  );
}
