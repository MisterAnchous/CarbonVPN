import { HelpButton } from './Diagnostics';
import { useEffect, useState } from 'react';
import { Power, Settings2, ShieldCheck } from 'lucide-react';
import type { AppStateSnapshot } from '../types';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { connection, nextSignIn } from '../power';
import { SiteHelp, type Assign } from './RouteTools';
import { Confirm } from './Controls';
import { RetryRecovery } from './RouteRecovery';
import { getRouteModeLabel } from '../utils/formatters';

export function SimpleHome({ mainRef, state, start, stop, busy, error, openProfiles, openSettings, openGuard, add, assign, undo }: {
  assign: Assign; undo: () => Promise<boolean>;
  mainRef: React.RefObject<HTMLElement | null>; state: AppStateSnapshot; start: () => void; stop: () => void; busy: boolean; error: string;
  openProfiles: () => void; openSettings: () => void; openGuard: () => void; add: () => void;
}) {
  const { t, language } = useI18n();
  const [help, setHelp] = useState(false);
  const [confirm, setConfirm] = useState(false);
  useEffect(() => setConfirm(false), [state.guardEnabled, state.mainVpnEnabled, state.coreRunning]);
  const health = state.routeHealth?.find(h => h.group === 'MAIN-VPN');
  const withdrawn = state.mainAccessWithdrawn ?? (!state.servers.length && state.subscriptions?.some(p => p.enabled && p.accessWithdrawn));
  const consent = !state.servers.length && state.subscriptions?.some(p => p.enabled && p.meta.hwidConsentNeeded);
  const deviceLimit = !state.servers.length && state.subscriptions?.some(p => p.enabled && p.meta.deviceLimitReached);
  const fresh = state.initialSetupPending && !state.subscriptions?.length;
  const { label, mode } = connection(state);
  const verified = (mode === 'mainOn' || mode === 'partial') && (health?.state === 'verified' || state.isPreviewMode || !bridge.isNativeHost)
    && (state.activeConnectionMode !== 'SystemProxy' || state.systemProxyActive);
  const active = state.coreRunning && state.mainVpnEnabled;
  const waiting = state.waitingForNetwork && !state.coreRunning;
  const starting = !state.coreRunning && (state.starting || waiting);
  const guardBlocked = state.guardEnabled && (state.guardState === 'locked' || state.guardState === 'error');
  const blocked = active && (state.mainBlocked || health?.state === 'empty');
  const needsProfile = withdrawn || !state.servers.length;
  const retrying = active && (health?.state === 'retrying' || health?.state === 'failed' || health?.state === 'offline');
  const checking = active && mode !== 'proxyInactive' && !guardBlocked && !verified && !blocked && !retrying && !state.mainDirect;
  const rules = state.tunnels.filter(r => r.enabled);
  const providerRules = state.providerRulesEnabled && state.subscriptions?.some(p => p.enabled && p.clashRules?.approved);
  const google = state.geminiCalibration?.enabled;
  const faceit = state.faceitMoscowWhitelistEnabled;
  const zapret = Boolean(state.zapret?.running);
  const message = error || (!starting && state.lastError);
  const tunnelsOnly = !state.mainVpnEnabled && !state.guardEnabled;
  const stopping = t(tunnelsOnly ? 'simple.stopTunnels' : 'simple.stop');
  const next = tunnelsOnly && state.autostartEnabled ? t('simple.nextTunnels') : nextSignIn(state);
  return <main ref={mainRef} className="simple-home" data-testid="simple-home">
    <div>
      <div className="simple-emblem" data-connected={verified && mode !== 'partial'}>
        {verified ? <ShieldCheck size={52} /> : <Power size={48} />}
      </div>
      <h1 aria-live="polite" aria-atomic="true">{mode === 'partial' || mode === 'proxyInactive' ? label : verified ? t('simple.ready') : waiting ? t('recovery.offline') : guardBlocked ? label :
        starting || checking || busy ? t('recovery.checking') :
        withdrawn ? t('profiles.noAccess') : blocked ? t(health?.restricted ? 'recovery.empty' : 'recovery.blocked') : fresh ? t('simple.noSubscription') : label}</h1>
      {verified && <p>{t('simple.confirmed')}{language === 'zh-CN' ? '' : ' '}{t(state.activeConnectionMode === 'SystemProxy' ? 'start.proxyOnly' : 'start.all')}</p>}
      {mode === 'partial' && <p role="status">{t('power.partialHint')}</p>}
      {mode === 'proxyInactive' && <p role="alert">{t('power.proxyHint')}</p>}
      {guardBlocked && <p data-guard-reason="">{t(state.guardState === 'error' ? 'guard.noticeError' : 'guard.noticeLocked')}</p>}
      {needsProfile && !fresh && <p className="muted">{t(deviceLimit ? 'help.device' : consent ? 'simple.consent' :
        withdrawn && active ? 'simple.resumeAfterCheck' : 'simple.notReady')}</p>}
      {starting ? <button className="primary" onClick={stop}>{t('recovery.cancelStart')}</button>
        : active && guardBlocked && !needsProfile ?
        <button className="primary" onClick={openGuard}>{t('simple.review')}</button>
        : blocked || retrying && needsProfile || state.suggestSystemProxyFallback ?
        <button className="primary" onClick={needsProfile || blocked ? openProfiles : openSettings}>
          {t(needsProfile ? 'simple.profiles' : blocked ? 'recovery.edit' : 'simple.review')}
        </button>
        : retrying ? <RetryRecovery primary /> : active ?
          <button className="primary" disabled={busy} onClick={() => setConfirm(true)}>
            {t(checking ? 'recovery.cancelStart' : 'simple.stop')}
          </button> :
          <button className="primary" disabled={busy} onClick={fresh ? add : needsProfile ? openProfiles : start}
            data-enable-main={tunnelsOnly && !fresh && !needsProfile || undefined}>
            {t(fresh ? 'start.add' : needsProfile ? 'simple.profiles' : tunnelsOnly ? 'power.enableMainVpn' : 'simple.connect')}
          </button>}
      {state.coreRunning && tunnelsOnly &&
        <button type="button" className="soft" data-stop-tunnels="" disabled={busy} onClick={() => setConfirm(true)}>
          {stopping}
        </button>}
      {waiting && <RetryRecovery />}
      {active && (blocked || retrying || guardBlocked) &&
        <button type="button" className="soft" disabled={busy} onClick={() => setConfirm(true)}>{t('simple.stop')}</button>}
      {message && <p role="alert" className="error-box" tabIndex={0}>{message}</p>}
      {(message || retrying || blocked || guardBlocked || waiting || state.recentIssue?.active) && <HelpButton />}
      {active && state.guardEnabled && !guardBlocked && <p className="muted">{t('simple.guardStop')}</p>}
      {!fresh && <>
        {!needsProfile && <button className="simple-profile" onClick={openProfiles}>{state.subscription.title || t('simple.profiles')}</button>}
        {(!active || verified) && <p className="muted" data-next-tunnels={tunnelsOnly && state.autostartEnabled || undefined}>{next}</p>}
        {verified && <button data-help="" className="simple-profile" onClick={() => setHelp(true)}>{t('route.help')}</button>}
        {help && <SiteHelp state={state} undo={undo} assign={assign} close={() => setHelp(false)} />}
      </>}
      {(rules.length > 0 || google || faceit || zapret || state.gameServer || state.ruDirect?.applied || state.adBlock?.applied || providerRules) &&
        <details className="simple-rules"><summary>{t(state.coreRunning ? 'simple.rules' : 'simple.savedRules')}</summary>
          {!state.coreRunning && <p>{t(state.guardEnabled ? 'recovery.guardStop' : 'simple.offRisk')}</p>}
          {rules.map(r => {
            const status = state.coreRunning ? state.tunnelStatuses?.[r.id] : undefined;
            const direct = status?.isDirect ?? (r.routeMode === 'Direct');
            return <p key={r.id} data-rule-direct={direct || undefined}>
              {r.name} · {getRouteModeLabel(direct ? 'Direct' : r.routeMode, language)}
              {direct && ' · ' + t('simple.directIp')}
              {status?.isBlockedKillSwitch && ' · ' + t('route.blockedResult')}
            </p>;
          })}
          {google && <p>{t('routes.googleAiTitle')} · {t('simple.google')}</p>}
          {faceit && <p>{t('routes.faceitTitle')} · {t('routes.faceitPriorityDesc')}</p>}
          {state.gameServer && <p>{t('game.applied')}</p>}
          {zapret && <p>{t(state.guardEnabled ? 'zap.guard' : 'zap.active')}{!state.guardEnabled && ' · ' + t('simple.risk')}</p>}
          {state.ruDirect?.applied && <p>{t('simple.ru')} · {t('simple.risk')}</p>}
          {state.adBlock?.applied && <p>{t('smartRules.adBlockTitle')}</p>}
          {providerRules && <p>{t('advanced.providerRulesTitle')}</p>}
        </details>}
      <button className="soft" data-testid="simple-settings" onClick={openSettings} disabled={busy}>
        <Settings2 size={16} />{t('settings.title')}
      </button>
      {confirm && <Confirm title={stopping} action={stopping}
        body={t(state.guardEnabled ? 'simple.guardAlert' : 'simple.stopRisk') + ' ' + nextSignIn(state)}
        close={() => setConfirm(false)} accept={() => { setConfirm(false); stop(); }} />}
    </div>
  </main>;
}
