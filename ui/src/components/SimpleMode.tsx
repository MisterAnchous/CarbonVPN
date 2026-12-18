import { useState } from 'react';
import { Power, Settings2, ShieldCheck } from 'lucide-react';
import type { AppStateSnapshot } from '../types';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import { connection } from '../power';
import { Dialog } from './Controls';
import { RecoveryEdit, RetryRecovery, disabledRecovery, excludedTarget, mainCountry, missingCountries, noRecovery } from './RouteRecovery';
import { requiresHop } from '../utils/servers';

type Props = { state: AppStateSnapshot; update: (s: AppStateSnapshot) => void };

export function SimpleSetup({ state, update, close }: Props & { close: () => void }) {
  useDeepSleepBlocker(true);
  const { t } = useI18n();
  const [manual, setManual] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [autostart, setAutostart] = useState(state.autostartEnabled);
  const [auto, setAuto] = useState<boolean>();
  const [policy, setPolicy] = useState(state.mainRecovery ?? noRecovery);
  const [direct, setDirect] = useState(!!state.ruDirect?.enabled);
  const conflict = !['off', 'current'].includes(state.autostartStatus ?? 'off');
  const startup = t(state.mainVpnEnabled ? 'simple.startup' : 'simple.startupWithMain');
  const chain = state.mainSelectionMode === 'PinnedServer' && requiresHop(state.servers, state.mainPinnedServer);
  const links = state.subscriptions?.filter(p => p.enabled && !p.isLocal && !p.needsSource) ?? [];
  const invalid = manual ? policy.enabled && missingCountries(policy) : conflict;
  async function apply() {
    if (busy || invalid) return;
    setBusy(true);
    setError('');
    try {
      const request = manual ? { enabled: true, autostart, autoUpdate: auto, ruDirect: direct,
        recovery: chain ? undefined : policy.enabled ? policy : disabledRecovery(policy, state.mainRecovery) } : { enabled: true, express: true };
      update(bridge.isNativeHost ? await bridge.setSimpleMode(request) :
        { ...state, simpleMode: true, mainVpnEnabled: state.mainVpnEnabled || !manual || autostart,
          mainRecovery: manual ? request.recovery ?? state.mainRecovery : { ...policy, enabled: !chain } });
      close();
    } catch (e) { setError(e instanceof Error ? e.message : t('app.commandFailed')); }
    finally { setBusy(false); }
  }
  return <Dialog title={t('simple.title')} close={() => { if (!busy) close(); }}>
    <div className="simple-setup">
      <p className="muted">{t('simple.hint')}</p>
      <div className="simple-choice">
        <button aria-pressed={!manual} onClick={() => setManual(false)}>{t('simple.express')}</button>
        <button aria-pressed={manual} onClick={() => setManual(true)}>{t('simple.manual')}</button>
      </div>
      {manual ? <>
        <label><input type="checkbox" checked={autostart} disabled={conflict}
          onChange={e => setAutostart(e.target.checked)} />{startup}</label>
        {!!links.length && <label><input type="checkbox"
          ref={node => { if (node) node.indeterminate = auto == null && links.some(p => p.autoUpdate) && !links.every(p => p.autoUpdate); }}
          checked={auto ?? links.every(p => p.autoUpdate)}
          onChange={e => setAuto(e.target.checked)} />{t('simple.auto')}</label>}
        {!chain && <RecoveryEdit countries={state.countries} change={setPolicy} value={policy}
          warning={excludedTarget(policy, mainCountry(state))} />}
        <label><input type="checkbox" checked={direct && !state.guardEnabled} disabled={state.guardEnabled}
          onChange={e => setDirect(e.target.checked)} />{t('simple.ru')}</label>
        <p className="muted">{t(state.guardEnabled ? 'simple.guard' : 'simple.risk')}</p>
      </> : <>
        <ul className="space-y-2 list-disc pl-5">
          <li>{startup}</li>
          {!!links.length && <li>{t('simple.auto')}</li>}
          {!chain && <li>{t('recovery.title')} · {state.mainRecovery?.restricted ?
            state.mainRecovery.countries.join(', ') : t('recovery.any')}</li>}
        </ul>
        <p className="muted">{t('simple.preserve')}</p>
        {conflict && <p className="error-box" role="alert">{t('simple.startupConflict')}</p>}
      </>}
      {chain && <p className="muted">{t('recovery.chain')}</p>}
      {error && <p role="alert" className="error-box">{error}</p>}
      <div className="flex flex-wrap gap-2 justify-end">
        <button className="soft" disabled={busy} onClick={close}>{t('common.cancel')}</button>
        <button className="primary" disabled={invalid || busy} onClick={() => void apply()}>
          {t(busy ? 'common.applying' : 'simple.enable')}
        </button>
      </div>
    </div>
  </Dialog>;
}

export function SimpleHome({ state, update, start, stop, busy, error, openProfiles }: Props & {
  start: () => void; stop: () => void; busy: boolean; error: string; openProfiles: () => void;
}) {
  const { t } = useI18n();
  const [saving, setSaving] = useState(false);
  const [failure, setFailure] = useState('');
  const health = state.routeHealth?.find(h => h.group === 'MAIN-VPN');
  const consent = state.subscriptions?.some(p => p.enabled && p.meta.hwidConsentNeeded);
  const needsProfile = consent || !state.servers.length;
  const { label, mode } = connection(state);
  const verified = mode === 'mainOn' && (health?.state === 'verified' || state.isPreviewMode || !bridge.isNativeHost);
  const checking = mode === 'mainOn' && !verified;
  const active = state.coreRunning && state.mainVpnEnabled;
  const waiting = state.waitingForNetwork && !state.coreRunning;
  const exit = async (profiles = false) => {
    setSaving(true);
    try {
      update(bridge.isNativeHost ? await bridge.setSimpleMode({ enabled: false }) : { ...state, simpleMode: false });
      if (profiles) openProfiles();
    } catch (e) { setFailure(e instanceof Error ? e.message : t('app.commandFailed')); }
    finally { setSaving(false); }
  };
  return <main className="simple-home" data-testid="simple-home">
    <div>
      <div className="simple-emblem" data-connected={verified}>
        {verified ? <ShieldCheck size={52} /> : <Power size={48} />}
      </div>
      <h1 role="status">{verified ? t('simple.ready') : checking || busy ? t('recovery.checking') :
        active && health?.state === 'empty' ? t(health.restricted ? 'recovery.empty' : 'recovery.blocked') : label}</h1>
      {(active || waiting) && state.guardEnabled &&
        <p className="muted">{t(waiting ? 'power.internetBlocked' : 'simple.guardStop')}</p>}
      {(failure || error || (!waiting && state.lastError)) && <p role="alert" className="error-box">{failure || error || state.lastError}</p>}
      {needsProfile && <p className="muted">{t(consent ? 'simple.consent' : 'simple.notReady')}</p>}
      {(!needsProfile || active || waiting) && <button className="primary" disabled={busy || saving}
        onClick={active || waiting ? stop : start}>{t(waiting ? 'recovery.cancelStart' : active ? 'simple.stop' : 'simple.connect')}</button>}
      {needsProfile && <button className={active || waiting ? 'soft' : 'primary'} onClick={() => void exit(true)} disabled={saving}>{t('simple.profiles')}</button>}
      {(waiting || active && health && health.state !== 'verified' && health.state !== 'checking') &&
        <RetryRecovery />}
      <button className="soft" onClick={() => void exit()} disabled={saving || busy}>
        <Settings2 size={16} />{t('simple.exit')}
      </button>
    </div>
  </main>;
}
