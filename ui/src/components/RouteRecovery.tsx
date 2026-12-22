import { useEffect, useState } from 'react';
import { ChevronRight } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import type { AppStateSnapshot, CountrySummary, RecoveryPolicy, RouteHealth, SubscriptionView } from '../types';
import { Dialog } from './Controls';
import { CountryFlag } from './CountryFlag';
import { requiresHop, serverId } from '../utils/servers';

export const noRecovery: RecoveryPolicy = { enabled: false, restricted: false, countries: [] };
export function recoveryForServer(policy: RecoveryPolicy = noRecovery, providerId?: string) {
  // A new provider starts with its own scope unless it was already approved.
  return providerId && policy.profileIds?.includes(providerId) ? policy : { ...policy, profileIds: null };
}
export const missingCountries = (policy: RecoveryPolicy) => policy.restricted && !policy.countries.length;
// Turning off the checkbox retains the country choice for next time, even
// if the user cleared the draft selection before unchecking it.
export function disabledRecovery(policy: RecoveryPolicy, previous = noRecovery): RecoveryPolicy {
  return { ...(missingCountries(policy) ? previous : policy), enabled: false };
}
export function excludedTarget(policy: RecoveryPolicy, country?: string, locked = false) {
  if (!policy.enabled || !policy.restricted || !country || !policy.countries.length || policy.countries.includes(country))
    return undefined;
  return locked ? 'recovery.lockedOutside' : 'recovery.outside';
}
export function mainCountry(state: AppStateSnapshot) {
  return state.mainSelectionMode === 'PinnedServer'
    ? state.servers.find(s => serverId(s) === state.mainPinnedServer)?.countryCode : state.mainCountryCode;
}

export function sourceIds(policy: RecoveryPolicy, state: AppStateSnapshot, pin?: string | null) {
  if (policy.profileIds) return policy.profileIds;
  const source = state.servers.find(s => serverId(s) === pin)?.providerId ?? /^cvpn-([0-9a-f]{32})-/.exec(pin ?? '')?.[1];
  if (source) return [source];
  const profiles = state.subscriptions ?? [];
  return !pin && profiles.length === 1 ? [profiles[0].id] : [];
}

function usable(profile?: SubscriptionView) {
  return profile?.enabled && !profile.needsSource && !profile.accessWithdrawn &&
    (!profile.storageStatus || profile.storageStatus === 'recovered');
}

function sourceChoices(policy: RecoveryPolicy, state: AppStateSnapshot, pin?: string | null) {
  const selected = sourceIds(policy, state, pin);
  const profiles = state.subscriptions ?? [];
  const sources = [...new Set([...profiles.map(p => p.id), ...selected])];
  // Even with failover off a country must have an approved source. An old
  // profile may no longer be present in the list of installed subscriptions.
  const editable = !pin && profiles.length > 0 && (sources.length > 1 || !selected.length);
  const unavailable = !profiles.some(p => usable(p) && selected.includes(p.id));
  return { selected, profiles, sources, editable, unavailable };
}

export function needsSource(policy: RecoveryPolicy, state: AppStateSnapshot, pin?: string | null) {
  return !!state.subscriptions?.length && !sourceIds(policy, state, pin).length;
}

export function RecoveryEdit({ value, countries, change, hideCheck = false, warning, state, pin }: {
  state: AppStateSnapshot;
  pin?: string | null;
  value: RecoveryPolicy;
  countries: CountrySummary[];
  change: (next: RecoveryPolicy) => void;
  hideCheck?: boolean;
  warning?: ReturnType<typeof excludedTarget>;
}) {
  const { t, getCountryName } = useI18n();
  const options = new Map(countries.filter(c => /^[A-Z]{2}$/.test(c.countryCode)).map(c => [c.countryCode, c]));
  const codes = [...new Set([...options.keys(), ...value.countries])];
  const { selected, profiles, sources, editable, unavailable } = sourceChoices(value, state, pin);
  return <div className="recovery-edit">
    {!hideCheck && <label>
      <input type="checkbox" checked={value.enabled}
        onChange={e => change({ ...value, enabled: e.target.checked })} />
      {t('recovery.title')}
    </label>}
    {(value.enabled || editable || hideCheck) && sources.length > 0 && <fieldset className="grid gap-1">
      <legend className={hideCheck && !value.enabled ? 'sr-only' : undefined}>{t('recovery.sources')}</legend>
      {sources.map(id => {
        const profile = profiles.find(p => p.id === id);
        const checked = selected.includes(id);
        return <label key={id}>
          <input type="checkbox" checked={checked} disabled={!checked && !usable(profile)}
            onChange={() => change({ ...value, profileIds: checked ? selected.filter(x => x !== id) : [...selected, id] })} />
          <span className="break-all">{profile?.title ?? t('recovery.removed')}
            {profile && !usable(profile) && ' · ' + t('recovery.inactiveSource')}</span>
        </label>;
      })}
      {!selected.length || unavailable ? <p role="alert">{t(selected.length ? 'recovery.unavailableSource' : 'recovery.needSource')}</p>
        : <p className="muted">{t('recovery.sourceHint')}</p>}
    </fieldset>}
    {value.enabled && <>
      <select aria-label={t('recovery.choose')} value={value.restricted ? 'strict' : 'any'}
        onChange={e => change({ ...value, restricted: e.target.value === 'strict' })}>
        <option value="any">{t('recovery.any')}</option>
        <option value="strict">{t('recovery.strict')}</option>
      </select>
      {value.restricted && <>
        <div className="recovery-countries">
          {codes.map(code => {
            const checked = value.countries.includes(code);
            const c = options.get(code);
            return <label key={code}>
              <input type="checkbox" checked={checked}
                onChange={() => change({ ...value, countries: checked ? value.countries.filter(x => x !== code) : [...value.countries, code] })} />
              <CountryFlag code={code} />
              <span>{getCountryName(code, c?.countryNameRu ?? code)}
                {!c && <small className="block text-amber-300">{t('recovery.missing')}</small>}
              </span>
            </label>;
          })}
        </div>
        {missingCountries(value) ? <p role="alert" className="text-amber-300">{t('recovery.need')}</p>
          : warning ? <p role="status" className="text-amber-300">{t(warning)}</p>
          : <p className="muted">{t('recovery.notice')}</p>}
      </>}
    </>}
  </div>;
}

export function useRetryRecovery() {
  const [failed, setFailed] = useState(false);
  const retry = () => {
    setFailed(false);
    if (bridge.isNativeHost) void bridge.retryRoutes().catch(() => setFailed(true));
  };
  return { retry, failed };
}

export function RetryRecovery({ primary = false }: { primary?: boolean }) {
  const { t } = useI18n();
  const { retry, failed } = useRetryRecovery();
  return <>
    <button className={primary ? "primary" : "soft"} type="button" onClick={retry}>{t('recovery.retry')}</button>
    {failed && <span role="alert">{t('app.commandFailed')}</span>}
  </>;
}

export function RecoveryNotice({ health, showRetry = true }: { health?: RouteHealth; showRetry?: boolean }) {
  const { t } = useI18n();
  if (!health || health.state === 'verified') return null;
  const label = health.state === 'empty' ? (health.restricted ? 'recovery.empty' : 'recovery.blocked')
    : `recovery.${health.state}` as const;
  return <div role="status" className="recovery-notice">
    <span>{t(label)}</span>
    {showRetry && health.state !== 'checking' && <RetryRecovery />}
  </div>;
}

export function MainRecovery({ state, sync }: { state: AppStateSnapshot; sync?: (s: AppStateSnapshot) => void }) {
  const { t } = useI18n();
  const policy = state.mainRecovery ?? noRecovery;
  const [edit, setEdit] = useState<RecoveryPolicy | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const pin = state.mainSelectionMode === 'PinnedServer' ? state.mainPinnedServer : null;
  const { editable, unavailable } = sourceChoices(policy, state, pin);
  const missingPin = !!pin && !state.servers.some(s => serverId(s) === pin);
  // New state snapshots arrive even for a ping. Reset a draft only on a real
  // change to this choice, so it cannot override a selection made in the tray.
  const baseline = JSON.stringify([state.mainSelectionMode, state.mainCountryCode, pin, missingPin, policy]);
  useEffect(() => { setEdit(null); setError(''); }, [baseline]);
  const chain = state.mainSelectionMode === 'PinnedServer' && requiresHop(state.servers, state.mainPinnedServer);
  const save = async (value: RecoveryPolicy) => {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      sync?.(bridge.isNativeHost ? await bridge.setMainRecovery(value) : { ...state, mainRecovery: value });
      setEdit(null);
    } catch (e) { setError(e instanceof Error ? e.message : t('app.commandFailed')); }
    finally { setBusy(false); }
  };
  return <div className="main-recovery">
    <label>
      <input type="checkbox" disabled={busy || chain || missingPin} checked={policy.enabled && !chain && !missingPin}
        onChange={e => e.target.checked ? setEdit({ ...policy, enabled: true }) : void save({ ...policy, enabled: false })} />
      {t('recovery.title')}
    </label>
    {chain && !missingPin && <small>{t('recovery.chain')}</small>}
    {missingPin ? <small>{t('recovery.restorePin')}</small> :
      editable && unavailable && <small>{t('recovery.unavailableSource')}</small>}
    {!missingPin && (policy.enabled || editable) &&
      <button type="button" className="inline-flex items-center gap-1" disabled={busy} onClick={() => setEdit(policy)}>
        {!policy.enabled || unavailable ? t('recovery.sources') : policy.restricted ? policy.countries.join(', ') : t('recovery.edit')} <ChevronRight size={14} />
      </button>}
    <RecoveryNotice health={state.routeHealth?.find(h => h.group === 'MAIN-VPN')} />
    {error && !edit && <p role="alert" className="error-box">{error}</p>}
    {edit && <Dialog title={t(edit.enabled ? 'recovery.title' : 'recovery.sources')} close={() => { if (!busy) { setEdit(null); setError(''); } }}>
      <RecoveryEdit state={state} pin={pin} hideCheck value={edit} countries={state.countries} change={setEdit}
        warning={excludedTarget(edit, mainCountry(state), chain)} />
      {error && <p role="alert" className="error-box">{error}</p>}
      <div className="mt-5 flex justify-end gap-3">
        <button className="soft" disabled={busy} onClick={() => { setEdit(null); setError(''); }}>{t('common.cancel')}</button>
        <button className="primary" disabled={busy || JSON.stringify(edit) === JSON.stringify(policy) || missingCountries(edit) || needsSource(edit, state, pin)} onClick={() => void save(edit)}>{t('common.save')}</button>
      </div>
    </Dialog>}
  </div>;
}
