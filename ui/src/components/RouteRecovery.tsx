import { useState } from 'react';
import { ChevronRight } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import type { AppStateSnapshot, CountrySummary, RecoveryPolicy, RouteHealth } from '../types';
import { Dialog } from './Controls';
import { CountryFlag } from './CountryFlag';
import { requiresHop, serverId } from '../utils/servers';

export const noRecovery: RecoveryPolicy = { enabled: false, restricted: false, countries: [] };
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

export function RecoveryEdit({ value, countries, change, hideCheck = false, warning }: {
  value: RecoveryPolicy;
  countries: CountrySummary[];
  change: (next: RecoveryPolicy) => void;
  hideCheck?: boolean;
  warning?: ReturnType<typeof excludedTarget>;
}) {
  const { t, getCountryName } = useI18n();
  const options = new Map(countries.filter(c => /^[A-Z]{2}$/.test(c.countryCode)).map(c => [c.countryCode, c]));
  const codes = [...new Set([...options.keys(), ...value.countries])];
  return <div className="recovery-edit">
    {!hideCheck && <label>
      <input type="checkbox" checked={value.enabled}
        onChange={e => change({ ...value, enabled: e.target.checked })} />
      {t('recovery.title')}
    </label>}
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

export function RetryRecovery() {
  const { t } = useI18n();
  const [failed, setFailed] = useState(false);
  return <>
    <button className="soft" type="button" onClick={() => {
      setFailed(false);
      if (bridge.isNativeHost) void bridge.retryRoutes().catch(() => setFailed(true));
    }}>{t('recovery.retry')}</button>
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
      <input type="checkbox" disabled={busy || !!chain} checked={policy.enabled && !chain}
        onChange={e => e.target.checked ? setEdit({ ...policy, enabled: true }) : void save({ ...policy, enabled: false })} />
      {t('recovery.title')}
    </label>
    {chain && <small>{t('recovery.chain')}</small>}
    {policy.enabled && (!chain || policy.restricted) &&
      <button type="button" className="inline-flex items-center gap-1" disabled={busy} onClick={() => setEdit(policy)}>
        {policy.restricted ? policy.countries.join(', ') : t('recovery.edit')} <ChevronRight size={14} />
      </button>}
    <RecoveryNotice health={state.routeHealth?.find(h => h.group === 'MAIN-VPN')} />
    {error && !edit && <p role="alert" className="error-box">{error}</p>}
    {edit && <Dialog title={t('recovery.title')} close={() => { if (!busy) { setEdit(null); setError(''); } }}>
      <RecoveryEdit hideCheck value={edit} countries={state.countries} change={setEdit}
        warning={excludedTarget(edit, mainCountry(state), chain)} />
      {error && <p role="alert" className="error-box">{error}</p>}
      <div className="mt-5 flex justify-end gap-3">
        <button className="soft" disabled={busy} onClick={() => { setEdit(null); setError(''); }}>{t('common.cancel')}</button>
        <button className="primary" disabled={busy || missingCountries(edit)} onClick={() => void save(edit)}>{t('common.save')}</button>
      </div>
    </Dialog>}
  </div>;
}
