import { useEffect, useRef, useState } from 'react';
import { Download, ExternalLink, RotateCcw, Trash2 } from 'lucide-react';
import type { AppStateSnapshot } from '../types';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import { connection } from '../power';

const services = [[1, 'YouTube'], [2, 'Discord']] as const;

export function ZapretPanel({ state, update }: { state: AppStateSnapshot; update: (s: AppStateSnapshot) => void }) {
  const { t } = useI18n();
  const view = state.zapret;
  const [picked, setPicked] = useState(((view?.preference ?? 0) & 3) || 3);
  const [consent, setConsent] = useState(false);
  const [auto, setAuto] = useState(true);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState(false);
  const [remove, setRemove] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  useDeepSleepBlocker(!!busy);
  const available = !!view?.available && !state.guardEnabled;
  const conflicts = view?.conflicts ?? 0;
  const running = view?.running ?? 0;
  const vpn = connection(state);
  const usable = picked & ~conflicts;
  const active = services.filter(([flag]) => running & flag).map(([, name]) => name);
  useEffect(() => {
    if (!available || !bridge.isNativeHost) return;
    let mounted = true;
    bridge.zapret('status').then(s => { if (mounted) update(s); }).catch(() => { if (mounted) setError(true); });
    return () => { mounted = false; };
  }, [available]);
  useEffect(() => { setConsent(false); }, [conflicts, picked, available]);

  async function run(action: string, mode = 0, json?: string) {
    if (busy && action !== 'cancel') return;
    if (action !== 'cancel') setBusy(action);
    setError(false);
    try {
      update(await bridge.zapret(action, mode, json));
      if (mode || action === 'disable') setConsent(false);
      setRemove(false);
    } catch { setError(true); }
    finally { if (action !== 'cancel') setBusy(''); }
  }

  return <section className="material tool-panel" data-testid="zapret-panel">
    <div className="flex items-center justify-between gap-3 flex-wrap">
      <h2>zapret 2</h2>
      <span className="muted">{vpn.mode === 'mainOn' ? t('zap.vpnOn') :
        vpn.mode === 'stopped' || vpn.mode === 'tunnelsOnly' ? t('zap.vpnOff') : vpn.label}</span>
    </div>
    <p className="muted">{t('zap.desc')}</p>
    {available && !!((usable | running) & 1) && state.coreRunning && state.mainVpnEnabled && !state.chromeCompatibilityEnabled &&
      <p className="muted" data-testid="zapret-chrome">
        {t('zap.chrome', { section: t('advanced.title'), network: t('advanced.network') })}
      </p>}
    <p role="status">{t(('zap.' + (view?.state ?? 'unavailable')) as TranslationKey)}</p>
    {!!active.length && <p className="tool-ok">{t('zap.active')} · {active.join(' + ')}</p>}
    {error && <p role="alert" className="error-box">{t('zap.failed')}</p>}
    {available && <>
      {!view?.installed && <>
        <p className="muted">{t('zap.downloadInfo')}</p>
        <div><button className="primary" disabled={!!busy} onClick={() => void run('install')}>
          <Download size={15} />{t('zap.install')}</button></div>
      </>}
      <div className="tool-options">
        {services.map(([flag, name]) =>
          <label key={name}><input type="checkbox" checked={!!(picked & flag) && !(conflicts & flag)}
            disabled={!!busy || !!(conflicts & flag)} onChange={() => setPicked(picked ^ flag)} />
            {name}{!!(conflicts & flag) && <span className="muted">{t('zap.preserved')}</span>}
          </label>)}
      </div>
      {view?.installed && <>
        <label><input type="checkbox" checked={auto} disabled={!!busy} onChange={() => setAuto(!auto)} />
          {t('zap.automatic')}</label>
        <label><input type="checkbox" checked={consent} disabled={!!busy || !usable}
          onChange={() => setConsent(!consent)} />{t('zap.accept')}</label>
        <div className="flex flex-wrap gap-2">
          <button className="primary" disabled={!!busy || !consent || !usable}
            onClick={() => void run(auto ? 'auto' : 'enable', usable)}>{t(running ? 'common.apply' : 'zap.enable')}</button>
          {!!running && <button className="soft" disabled={!!busy} onClick={() => void run('test')}>
            <ExternalLink size={15} />{t('zap.test')}</button>}
        </div>
        {services.map(([flag, name]) => {
          const result = flag === 1 ? view.videoReachable : view.voiceReachable;
          return result == null ? null : <p key={name}>{name} · {t(result ? 'zap.yes' : 'zap.no')}</p>;
        })}
        <p className="muted">{t('zap.scope')}</p>
      </>}
    </>}
    {!!busy && <div><button className="soft" onClick={() => void run('cancel')}>{t('common.cancel')}</button></div>}
    {(!!running || !!view?.preference || view?.state === 'rollbackFailed' || view?.state === 'failed') &&
      <div><button className="soft" disabled={!!busy} onClick={() => void run('disable')}>{t('zap.disable')}</button></div>}
    {(view?.available || !!view?.preference) && <details>
      <summary>{t('zap.manage')} · {view?.revision ?? 0}</summary>
      <p className="muted">{t('zap.catalogInfo')}</p>
      <input hidden ref={file} type="file" accept=".json" onChange={async event => {
        const f = event.target.files?.[0];
        event.target.value = '';
        if (!f) return;
        try {
          if (f.size > 8192) throw Error();
          await run('update', 0, await f.text());
        } catch { setError(true); }
      }} />
      <div className="flex flex-wrap gap-2">
        <button className="soft" disabled={!!busy || !!running || !!view?.preference}
          onClick={() => file.current?.click()}>{t('zap.update')}</button>
        {view?.canRollback && <button className="soft" disabled={!!busy || !!running || !!view.preference}
          onClick={() => void run('rollback')}><RotateCcw size={15} />{t('zap.rollback')}</button>}
        <button className="soft" disabled={!!busy} onClick={() => remove ? void run('remove') : setRemove(true)}>
          <Trash2 size={15} />{t(remove ? 'zap.confirm' : 'zap.remove')}</button>
        {remove && <button className="soft" onClick={() => setRemove(false)}>{t('common.cancel')}</button>}
      </div>
    </details>}
  </section>;
}
