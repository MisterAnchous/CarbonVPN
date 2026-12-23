import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Download, LoaderCircle, LockKeyhole, RotateCcw, Trash2 } from 'lucide-react';
import type { AppStateSnapshot } from '../types';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import { Dialog } from './Controls';
import { connection } from '../power';

const services = [[1, 'YouTube'], [2, 'Discord']] as const;

export function ZapretPanel({ state, update, openTunnels }: { openTunnels: () => void; state: AppStateSnapshot; update: (s: AppStateSnapshot) => void }) {
  const { t } = useI18n();
  const view = state.zapret;
  const [picked, setPicked] = useState((view?.preference ?? 0) & 3);
  const [confirm, setConfirm] = useState(0);
  const [auto, setAuto] = useState(true);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState(false);
  const [catalogError, setCatalogError] = useState(false);
  const [remove, setRemove] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const available = !!view?.available && !state.guardEnabled;
  const installing = busy === 'install' || view?.state === 'installing';
  useDeepSleepBlocker(!!busy || installing);
  const [checking, setChecking] = useState(bridge.isNativeHost);
  const [retry, setRetry] = useState(0);
  const conflicts = view?.conflicts ?? 0;
  // Only the two service bits belong to the picker. The strategy is internal.
  const running = (view?.running ?? 0) & 3;
  const vpn = connection(state);
  const usable = picked & ~conflicts;
  const blocked = (conflicts & 3) === 3;
  const showPicker = available && !!view?.installed;
  const showStatus = !available || !['off', 'ready', 'running', 'conflict'].includes(view?.state ?? '');
  const canDisable = !!running || !!view?.preference || view?.state === 'rollbackFailed' || view?.state === 'failed';
  useEffect(() => {
    if (!available || !bridge.isNativeHost) return;
    let mounted = true;
    setChecking(true);
    setError(false);
    bridge.zapret('status').then(s => {
      if (mounted) update(s);
    }).catch(() => { if (mounted) setError(true); })
      .finally(() => { if (mounted) setChecking(false); });
    return () => { mounted = false; };
  }, [available, retry]);
  useEffect(() => { setConfirm(0); }, [conflicts, picked, showPicker, running]);

  async function run(action: string, mode = 0, json?: string) {
    if (busy && action !== 'cancel') return;
    if (action !== 'cancel') setBusy(action);
    setError(false);
    setCatalogError(false);
    try {
      const next = await bridge.zapret(action, mode, json);
      update(next);
      if (action === 'disable' || mode) setPicked((next.zapret?.preference ?? 0) & 3);
      setRemove(false);
    } catch { setError(true); }
    finally { if (action !== 'cancel') setBusy(''); }
  }

  const checkFailed = error || ['failed', 'serviceFailed', 'filesBusy', 'serviceVersion', 'writeDenied'].includes(view?.state ?? '');
  if (view?.pendingAction) {
    const action = view.pendingAction;
    return <section className="tool-panel advanced-line zap-panel" data-testid="zapret-panel">
      <div className="zap-action">
        <p role="alert">{t(action === 'remove' ? 'zap.removePending' : 'zap.stopFailed')}</p>
        <button className="soft" disabled={!!busy} data-testid="zapret-disable" onClick={() => void run(action)}>
          <RotateCcw size={13} />{t(action === 'remove' ? 'zap.remove' : 'zap.disable')}
        </button>
      </div>
    </section>;
  }
  if (available && installing && !error) {
    return <section className="tool-panel advanced-line zap-panel" data-testid="zapret-panel" aria-busy="true">
      <div className="zap-action">
        <p className="flex items-center gap-2" role="status">
          <LoaderCircle size={15} className="animate-spin text-[var(--accent)]" aria-hidden />{t('zap.installing')}
        </p>
        <button className="soft" data-testid="zapret-cancel" onClick={() => void run('cancel')}>{t('common.cancel')}</button>
      </div>
    </section>;
  }
  // The disclosure measures its opening height on mount. Keep the last
  // confirmed controls in place during a refresh, without accepting actions.
  if (available && ((!showPicker && (checking || view?.state === 'checking')) || checkFailed)) {
    const reason = checking ? 'checking' : error ? 'failed' : view?.state;
    return <section className="tool-panel advanced-line zap-panel" data-testid="zapret-panel">
      <div className="zap-action">
        <p role="status">{t(`zap.${reason}` as TranslationKey)}</p>
        {!checking && <button className="soft" disabled={!!busy} data-testid="zapret-retry"
          onClick={() => setRetry(n => n + 1)}><RotateCcw size={13} />{t('common.retry')}</button>}
        {!checking && canDisable && <button className="soft" disabled={!!busy}
          data-testid="zapret-disable" onClick={() => void run('disable')}>{t('zap.disable')}</button>}
      </div>
    </section>;
  }
  return <section className="tool-panel advanced-line zap-panel" data-testid="zapret-panel"
    aria-busy={available && checking} inert={available && checking}>
    {showStatus && view?.state !== 'downloadFailed' && <p role="status">{t(`zap.${view?.state ?? 'unavailable'}` as TranslationKey)}</p>}
    {error && <p role="alert" className="error-box">{t('zap.failed')}</p>}
    {available && !view?.installed && <div className="zap-action">
      <p className="muted" role="status">{t(view?.state === 'downloadFailed' ? 'zap.downloadFailed' : 'zap.downloadInfo')}</p>
      <button className="primary" disabled={!!busy} onClick={() => void run('install')}>
        {view?.state === 'downloadFailed' ? <><RotateCcw size={14} />{t('common.retry')}</> :
          <><Download size={14} />{t('zap.install')}</>}
      </button>
    </div>}
    {showPicker && <>
      {!blocked && !running && <p>{t('zap.desc')}</p>}
      <div className="zap-services">
        {services.map(([flag, name]) => {
          const locked = !!(conflicts & flag);
          const active = !!(running & flag);
          const result = flag === 1 ? view.videoReachable : view.voiceReachable;
          return <label className="zap-service" key={flag} data-locked={locked}>
            {locked ? <LockKeyhole size={15} aria-hidden /> :
              <input type="checkbox" checked={!!(picked & flag)} disabled={!!busy}
                onChange={() => setPicked(picked ^ flag)} aria-label={name} />}
            <strong>{name}</strong>
            {locked ? <span className="muted">{t('zap.preserved')}</span> :
              active && <span className={result === false ? 'danger' : 'tool-ok'}>{result == null ? t('zap.active') : t(result ? 'zap.yes' : 'zap.no')}</span>}
          </label>;
        })}
      </div>
      {!!conflicts && <div className="zap-help">
        <p className="muted">{state.simpleMode ? t('zap.simpleConflict') : t('zap.conflict')}</p>
        <button type="button" disabled={!!busy} onClick={openTunnels} data-testid="zapret-tunnels">
          {t(state.simpleMode ? 'settings.catGeneral' : 'nav.tunnels')}<ArrowRight size={14} />
        </button>
      </div>}
      {(!blocked || canDisable) && <div className="flex flex-wrap gap-2">
        {!blocked && (!running || (usable !== 0 && usable !== running)) &&
          <button className="primary" disabled={!!busy || !usable} onClick={() => setConfirm(usable)}>
            {t(running ? 'common.apply' : 'zap.enable')}
          </button>}
        {!!running && <button className="soft" data-testid="zapret-test" disabled={!!busy} onClick={() => void run('test')}>
          {t('zap.test')}</button>}
        {canDisable && <button className="soft" data-testid="zapret-disable" disabled={!!busy}
          onClick={() => void run('disable')}>{t('zap.disable')}</button>}
      </div>}
      {!!confirm && confirm === usable && !busy && <Dialog title={t('zap.confirmTitle')} close={() => setConfirm(0)}>
        <p className="font-semibold">{services.filter(([bit]) => confirm & bit).map(([, name]) => name).join(' · ')}</p>
        <p className="muted mt-2">{t('zap.accept')}</p>
        <div className="flex justify-end gap-2 mt-5">
          <button className="soft" onClick={() => setConfirm(0)}>{t('common.cancel')}</button>
          <button className="primary" data-testid="zapret-allow" onClick={() => {
            setConfirm(0);
            void run(auto ? 'auto' : 'enable', confirm);
          }}>{t('zap.allow')}</button>
        </div>
      </Dialog>}
      {!!(running & 1) && state.coreRunning && state.mainVpnEnabled && !state.chromeCompatibilityEnabled &&
        <p className="muted" data-testid="zapret-chrome">
          {t(state.simpleMode ? 'zap.chromeSimple' : 'zap.chrome', { section: t('advanced.title'), network: t('advanced.network') })}
        </p>}
    </>}
    {!!busy && <div><button className="soft" onClick={() => void run('cancel')}>{t('common.cancel')}</button></div>}
    {canDisable && !showPicker &&
      <div><button className="soft" disabled={!!busy} onClick={() => void run('disable')}>{t('zap.disable')}</button></div>}
    {(view?.available || !!view?.preference) && <details className="zap-more">
      <summary>{t('zap.manage')}</summary>
      <div className="muted" data-testid="zapret-vpn">{vpn.mode === 'mainOn' ? t('zap.vpnOn') :
        vpn.mode === 'stopped' || vpn.mode === 'tunnelsOnly' ? t('zap.vpnOff') : vpn.label}</div>
      {showPicker && !blocked && !running && <>
        <label><input type="checkbox" checked={auto} disabled={!!busy} onChange={() => setAuto(!auto)} />
          {t('zap.automatic')}</label>
        {auto && <p className="muted">{t('zap.scope')}</p>}
      </>}
      <p className="muted">{t(running || view?.preference ? 'zap.catalogLocked' : 'zap.catalogInfo')}{!!view?.revision && ' · v' + view.revision}</p>
      <input hidden ref={file} type="file" accept=".json" onChange={async event => {
        const f = event.target.files?.[0];
        event.target.value = '';
        if (!f) return;
        try {
          if (f.size > 8192) throw Error();
          await run('update', 0, await f.text());
        } catch { setCatalogError(true); }
      }} />
      {catalogError && <p role="alert" data-testid="zapret-catalog-error">{t('zap.catalogFailed')}</p>}
      <div className="flex flex-wrap gap-2">
        <button className="soft" disabled={!!busy || !!running || !!view?.preference}
          onClick={() => file.current?.click()}>{t('zap.update')}</button>
        {view?.canRollback && <button className="soft" disabled={!!busy || !!running || !!view.preference}
          onClick={() => void run('rollback')}><RotateCcw size={15} />{t('zap.rollback')}</button>}
        {view?.installed && <button className="soft" disabled={!!busy} onClick={() => remove ? void run('remove') : setRemove(true)}>
          <Trash2 size={15} />{t(remove ? 'zap.confirm' : 'zap.remove')}</button>}
        {remove && <button className="soft" onClick={() => setRemove(false)}>{t('common.cancel')}</button>}
      </div>
    </details>}
  </section>;
}
