import { useEffect, useRef, useState } from 'react';
import { ArrowRight, ShieldCheck } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot, VpsResult } from '../types';
import { Dialog } from './Controls';

export function VpsWizard({ state, close }: { state: AppStateSnapshot; close: () => void }) {
  const { t } = useI18n();
  const [view, setView] = useState<VpsResult>({ state: 'host' });
  const [host, setHost] = useState('');
  const [country, setCountry] = useState('');
  const [port, setPort] = useState('22');
  const [mine, setMine] = useState(false);
  const [fingerprint, setFingerprint] = useState('');
  const [busy, setBusy] = useState('');
  const [remove, setRemove] = useState(false);
  const password = useRef<HTMLInputElement>(null);
  const [hasPassword, setHasPassword] = useState(false);
  const session = useRef(false);
  const stage = view.state;
  const verified = !!view.fingerprint && view.fingerprint === fingerprint.trim();
  const done = !['host', 'fingerprint', 'ready', 'preview'].includes(stage);
  const success = stage === 'saved' || stage === 'removed';
  const unavailable = state.isPreviewMode || state.isSelfTestMode || !bridge.isNativeHost;
  useDeepSleepBlocker(true);
  useEffect(() => () => {
    if (session.current) void bridge.personalServer('cancel').catch(() => undefined);
  }, []);

  async function act(action: string) {
    if (busy) return;
    setBusy(action);
    session.current = true;
    try {
      const details = action === 'fingerprint' ? { address: host.trim(), country, port: Number(port) }
        : action === 'inspect' ? { fingerprint: fingerprint.trim(), password: password.current?.value } : undefined;
      const task = bridge.personalServer(action, view.token, details);
      if (password.current) password.current.value = '';
      if (details) details.password = undefined;
      setHasPassword(false);
      const result = await task;
      session.current = !!result.token;
      setRemove(false);
      setView(result);
    } catch { setView({ state: 'ssh' }); }
    finally { setBusy(''); }
  }

  function cancel() {
    if (busy) {
      void bridge.personalServer('cancel').catch(() => undefined);
      return;
    }
    if (session.current) void act('cancel');
    else close();
  }

  const check = (v?: boolean | null) => t(v ? 'vps.passed' : 'vps.notPassed');
  const profile = (name: string, web?: boolean | null, udp?: boolean | null) => web == null ? null :
    <div className="vps-protocol"><b>{name}</b>
      <span className={web ? 'tool-ok' : ''}>HTTPS · {check(web)}</span>
      <span className={udp ? 'tool-ok' : ''}>UDP · {check(udp)}</span></div>;

  return <Dialog title={t('vps.title')} close={cancel}>
    <div className="tool-panel vps-wizard" data-testid="vps-wizard">
      {stage === 'host' && <>
        <p>{t('vps.intro')}</p>
        <div className="tool-fields">
          <label>{t('vps.address')}<input value={host} maxLength={15} autoComplete="off"
            placeholder="192.0.2.1" onChange={e => setHost(e.target.value)} disabled={!!busy} /></label>
          <label>SSH<input value={port} inputMode="numeric" maxLength={5} disabled={!!busy}
            onChange={e => setPort(e.target.value.replace(/\D/g, ''))} /></label>
          <label>{t('vps.country')}<input value={country} maxLength={2} placeholder="RU"
            disabled={!!busy} onChange={e => setCountry(e.target.value.replace(/[^a-z]/gi, '').toUpperCase())} /></label>
        </div>
        <p className="muted">{t('vps.regionHint')}</p>
        <label><input type="checkbox" checked={mine} onChange={() => setMine(!mine)} disabled={!!busy} />{t('vps.owner')}</label>
        {unavailable && <p className="muted">{t('vps.unavailable')}</p>}
      </>}
      {stage === 'fingerprint' && <>
        <p>{t('vps.verify')}</p>
        <code className="vps-key" dir="ltr">{view.fingerprint}</code>
        <label className="tool-field">{t('vps.hostKey')}
          <input value={fingerprint} autoComplete="off" disabled={!!busy} spellCheck={false} maxLength={64}
            onChange={e => { setFingerprint(e.target.value); setHasPassword(false); }} placeholder="SHA256:…" /></label>
        {fingerprint.trim().length >= 50 && !verified && <p className="error-box">{t('vps.mismatch')}</p>}
        {verified && <>
          <span className="tool-ok flex items-center gap-2"><ShieldCheck size={16} />{t('vps.verified')}</span>
          <label className="tool-field">{t('vps.password')}<input ref={password} type="password" maxLength={1024}
            autoComplete="new-password" disabled={!!busy} onChange={e => setHasPassword(!!e.target.value.length)} /></label>
          <p className="muted">{t('vps.privacy')}</p>
        </>}
      </>}
      {stage === 'ready' && <>
        <strong>{host} · Debian 12 x64</strong>
        <p>{t('vps.memory', { ram: view.memoryMb ?? 0, disk: view.freeMb ?? 0 })}</p>
        <p>{t(view.existing ? 'vps.owned' : 'vps.installInfo')}</p>
        <p className="muted">{t('vps.checkInfo')}</p>
        <p className="muted">{t('vps.cost')}</p>
        {remove && <p role="alert" className="error-box">{t('vps.removeWarning')}</p>}
      </>}
      {(stage === 'preview' || stage === 'probe') && <>
        <strong>{t('vps.result', { count: view.count ?? 0 })}</strong>
        {profile('VLESS · REALITY', view.tcp, view.tcpUdp)}
        {profile('Hysteria 2', view.quic, view.quicUdp)}
        {!!view.serviceMb && <p className="muted">{t('vps.serviceMemory', { mb: view.serviceMb })}</p>}
        {view.count === 2 && <p>{t('vps.reserve')}</p>}
        {stage === 'preview' && <p className="muted">{t('vps.previewHint')}</p>}
      </>}
      {done && <p role="status" className={success ? 'tool-ok' : stage === 'cancelled' ? 'muted' : 'error-box'}>
        {t(('vps.' + stage) as TranslationKey)}</p>}
      {view.clientRestored != null && <p>{t(view.clientRestored ? 'vps.clientOk' : 'vps.clientBad')}</p>}
      {view.serverRestored != null && <p>{t(view.serverRestored ? 'vps.serverOk' : 'vps.serverBad')}</p>}
      {busy && <p className="muted" role="status">{t(busy === 'install' || busy === 'update' ? 'vps.deploying'
        : busy === 'cancel' ? 'vps.cancelling' : 'vps.working')}</p>}
      <div className="flex flex-wrap gap-2 justify-end">
        <button className="soft" disabled={busy === 'cancel'} onClick={cancel}>{t(done ? 'common.close' : 'common.cancel')}</button>
        {!busy && <>
          {stage === 'host' && <button className="primary" disabled={!mine || !host.trim() || country.length !== 2 ||
            !Number(port) || Number(port) > 65535 || unavailable} onClick={() => void act('fingerprint')}>
            {t('vps.getKey')}<ArrowRight size={15} /></button>}
          {stage === 'fingerprint' && <button className="primary" disabled={!verified || !hasPassword}
            onClick={() => void act('inspect')}>{t('vps.inspect')}</button>}
          {stage === 'ready' && view.existing && <button className="soft"
            onClick={() => remove ? void act('remove') : setRemove(true)}>{t(remove ? 'vps.confirmRemove' : 'vps.remove')}</button>}
          {stage === 'ready' && !remove && <button className="primary"
            onClick={() => void act(view.existing ? 'update' : 'install')}>{t(view.existing ? 'vps.update' : 'vps.install')}</button>}
          {stage === 'preview' && <button className="primary" onClick={() => void act('save')}>
            {t(view.existing ? 'vps.keepUpdate' : 'vps.save')}</button>}
          {done && !success && <button className="primary" onClick={() => {
            setView({ state: 'host' }); setFingerprint(''); setMine(false);
          }}>{t('vps.again')}</button>}
        </>}
      </div>
    </div>
  </Dialog>;
}
