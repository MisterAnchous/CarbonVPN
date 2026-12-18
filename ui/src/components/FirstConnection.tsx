import { useState } from 'react';
import { CheckCircle2 } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { RefreshGlyph, useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot, ConnectionMode } from '../types';
import { serverId } from '../utils/servers';
import { Dialog } from './Controls';
import { SimpleSetup } from './SimpleMode';

export function FirstConnection({ state, update, close }: {
  state: AppStateSnapshot;
  update: (next: AppStateSnapshot) => void;
  close: () => void;
}) {
  useDeepSleepBlocker(true);
  const { t } = useI18n();
  const [recommended] = useState(() => {
    // Prefer a measured node. With a fresh catalog preserve provider order
    // and avoid a full sweep before the first connection.
    const rank = (ping?: number | null) => ping == null ? Number.MAX_VALUE : ping > 0 ? ping : Infinity;
    const nodes = [...state.servers].sort((a, b) => rank(a.pingMs) - rank(b.pingMs));
    return nodes.length ? serverId(nodes.find(s => !s.isBridge && !s.isAuto && !s.isLte && (s.pingMs == null || s.pingMs > 0)) ?? nodes[0]) : '';
  });
  const [selected, select] = useState(recommended);
  const node = state.servers.find(s => serverId(s) === selected);
  const preferred = state.serviceModeAvailable || state.isElevated ? 'Tun' : 'SystemProxy';
  const [mode, setMode] = useState<ConnectionMode>(preferred);
  const [busy, setBusy] = useState(false);
  const [verified, setVerified] = useState(false);
  const [simple, setSimple] = useState(false);
  const [error, setError] = useState('');
  const success = verified && state.coreRunning && state.mainVpnEnabled && !state.mainDirect &&
    !state.mainBlocked && state.mainPinnedServer === selected && state.activeConnectionMode === mode &&
    (mode !== 'SystemProxy' || state.systemProxyActive);

  async function connect() {
    if (!node || busy) return;
    setBusy(true);
    setError('');
    setVerified(false);
    try {
      let next = state;
      if (mode !== next.connectionMode) {
        update(next = await bridge.setConnectionMode(mode));
        if (next.connectionMode !== mode || next.lastError) throw Error(next.lastError || t('start.failed'));
      }
      update(next = await bridge.selectMainCountry(node.countryCode, selected));
      if (!next.coreRunning) update(next = await bridge.startCore());
      if (!next.coreRunning || next.mainPinnedServer !== selected || next.activeConnectionMode !== mode) {
        if (next.suggestSystemProxyFallback) setMode('SystemProxy');
        throw Error(next.lastError || t('start.failed'));
      }
      if (await bridge.verifyFirstConnection(selected)) setVerified(true);
      else setError(t('start.unverified'));
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : t('start.failed'));
    } finally { setBusy(false); }
  }

  if (simple) return <SimpleSetup state={state} update={update} close={close} />;
  return <Dialog title={t(success ? 'start.success' : error ? 'start.retry' : 'start.title')} close={() => { if (!busy) close(); }}>
    <div className="source-form" data-testid="first-connection">
      {success ? <>
        <CheckCircle2 size={32} color="var(--accent)" />
        <p role="status">{t('start.verified', { name: node?.name ?? '' })}</p>
        <button className="soft" onClick={() => setSimple(true)}>{t('simple.title')}</button>
      </> : <>
        <label>{t('start.server')}
          <select value={selected} disabled={busy} onChange={e => { select(e.target.value); setError(''); }}>
            {state.servers.map(s => <option key={serverId(s)} value={serverId(s)}>
              {s.name}{serverId(s) === recommended ? ' · ' + t('start.recommended') : ''}
            </option>)}
          </select>
        </label>
        <label>{t('start.mode')}
          <select value={mode} disabled={busy || state.coreRunning} onChange={e => setMode(e.target.value as ConnectionMode)}>
            {(['Tun', 'SystemProxy'] as const).map(m => <option key={m} value={m}>
              {t(m === 'Tun' ? 'settings.connModeTun' : 'settings.connModeProxy')}{m === preferred ? ' · ' + t('start.recommended') : ''}
            </option>)}
          </select>
        </label>
      </>}
      {(!success || mode === 'SystemProxy') &&
        <p className="muted">{t(mode === 'Tun' ? 'settings.connModeTunDesc' : 'start.proxy')}</p>}
      {error && <p role="alert" className="error-box">{error}</p>}
      <div className="dialog-actions">
        <button className={success ? 'primary' : 'soft'} disabled={busy} onClick={close}>{t('common.close')}</button>
        {!success && <button className="primary" disabled={busy || !node} onClick={() => void connect()}>
          {busy && <RefreshGlyph busy />}{t(busy ? 'start.checking' : 'start.connect')}
        </button>}
      </div>
    </div>
  </Dialog>;
}
