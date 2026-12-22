import { useState } from 'react';
import { ArrowRight, LockKeyhole, ShieldCheck, ShieldEllipsis, ShieldOff } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { SwitchThumb } from '../motion';
import type { AppStateSnapshot } from '../types';
import { Dialog } from './Controls';

const statusKeys: Record<AppStateSnapshot['guardState'], TranslationKey> = {
  off: 'guard.statusOff',
  connected: 'guard.statusConnected',
  checking: 'guard.statusChecking',
  locked: 'guard.statusLocked',
  error: 'guard.statusError',
};

export function GuardNotice({ state, open }: { state: AppStateSnapshot; open: () => void }) {
  const { t } = useI18n();
  if (!state.guardEnabled || state.guardState === 'connected') return null;
  return (
    <button className="guard-notice" onClick={open}>
      <LockKeyhole size={17} />
      <span>{state.guardState === 'error'
        ? t('guard.noticeError')
        : state.guardState === 'checking'
          ? t('guard.noticeChecking')
          : t('guard.noticeLocked')}</span>
      <b>{t('guard.configure')}</b><ArrowRight size={14} />
    </button>
  );
}

export function GuardCard({ state, onSnapshot }: {
  state: AppStateSnapshot; onSnapshot: (state: AppStateSnapshot) => void;
}) {
  const { t } = useI18n();
  const [dialog, setDialog] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const active = !!state.guardEnabled;
  const isSystemProxy = state.connectionMode === 'SystemProxy';
  const proxyLocked = isSystemProxy && !active;
  const Icon = !active ? ShieldOff : state.guardState === 'connected' ? ShieldCheck : ShieldEllipsis;
  const change = async (enable: boolean) => {
    setError(''); setDialog(false); setBusy(true);
    try {
      if (!bridge.isNativeHost) {
        onSnapshot({ ...state, guardEnabled: enable,
          guardState: enable ? (state.mainVpnEnabled && state.coreRunning ? 'connected' : 'locked') : 'off' });
      } else onSnapshot(await bridge.setGuard(enable));
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : t('guard.changeFailed'));
    } finally { setBusy(false); }
  };
  return <div id="guard-card" tabIndex={-1} role="group" aria-label={t('guard.title')} className="guard-card" data-state={state.guardState || 'off'}>
    <div className="profile-heading">
      <Icon size={17} aria-hidden className="guard-symbol" />
      <div className="guard-heading">
        <h2>{t('guard.title')}</h2>
        <p role="status" className="muted">
          {busy
            ? t('guard.applying')
            : proxyLocked
              ? t('guard.proxyUnavailable')
              : t(statusKeys[state.guardState || 'off'])}
        </p>
      </div>
      <button type="button" className="cv-toggle" role="switch" aria-label={t('guard.title')}
        aria-checked={active} disabled={busy || state.isSelfTestMode || state.isPreviewMode || proxyLocked}
        onClick={() => active ? void change(false) : setDialog(true)}>
        <SwitchThumb checked={active} />
      </button>
    </div>
    <div className="guard-description">
      {proxyLocked ? (
        <p className="muted">{t('guard.proxyDesc')}</p>
      ) : (
        <>
          <p>{t('guard.descMain')}</p>
          {active && <p>{t('guard.descSecondary')}</p>}
        </>
      )}
      {active && <p className="muted">{t('guard.unlockHint')}</p>}
    </div>
    {error && <p className="error-box" role="alert">{error}</p>}
    {dialog && <Dialog title={t('guard.dialogTitle')} close={() => setDialog(false)}>
      <div className="source-form">
        <p>{t('guard.dialogLead')}</p>
        <div className="guard-callout"><LockKeyhole size={18} />
          <p>{t('guard.dialogCallout')}</p>
        </div>
        <p className="muted">{t('guard.descSecondary')}</p>
        <p className="muted">{t('privacy.guardExceptions')}</p>
        <p className="muted">{t('guard.dialogServiceNote')}</p>
        <p className="muted">{t('guard.dialogDisableNote')}</p>
        <div className="dialog-actions">
          <button className="soft" onClick={() => setDialog(false)}>{t('common.cancel')}</button>
          <button className="primary" onClick={() => void change(true)}>{t('guard.enableBtn')}</button>
        </div>
      </div>
    </Dialog>}
  </div>;
}
