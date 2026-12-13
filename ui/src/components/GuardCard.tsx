import { useState } from 'react';
import { ArrowRight, LockKeyhole, ShieldCheck, ShieldEllipsis, ShieldOff } from 'lucide-react';
import { bridge } from '../bridge';
import { SwitchThumb } from '../motion';
import type { AppStateSnapshot } from '../types';
import { Dialog } from './Controls';

const status = {
  off: 'Выключена',
  connected: 'VPN подключён',
  checking: 'Проверяем соединение',
  locked: 'Интернет заблокирован',
  error: 'Служба не отвечает',
} as const;

export function GuardNotice({ state, open }: { state: AppStateSnapshot; open: () => void }) {
  if (!state.guardEnabled || state.guardState === 'connected') return null;
  return (
    <button className="guard-notice" onClick={open}>
      <LockKeyhole size={17} />
      <span>{state.guardState === 'error'
        ? 'Нет связи со службой защиты. Проверьте блокировку.'
        : state.guardState === 'checking'
          ? 'Интернет заблокирован до завершения проверки VPN.'
          : 'Усиленная защита блокирует интернет, включая прямые подключения.'}</span>
      <b>Настроить</b><ArrowRight size={14} />
    </button>
  );
}

export function GuardCard({ state, onSnapshot }: {
  state: AppStateSnapshot; onSnapshot: (state: AppStateSnapshot) => void;
}) {
  const [dialog, setDialog] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const active = !!state.guardEnabled;
  const Icon = !active ? ShieldOff : state.guardState === 'connected' ? ShieldCheck : ShieldEllipsis;
  const change = async (enable: boolean) => {
    setError(''); setDialog(false); setBusy(true);
    try {
      if (!bridge.isNativeHost) {
        onSnapshot({ ...state, guardEnabled: enable,
          guardState: enable ? (state.mainVpnEnabled && state.coreRunning ? 'connected' : 'locked') : 'off' });
      } else onSnapshot(await bridge.setGuard(enable));
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : 'Не удалось изменить системную защиту.');
    } finally { setBusy(false); }
  };
  return <div id="guard-card" className="backup-card guard-card" data-state={state.guardState || 'off'}>
    <div className="profile-heading">
      <div className="tile-symbol"><Icon size={20} /></div>
      <div className="flex-1">
        <h2>Усиленная защита VPN</h2>
        <p role="status" className="muted">{busy ? 'Применяем правила Windows…' : status[state.guardState || 'off']}</p>
      </div>
      <button type="button" className="cv-toggle" role="switch" aria-label="Усиленная защита VPN"
        aria-checked={active} disabled={busy || state.isSelfTestMode || state.isPreviewMode}
        onClick={() => active ? void change(false) : setDialog(true)}>
        <SwitchThumb checked={active} />
      </button>
    </div>
    <p>Если VPN отключится, Windows заблокирует интернет для всех приложений. Блокировка сохранится после выхода и перезагрузки до подключения VPN или выключения защиты.</p>
    <p className="muted">Пока VPN работает, прямые подключения используют ваш обычный IP. Защита может прервать игру, звонок или загрузку.</p>
    {active && <p className="muted">Если приложение не открывается, запустите Unlock-CarbonVPN.bat из папки установки.</p>}
    {error && <p className="error-box" role="alert">{error}</p>}
    {dialog && <Dialog title="Включить усиленную защиту?" close={() => setDialog(false)}>
      <div className="source-form">
        <p>Этот режим подойдёт, если конфиденциальность важнее непрерывности соединения.</p>
        <div className="guard-callout"><LockKeyhole size={18} />
          <p>Без основного VPN интернет будет закрыт на всём компьютере. Это касается и режима «Только туннели», и приложений с прямым подключением.</p>
        </div>
        <p className="muted">CarbonVPN установит службу Windows и будет регулярно проверять выход через VPN. При сбое проверка может занять несколько секунд.</p>
        <p className="muted">Для возврата в обычный режим выключите защиту здесь. Если приложение недоступно, запустите Unlock-CarbonVPN.bat в папке CarbonVPN.</p>
        <div className="dialog-actions">
          <button className="soft" onClick={() => setDialog(false)}>Отмена</button>
          <button className="primary" onClick={() => void change(true)}>Включить защиту</button>
        </div>
      </div>
    </Dialog>}
  </div>;
}
