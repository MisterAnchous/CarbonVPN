import { useEffect, useState } from 'react';
import { ArchiveRestore, ArrowDownToLine, ArrowUpFromLine, Undo2 } from 'lucide-react';
import { bridge } from '../bridge';
import { accents, type Accent } from '../motion';
import type { AppStateSnapshot, BackupSummary } from '../types';
import { Dialog } from './Controls';

export function BackupCard({ onSnapshot }: { onSnapshot: (state: AppStateSnapshot) => void }) {
  const [backup, setBackup] = useState<BackupSummary | null>(null);
  const [canUndo, setUndo] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  useEffect(() => {
    if (bridge.isNativeHost) void bridge.canUndoBackup().then(setUndo).catch(() => {});
  }, []);
  const run = async (action: 'export' | 'open' | 'restore' | 'undo') => {
    setError(''); setMessage(''); setBusy(true);
    try {
      if (!bridge.isNativeHost) throw new Error('Работа с файлами доступна в приложении CarbonVPN.');
      if (action === 'export') {
        if (await bridge.exportBackup()) setMessage('Резервная копия сохранена.');
      } else if (action === 'restore') {
        onSnapshot(await bridge.restoreBackup());
        setUndo(true); setBackup(null);
        setMessage(backup?.missingSources ? 'Настройки восстановлены. Привяжите источники в разделе «Подписки».' : 'Настройки восстановлены.');
      } else {
        setBackup(await bridge.previewBackup(action === 'undo'));
      }
    } catch (ex) {
      setBackup(null); setError(ex instanceof Error ? ex.message : 'Не удалось обработать файл.');
    } finally { setBusy(false); }
  };
  const cancel = () => {
    if (busy) return;
    setBackup(null);
    void bridge.cancelRestore().catch(() => {});
  };
  return <div className="backup-card">
    <div className="profile-heading"><div className="tile-symbol"><ArchiveRestore size={19} /></div>
      <div><h2>Резервное копирование</h2>
        <p className="muted">Настройки, оформление, туннели и избранное. Без ссылок, ключей и истории.</p>
      </div>
    </div>
    <div className="backup-actions">
      <button className="soft" disabled={busy} onClick={() => void run('export')}><ArrowDownToLine size={16} />Сохранить копию</button>
      <button className="soft" disabled={busy} onClick={() => void run('open')}><ArrowUpFromLine size={16} />Восстановить из файла</button>
      {canUndo && <button className="soft" disabled={busy} onClick={() => void run('undo')}><Undo2 size={16} />Откатить</button>}
    </div>
    {message && <p role="status" className="muted">{message}</p>}
    {error && <p role="alert" className="error-box">{error}</p>}
    {backup && <Dialog title={backup.undo ? 'Вернуть предыдущие настройки?' : 'Восстановить настройки?'} close={cancel}>
      <div className="source-form">
        <p className="muted">Копия от {new Date(backup.createdAt).toLocaleString('ru-RU')}</p>
        <dl className="route-list">
          <dt>Туннели</dt><dd>{backup.previousTunnels} → {backup.tunnels}</dd>
          <dt>Избранное</dt><dd>{backup.favorites}</dd>
          <dt>Подписки</dt><dd>{backup.profiles}</dd>
          <dt>Акцент</dt><dd>{accents[backup.accent as Accent]?.[0]}</dd>
        </dl>
        {backup.missingSources > 0 && <p>Потребуется добавить источники заново — {backup.missingSources}.</p>}
        <p className="muted">Текущие параметры и правила будут заменены. Автозапуск и системная защита останутся без изменений.</p>
        {backup.changesRouting && <p className="warn-text">Изменение маршрутов может прервать активные соединения.</p>}
        <div className="dialog-actions"><button className="soft" disabled={busy} onClick={cancel}>Отмена</button>
          <button disabled={busy} className="primary" onClick={() => void run('restore')}>Восстановить</button></div>
      </div>
    </Dialog>}
  </div>;
}
