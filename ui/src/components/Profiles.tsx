import { useState } from 'react';
import { AlertCircle, CalendarClock, Clock3, KeyRound, Link2, MoreHorizontal, Pencil, Plus, Server, Trash2 } from 'lucide-react';
import { ActionIcon, Disclosure, SwitchThumb } from '../motion';
import { nodeCount, profilesOf } from '../subscriptions';
import type { AppStateSnapshot, EditSubscription, SubscriptionChange, SubscriptionView } from '../types';
import { formatBytes, formatExpireDate, formatUpdatedTime } from '../utils/formatters';
import { Dialog } from './Controls';
import { SourceDialog } from './SourceDialog';

export function Toggle({ label, checked, onChange, disabled = false }: {
  label: string; checked: boolean; onChange: () => void; disabled?: boolean;
}) {
  return <button type="button" className="cv-toggle" role="switch" aria-label={label} aria-checked={checked}
    disabled={disabled} onClick={onChange}><SwitchThumb checked={checked} /></button>;
}

type Action = { mode: 'add' | 'source' | 'rename' | 'remove' | 'disable'; profile?: SubscriptionView };

export function Profiles({ state, edit, busy, done, lastRefresh }: {
  state: AppStateSnapshot; edit: EditSubscription; busy: string | null; done: number; lastRefresh?: string;
}) {
  const profiles = profilesOf(state);
  const [dialog, setDialog] = useState<Action>();
  const [menu, setMenu] = useState('');
  const [title, setTitle] = useState('');
  const [error, setError] = useState('');
  const close = () => { setDialog(undefined); setError(''); };
  const submit = async (change: SubscriptionChange) => {
    setError('');
    try { await edit(change); close(); }
    catch (ex) { setError(ex instanceof Error ? ex.message : 'Не удалось изменить подписку'); }
  };
  const current = state.servers.find(s => (s.id ?? s.name) === state.activeMainNode)?.providerId;
  const impacts = (id: string) => state.tunnels.filter(t => t.routeMode === 'PinnedServer' && t.targetKey.startsWith('cvpn-' + id + '-'));
  const selected = dialog?.profile;
  const removing = dialog?.mode === 'remove';

  return <section className="provider-list" onKeyDown={e => { if (e.key === 'Escape') setMenu(''); }}>
    <div className="provider-toolbar">
      <div>
        <h2>Источники серверов</h2>
        <p className="muted">{profiles.length ? nodeCount(state.servers.length) + ' в общем списке' :
          'Добавьте ссылку или считайте QR-код'}</p>
      </div>
      <button className="primary" disabled={!!busy} onClick={() => setDialog({ mode: 'add' })}>
        <Plus size={17} />Добавить подписку</button>
    </div>
    {!dialog && error && <p role="alert" className="error-box">{error}</p>}
    {profiles.map(p => {
      const { meta, id } = p;
      const used = meta.uploadBytes + meta.downloadBytes;
      const active = p.enabled && !p.needsSource;
      const expired = meta.expireUnix > 0 && meta.expireUnix * 1000 < Date.now();
      const last = meta.updatedAt ? 'Обновлено в ' + formatUpdatedTime(meta.updatedAt) : 'Ещё не обновлялась';
      const open = (mode: Action['mode']) => {
        setMenu(''); setError(''); setTitle(p.title); setDialog({ mode, profile: p });
      };
      return <article key={id} className="material profile-card" data-active={active} data-open={menu === id}>
        <div className="profile-heading">
          <div className="tile-symbol">{p.isLocal ? <Server size={19} /> : <KeyRound size={19} />}</div>
          <div className="min-w-0 flex-1">
            <div className="profile-name"><h2 title={p.title}>{p.title}</h2>
              {state.coreRunning && current === id && <span>Основной VPN</span>}
            </div>
            <p className="muted">{p.needsSource ? 'Нужна ссылка' : !active ? 'Отключена' :
              nodeCount(meta.nodeCount) + ' · ' + (p.isLocal ? 'Локальный источник' : last)}</p>
          </div>
          {p.needsSource ?
            <button className="soft" disabled={!!busy} onClick={() => open('source')}>Подключить</button> : <>
              {!p.isLocal && <button className="icon-btn" disabled={!!busy}
                aria-label={'Обновить ' + p.title} title="Обновить сейчас"
                onClick={() => void submit({ action: 'refresh', id })}>
                <ActionIcon busy={busy === id || (busy === '*' && active)}
                  done={lastRefresh === id || (lastRefresh === '*' && active) ? done : 0} />
              </button>}
              <Toggle label={'Использовать ' + p.title} checked={active} disabled={!!busy}
                onChange={() => active && (impacts(id).length > 0 || current === id)
                  ? open('disable') : void submit({ action: 'edit', id, enabled: !active })} />
            </>}
          <button className="icon-btn" aria-expanded={menu === id} aria-label={'Действия · ' + p.title}
            disabled={!!busy} onClick={() => setMenu(menu === id ? '' : id)}><MoreHorizontal size={19} /></button>
          {menu === id && <>
            <div className="fixed inset-0 z-30" onClick={() => setMenu('')} />
            <div className="menu-surface profile-menu" onBlur={e => {
              if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget)) setMenu('');
            }}>
              <button onClick={() => open('rename')}><Pencil size={15} />Переименовать</button>
              <button onClick={() => open('source')}><Link2 size={15} />{p.needsSource ? 'Привязать' : 'Изменить ссылку'}</button>
              <button className="danger" onClick={() => open('remove')}><Trash2 size={15} />Удалить</button>
            </div>
          </>}
        </div>

        {!p.needsSource && !p.isLocal && <>
          <div className="quota-details">
            <div className="flex items-center justify-between gap-3">
              <span className="truncate" title={meta.maskedSourceUrl}>{meta.maskedSourceUrl}</span>
              {meta.expireUnix > 0 && <span className={expired ? 'warn-text' : ''}><CalendarClock size={14} />
                {expired ? 'Истекла' : formatExpireDate(meta.expireUnix)}</span>}
            </div>
            {(used > 0 || meta.totalBytes > 0) && <>
              <div className="run-track"><i style={{transform: 'scaleX(' + (meta.totalBytes ? Math.min(1, used / meta.totalBytes) : 0) + ')'}} /></div>
              <div className="flex justify-between gap-3"><strong>{formatBytes(used)}{meta.totalBytes > 0 && ' из ' + formatBytes(meta.totalBytes)}</strong>
                {meta.totalBytes > 0 && <span>Осталось {formatBytes(Math.max(0, meta.totalBytes - used))}</span>}</div>
            </>}
          </div>
          <div className="profile-auto">
            <span><Clock3 size={15} />Автообновление</span>
            {p.autoUpdate && <div role="group" aria-label="Интервал обновления" className="segmented">
              {[1,3,6,12,24,48].map(h => <button key={h} disabled={!!busy || !active}
                aria-pressed={p.intervalHours === h}
                onClick={() => void submit({ action: 'edit', id, intervalHours: h })}>{h} ч</button>)}
            </div>}
            <Toggle checked={p.autoUpdate} label="Автообновление подписки" disabled={!!busy || !active}
              onChange={() => void submit({ action: 'edit', id, autoUpdate: !p.autoUpdate })} />
          </div>
          {meta.announceText && <details className="profile-announcement">
            <summary>Сообщение провайдера</summary><p>{meta.announceText}</p></details>}
        </>}
        <Disclosure open={!!meta.lastError}><div className="inline-warning"><AlertCircle size={16} />{meta.lastError}</div></Disclosure>
      </article>;
    })}
    {dialog && (dialog.mode === 'add' || dialog.mode === 'source') &&
      <SourceDialog profile={selected} available={profiles.filter(p => !p.needsSource)} edit={edit} close={close} />}
    {dialog?.mode === 'rename' && selected && <Dialog title="Переименовать подписку" close={close}>
      <form className="source-form" onSubmit={e => { e.preventDefault(); void submit({ action: 'edit', id: selected.id, title: title.trim() }); }}>
        <label>Название<div className="field"><input maxLength={80} required value={title} autoFocus onChange={e => setTitle(e.target.value)} /></div></label>
        {error && <p role="alert" className="error-box">{error}</p>}
        <div className="dialog-actions"><button type="button" className="soft" onClick={close}>Отмена</button>
          <button className="primary" disabled={!!busy || !title.trim()}>Сохранить</button></div>
      </form>
    </Dialog>}
    {(removing || dialog?.mode === 'disable') && selected && <Dialog title={removing ? 'Удалить подписку?' : 'Отключить подписку?'} close={close}>
      <div className="source-form">
        <p>Серверы «{selected.title}» исчезнут из списка.{removing && ' Для повторного добавления потребуется ссылка.'}</p>
        {selected.id === current && <p className="warn-text">{state.mainSelectionMode === 'PinnedServer'
          ? 'Основной маршрут будет заблокирован до выбора другого сервера.' : 'Изменится основной маршрут VPN.'}</p>}
        {impacts(selected.id).length > 0 && <p className="muted">Проверьте закреплённые туннели — {impacts(selected.id).map(t => t.name).join(', ')}.</p>}
        {error && <p className="error-box" role="alert">{error}</p>}
        <div className="dialog-actions"><button className="soft" onClick={close}>Отмена</button>
          <button className="soft danger" disabled={!!busy} onClick={() => void submit({
            action: removing ? 'remove' : 'edit', id: selected.id, enabled: false,
          })}>{removing ? 'Удалить' : 'Отключить'}</button></div>
      </div>
    </Dialog>}
  </section>;
}
