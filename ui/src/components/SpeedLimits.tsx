import { useState } from 'react';
import { ArrowDown, ArrowUp, Pencil, Plus, Trash2, Gamepad2, Globe, AppWindow } from 'lucide-react';
import { Dialog } from './Controls';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import type { AppSpeedLimit, AppStateSnapshot } from '../types';

interface Props {
  state: AppStateSnapshot;
  onSnapshot: (state: AppStateSnapshot) => void;
  busy: boolean;
}

export function SpeedLimits({ state, onSnapshot, busy }: Props) {
  const { t } = useI18n();
  const [apps, setApps] = useState<string[]>([]);
  const [draft, setDraft] = useState<AppSpeedLimit | null>(null);
  const [error, setError] = useState('');
  const [saving, setSaving] = useState(false);
  const disabled = busy || saving;
  const limits = state.speedLimits;
  const editing = !!draft?.process;
  const directions = [
    { key: 'download', label: t('limits.download'), Icon: ArrowDown },
    { key: 'upload', label: t('limits.upload'), Icon: ArrowUp },
  ] as const;

  async function add() {
    setError('');
    setProcessName('');
    setDraft({ process: '', download: 0, upload: 0 });
    if (!bridge.isNativeHost) return;
    try {
      const running = await bridge.getRunningApps();
      setApps([...new Set(running.map(app => app.processName))].sort());
    } catch {
      // Manual entry remains available for apps Windows cannot enumerate.
      setApps([]);
    }
  }

  async function save(rule: AppSpeedLimit) {
    setSaving(true);
    setError('');
    try {
      if (bridge.isNativeHost) onSnapshot(await bridge.setSpeedLimit(rule));
      else {
        const speedLimits = limits.filter(l => l.process.toLowerCase() !== rule.process.toLowerCase());
        if (rule.download || rule.upload) speedLimits.push(rule);
        onSnapshot({ ...state, speedLimits });
      }
      setDraft(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : t('limits.failed'));
    } finally { setSaving(false); }
  }

  function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    const process = String(data.get('process')).trim();
    const download = Number(data.get('download'));
    const upload = Number(data.get('upload'));
    if (!/^[^\\/:*?"<>|]+\.exe$/i.test(process) || (!download && !upload)) {
      setError(t('limits.invalid'));
      return;
    }
    if (!editing && limits.some(l => l.process.toLowerCase() === process.toLowerCase())) {
      setError(t('limits.exists'));
      return;
    }
    void save({ process, download, upload });
  }

  const game = state.gamePriority;
  const [processName, setProcessName] = useState('');
  function close() {
    if (!saving) { setDraft(null); setError(''); setProcessName(''); }
  }
  function appName(process: string) {
    const name = process.replace(/\.exe$/i, '');
    const key = name.toLowerCase();
    const Icon = key === 'steam' ? Gamepad2 : key === 'chrome' ? Globe : AppWindow;
    return <span className="row min-w-0" title={process}><Icon size={17} />
      <b className="truncate">{key === 'chrome' ? 'Google Chrome' : name.charAt(0).toUpperCase() + name.slice(1)}</b></span>;
  }
  const format = (value: number) => value ? value + ' ' + t('limits.unit') : t('limits.none');
  return (
    <section className="card inner" data-testid="speed-limits">
      <div className="row mb-1">
        <h3>{t('limits.title')}</h3>
        <button className="btn push" type="button" disabled={disabled} onClick={add}>
          <Plus size={15} />{t('limits.add')}
        </button>
      </div>
      {!limits.length ? <small>{t('limits.hint')}</small> : <>
        <div className="table sm">
          <span>{t('limits.col')}</span>
          {directions.map(({key,label,Icon}) => <span className="row" key={key}><Icon size={15}/>{label}</span>)}
        </div>
        {limits.map(rule => <div key={rule.process} className="table">
          {appName(rule.process)}
          {directions.map(({key}) => <span key={key}>{format(rule[key])}</span>)}
          <div className="rule-actions">
            <button type="button" disabled={disabled} aria-label={t('limits.edit') + ' ' + rule.process}
              onClick={() => { setError(''); setDraft(rule); }}><Pencil size={15} /></button>
            <button type="button" disabled={disabled} aria-label={t('common.delete') + ' ' + rule.process}
              onClick={() => void save({ ...rule, download: 0, upload: 0 })}><Trash2 size={15} /></button>
          </div>
        </div>)}
        {!state.coreRunning && <small>{t('limits.paused')}</small>}
      </>}
      {draft && <Dialog title={t('limits.dialog')} close={close}>
        <form className="source-form" onSubmit={submit} onInput={() => setError('')}>
        {editing ? <div>{t('limits.col')}
          <div className="field mt-1.5 flex items-center gap-3">
            {appName(draft.process)} <span className="muted">{draft.process}</span>
            <input type="hidden" name="process" value={draft.process} />
          </div>
        </div> : <>
          <label className="block">{t('limits.app')}
            <span className="field w-full mt-1.5">
              <input autoFocus name="process" required maxLength={255} placeholder="chrome.exe"
                list="limit-apps" onChange={e => setProcessName(e.target.value)} autoComplete="off" />
            </span>
          </label>
          <datalist id="limit-apps">{apps.map(app => <option key={app} value={app} />)}</datalist>
        </>}
        <div className="grid grid-cols-2 gap-3">
          {directions.map(({ key, label }) =>
            <label key={key} className="min-w-0">{label}
              <span className="field w-full mt-1.5 whitespace-nowrap">
                <input type="number" name={key} min={1} max={10000} step={1} defaultValue={draft[key] || ''}
                  autoFocus={editing && key === 'download'} placeholder={t('limits.none')} />
                {t('limits.unit')}
              </span>
            </label>)}
        </div>
        <p className="muted">{t('limits.hint')}</p>
        {game && (draft.process || processName.trim()).toLowerCase() === game.process.toLowerCase() &&
          <div className="rule-preview">
            <b className="flex items-center gap-2"><Gamepad2 size={16}/>{t('limits.game')}
              <span className="ml-auto">{directions.filter(d => game[d.key]).map(d =>
                <span key={d.key} className="inline-flex items-center gap-1"><d.Icon size={14}/>{format(game[d.key])}</span>)}</span>
            </b>
            <p className="muted mt-2">{t('limits.lower')}</p>
          </div>}
        {error && <p role="alert" className="error-box">{error}</p>}
        <div className="dialog-actions">
          <button className="soft" type="button" disabled={saving}
            onClick={close}>{t('common.cancel')}</button>
          <button className="primary" type="submit" disabled={disabled}>{t('common.save')}</button>
        </div>
      </form></Dialog>}
      {!draft && error && <p role="alert" className="mt-2 text-xs text-red-300">{error}</p>}
    </section>
  );
}
