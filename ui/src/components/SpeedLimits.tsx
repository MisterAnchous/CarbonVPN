import { useState } from 'react';
import { ArrowDown, ArrowUp, Pencil, Plus, Trash2 } from 'lucide-react';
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

  return (
    <section className="material px-5 py-4" data-testid="speed-limits">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-[15px] font-bold">{t('limits.title')}</h2>
        {!draft && <button className="soft" type="button" disabled={disabled} onClick={add}>
          <Plus size={15} />{t('common.add')}
        </button>}
      </div>
      <p className="setting-hint mt-1">
        {t('limits.hint')}{!limits.length && <> {t('limits.example')}</>}
      </p>
      {limits.length > 0 && !state.coreRunning && <p className="setting-hint">{t('limits.paused')}</p>}
      {limits.filter(rule => !editing || rule.process === draft?.process).map(rule => (
        <div key={rule.process} className="flex gap-2 items-center mt-3 pt-3 border-t border-zinc-800">
          <div className="min-w-0 flex-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px]">
            <strong className="truncate mr-auto" title={rule.process}>{rule.process}</strong>
            {directions.map(({ key, label, Icon }) =>
              rule[key] > 0 && <span key={key} className="inline-flex items-center gap-1 tabular-nums">
                <Icon size={15} className="text-[var(--accent)]" aria-hidden />
                <span className="sr-only">{label}</span>
                {rule[key]} {t('limits.unit')}
              </span>)}
          </div>
          {!draft && <>
            <button type="button" className="icon-btn" disabled={disabled}
              aria-label={t('limits.edit') + ' ' + rule.process} onClick={() => { setError(''); setDraft(rule); }}>
              <Pencil size={15} />
            </button>
            <button type="button" className="icon-btn" disabled={disabled}
              aria-label={t('common.delete') + ' ' + rule.process}
              onClick={() => void save({ ...rule, download: 0, upload: 0 })}>
              <Trash2 size={15} />
            </button>
          </>}
        </div>
      ))}
      {draft && <form className="mt-4 space-y-3 text-xs" onSubmit={submit} onInput={() => setError('')}>
        {editing ? <input type="hidden" name="process" value={draft.process} /> : <>
          <label className="block">{t('limits.app')}
            <span className="field w-full mt-1.5">
              <input autoFocus name="process" required maxLength={255} placeholder="chrome.exe"
                list="limit-apps" autoComplete="off" />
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
        <div className="flex gap-2 justify-end">
          <button className="soft" type="button" disabled={saving}
            onClick={() => { setDraft(null); setError(''); }}>{t('common.cancel')}</button>
          <button className="primary" type="submit" disabled={disabled}>{t('common.save')}</button>
        </div>
      </form>}
      {error && <p role="alert" className="mt-2 text-xs text-red-300">{error}</p>}
    </section>
  );
}
