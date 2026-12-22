import { useEffect, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronDown } from 'lucide-react';
import { bridge, type PriorityRow } from '../bridge';
import type { AppStateSnapshot } from '../types';
import { useI18n } from '../i18n';
import { Report, useReport, useExitLabel } from './RouteTools';

interface Props {
  state: AppStateSnapshot;
  apply: (ids: string[]) => Promise<boolean>;
  close: () => void;
}

export function PriorityEditor({ state, apply, close }: Props) {
  const { t } = useI18n();
  const exit = useExitLabel(state);
  const original = state.tunnelPriority ?? state.tunnels.map(t => t.id);
  const [ids, setIds] = useState(original);
  const report = useReport({ ids }, state);
  const [rows, setRows] = useState<PriorityRow[]>();
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const unavailable = failed || report === null;

  useEffect(() => {
    let current = true;
    bridge.previewPriority(ids).then(result => {
      if (!current) return;
      if (result.length !== ids.length || !ids.every(id => result.some(row => row.id === id)))
        setFailed(true);
      else setRows(result);
    }).catch(() => { if (current) setFailed(true); });
    return () => { current = false; };
  }, [ids]);

  const move = (from: number, to: number) => {
    const next = [...ids];
    [next[from], next[to]] = [next[to], next[from]];
    setRows(undefined);
    setFailed(false);
    setIds(next);
  };
  return <section data-priority="" className="tunnel-card route-sheet" onKeyDown={event => {
    if (!busy && event.key === 'Escape') close();
  }}>
    <h2>{t('route.priorityTitle')}</h2>
    <p className="muted">{t('route.priorityInfo')}</p>
    <div aria-live="polite">
      {unavailable && <p role="alert">{t('route.previewError')}</p>}
      {ids.map((id, i) => {
        const name = state.tunnels.find(t => t.id === id)?.name;
        const row = rows?.find(r => r.id === id);
        const target = exit(row?.target ?? '');
        const old = original.indexOf(id);
        const info = row?.first ? t('route.policy', { number: row.first }) + (row.dns ?
          ' · ' + t(row.dns === 'direct' ? 'route.dnsDirect' : 'route.dnsVpn') : '') : '';
        return <div key={id} className="route-order">
          <span className="route-symbol">{i + 1}</span>
          <div className="min-w-0 flex-1">
            <strong className="block truncate">{name}</strong>
            {old !== i && <span className="route-caption">{t('route.oldPosition', { number: old + 1 })}</span>}
          </div>
          <span className="muted truncate max-w-[42%]" title={info}>
            {!row ? (unavailable ? '—' : '…') : !row.first ? t('route.inactive') : target}
          </span>
          <button className="icon-btn" disabled={busy || !i} aria-label={t('tunnels.actionMoveUp') + ' ' + name}
            onClick={() => move(i, i - 1)}><ArrowUp size={15} /></button>
          <button className="icon-btn" disabled={busy || i === ids.length - 1}
            aria-label={t('tunnels.actionMoveDown') + ' ' + name} onClick={() => move(i, i + 1)}><ArrowDown size={15} /></button>
        </div>;
      })}
    </div>
    {rows && <details className="route-fold">
      <summary>{t('route.details')}<ChevronDown size={15} /></summary>
      <ul className="route-list">
        {rows.filter(row => row.first).map(row => <li key={row.id}>
          {state.tunnels.find(t => t.id === row.id)?.name}
          <span> · #{row.first}{row.count > 1 && '–' + (row.first! + row.count - 1)}
            {row.dns && ' · ' + t(row.dns === 'direct' ? 'route.dnsDirect' : 'route.dnsVpn')}</span>
        </li>)}
      </ul>
    </details>}
    {!unavailable && <Report state={state} report={report} preview />}
    <div className="route-actions">
      <button className="soft" disabled={busy} onClick={close}>{t('common.cancel')}</button>
      <button className="primary" disabled={!report || !rows || busy || ids.every((id, i) => original[i] === id)}
        onClick={async () => {
          setBusy(true);
          if (await apply(ids)) close();
          else setBusy(false);
        }}>{t(busy ? 'common.applying' : 'common.apply')}</button>
    </div>
  </section>;
}
