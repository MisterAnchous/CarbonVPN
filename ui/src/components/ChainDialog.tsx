import { useState } from 'react';
import { ArrowDownUp, Check, ChevronRight, Globe, Monitor, Search, Trash2 } from 'lucide-react';
import { CountryFlag } from './CountryFlag';
import { useI18n } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot } from '../types';
import { serverLabel, targetLabel } from '../utils/servers';
import { formatProtocolLabel, stripFlagEmojis } from '../utils/formatters';
import { Dialog, Confirm } from './Controls';

interface Props {
  state: AppStateSnapshot;
  create: (first: string, exit: string) => Promise<boolean>;
  remove: (id: string) => Promise<boolean>;
  close: () => void;
}

export function ChainDialog({ state, create, remove, close }: Props) {
  const { t, getCountryName } = useI18n();
  const [picker, setPicker] = useState<'first' | 'exit' | null>(null);
  const [query, setQuery] = useState('');
  const [first, setFirst] = useState('');
  const [exit, setExit] = useState('');
  const [busy, setBusy] = useState(false);
  const [deleting, setDeleting] = useState('');
  useDeepSleepBlocker(true);
  const nodes = state.servers.filter(n => n.id && n.canChain);
  const saved = state.userChains ?? [];
  const entry = nodes.find(n => n.id === first);
  const last = nodes.find(n => n.id === exit);
  const problem = nodes.length < 2 ? t('chain.empty')
    : (first && !entry) || (exit && !last) ? t('chain.missing')
    : first && first === exit ? t('chain.cycle')
    : last && !last.carriesUdp ? t('chain.exitUdp')
    : last?.requiresUdp && entry && !entry.carriesUdp ? t('chain.firstUdp')
    : saved.some(c => c.firstId === first && c.exitId === exit) ? t('chain.exists') : '';

  async function submit(id?: string) {
    setBusy(true);
    try {
      if (id) await remove(id);
      else if (await create(first, exit)) { setFirst(''); setExit(''); }
    } finally { setBusy(false); }
  }

  if (picker) {
    const current = picker === 'first' ? first : exit;
    const search = query.trim().toLowerCase();
    const matches = nodes.filter(n => !search ||
      [serverLabel(n), n.protocol, n.countryCode, getCountryName(n.countryCode)]
        .join(' ').toLowerCase().includes(search));
    return (
      <Dialog key="picker" title={t(picker === 'first' ? 'chain.first' : 'chain.exit')}
        close={() => setPicker(null)}>
        <div className="field w-full">
          <Search size={16} />
          <input autoFocus aria-label={t('tunnelModal.serverSearchLabel')}
            placeholder={t('dashboard.searchPlaceholder')} value={query}
            onChange={e => setQuery(e.target.value)} />
        </div>
        <div className="chain-options">
          {!matches.length && <p className="muted p-3">{t('tunnels.emptySearch')}</p>}
          {matches.map(n => (
            <button key={n.id} data-chain-option="" aria-pressed={current === n.id}
              title={serverLabel(n)} onClick={() => {
                (picker === 'first' ? setFirst : setExit)(n.id!);
                setPicker(null);
              }}>
              <CountryFlag code={n.countryCode} serverName={n.name} />
              <span className="truncate">{stripFlagEmojis(n.name)}</span>
              <small className="muted truncate">{[n.isLte && 'LTE', n.providerTitle, formatProtocolLabel(n.protocol)].filter(Boolean).join(' · ')}</small>
              {current === n.id && <Check size={16} />}
            </button>
          ))}
        </div>
      </Dialog>
    );
  }

  return (
    <Dialog title={t('chain.title')} close={() => !busy && close()}>
      <div className="chain-editor">
        <p className="muted">{t('chain.hint')}</p>
        <div className="chain-path">
          {(['first', 'exit'] as const).map((step, index) => {
            const value = index ? exit : first;
            const node = index ? last : entry;
            return (
              <button key={step} data-hop={step} disabled={busy} aria-haspopup="dialog"
                onClick={() => { setQuery(''); setPicker(step); }}>
                {index ? <Globe size={17} /> : <Monitor size={17} />}
                <span>{t(index ? 'chain.exit' : 'chain.first')}</span>
                <strong className="truncate" title={node && serverLabel(node)}>
                  {node ? stripFlagEmojis(serverLabel(node)) + ' · ' + formatProtocolLabel(node.protocol)
                    : t(value ? 'chain.missing' : 'chain.choose')}
                </strong>
                <ChevronRight size={15} />
              </button>
            );
          })}
          <button className="icon-btn" disabled={busy || (!first && !exit)} title={t('chain.swap')}
            aria-label={t('chain.swap')} onClick={() => { setFirst(exit); setExit(first); }}>
            <ArrowDownUp size={15} />
          </button>
        </div>
        <div className="chain-actions">
          <p role="status" className="muted">{problem || t('chain.protect')}</p>
          <button className="primary" data-save-chain="" disabled={busy || !entry || !last || !!problem}
            onClick={() => void submit()}>{t('common.save')}</button>
        </div>
        {saved.length > 0 && <div className="chain-saved">
          <h3>{t('chain.saved')}</h3>
          {saved.map(c => {
            const ready = state.servers.some(n => n.id === c.id);
            return <div key={c.id}>
              <div className="min-w-0">
                <div className="flex gap-2">
                  <span className="truncate">{stripFlagEmojis(targetLabel(state.servers, c.firstId))}</span>
                  <span className="muted">→</span>
                  <span className="truncate">{stripFlagEmojis(targetLabel(state.servers, c.exitId))}</span>
                </div>
                {!ready && <small className="muted">{t('chain.blocked')}</small>}
              </div>
              <button className="icon-btn shrink-0" aria-label={t('common.delete')} disabled={busy}
                onClick={() => setDeleting(c.id)}><Trash2 size={15} /></button>
            </div>;
          })}
        </div>}
      </div>
      {deleting && <Confirm title={t('chain.remove')} body={t('chain.removeHint')} action={t('common.delete')}
        close={() => setDeleting('')} accept={() => void submit(deleting)} />}
    </Dialog>
  );
}
