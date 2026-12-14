import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, Check, Copy, Database, Globe2, Pause, Play, Search, Trash2, X } from 'lucide-react';
import { bridge } from '../bridge';
import { translate, useI18n, type TranslationKey } from '../i18n';
import { usePresentationState } from '../motion';
import type { DnsQuery } from '../types';
import { Dialog } from './Controls';

const cols: ReadonlyArray<readonly ['time' | 'domain' | 'type' | 'code' | 'source' | 'elapsed', TranslationKey]> = [
  ['time', 'dns.colTime'],
  ['domain', 'dns.colDomain'],
  ['type', 'dns.colType'],
  ['code', 'dns.colAnswer'],
  ['source', 'dns.colSource'],
  ['elapsed', 'dns.colLatency'],
];
type Field = typeof cols[number][0];
const failure = (q: DnsQuery) => q.code !== 'NOERROR';
function samples(): DnsQuery[] {
  return ['youtube.com','api.telegram.org','cdn.discordapp.com','example.invalid','github.com','fonts.gstatic.com','t.me','store.steampowered.com'].map(
    (domain,i) => ({ id:8-i,domain,time:Date.now()-i*6300,type:i===5?'AAAA':'A',code:i===3?'NXDOMAIN':'NOERROR',
      cached:i%3===1, source:i%3===1?'Cache':'1.1.1.1', elapsed:[24,0,45,17,0,31,26,0][i],
      answers: i===3 ? [] : i===5 ? ['2001:db8::4'] : ['192.0.2.'+(25+i)] }));
}

const height = 43;
export function DnsView({ running }: { running: boolean }) {
  const { t, locale } = useI18n();
  const { visible } = usePresentationState();
  const timeFormatter = useMemo(
    () => new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    [locale],
  );
  const sourceLabel = (q: DnsQuery) => (q.cached ? t('dns.cache') : q.source);
  const resultLabel = (q: DnsQuery) => (failure(q) ? q.code : q.answers.join(', ') || t('dns.noRecords'));
  const [rows,setRows] = useState<DnsQuery[]>([]);
  const [paused,setPaused] = useState(false);
  const rowId = useRef(0);
  const [problem,setProblem] = useState('');
  const [restart,setRestart] = useState(0);
  const [query,setQuery] = useState('');
  const [errors,setErrors] = useState(false);
  const [sort,setSort] = useState<{ field: Field; dir: 1 | -1 }>({ field:'time', dir:-1 });
  const [selected,setSelected] = useState<DnsQuery | null>(null);
  const [copied,setCopied] = useState(false);
  const [top,setTop] = useState(0);
  const viewport = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setRows([]); setPaused(false); setSelected(null); setProblem(''); setTop(0);
    setQuery(''); setCopied(false);
  }, [visible, running, restart]);

  useEffect(() => {
    if (!running || !visible || paused) return;
    if (!bridge.isNativeHost) {
      if (!restart) setRows(old => old.length ? old : samples());
      return;
    }
    let disposed = false, token = '', after = 0, timer = 0;
    const stop = () => { if (token) void bridge.stopDns(token).catch(() => {}); };
    const poll = async () => {
      try {
        if (!token) token = await bridge.startDns();
        if (disposed) { stop(); return; }
        const entries = await bridge.getDns(token, after);
        if (disposed) return;
        if (entries === null) {
          token = ''; after = 0; setRows([]); setSelected(null);
        } else if (entries.length) {
          after = entries[entries.length-1].id;
          // A resumed core watch starts at 1 again. Display identities must
          // stay unique when the previous (frozen) rows are retained.
          const batch = entries.map(q => ({...q, id: ++rowId.current})).reverse();
          setRows(old => [...batch,...old].slice(0,2000));
        }
        timer = window.setTimeout(poll, 650);
      } catch {
        if (!disposed) { stop(); setProblem(translate('dns.unavailable')); }
      }
    };
    void poll();
    return () => { disposed = true; window.clearTimeout(timer); stop(); };
  },[visible, running, restart, paused]);

  const list = useMemo(() => {
    const find = query.toLowerCase().trim();
    const matching = rows.filter(q => (!errors || failure(q)) && (!find ||
      [q.domain, q.type, sourceLabel(q), resultLabel(q)].some(v => v.toLowerCase().includes(find))));
    return matching.sort((a,b) => {
      const field = sort.field;
      if (field==='time' || field==='elapsed') return (a[field]-b[field])*sort.dir;
      const text = (row: DnsQuery) => field === 'source' ? sourceLabel(row) : field === 'code' ? resultLabel(row) : row[field];
      return text(a).localeCompare(text(b), locale)*sort.dir;
    });
  }, [rows, query, sort, errors, locale, t]);

  useEffect(() => { viewport.current?.scrollTo(0,0); setTop(0); }, [sort, errors, query, restart]);
  const start = Math.max(0,Math.floor(top / height)-5);
  const end = start+Math.ceil((viewport.current?.clientHeight || 1200)/height)+12;
  const empty = !running ? t('dns.emptyStopped') : rows.length ? t('dns.emptyFiltered') : t('dns.emptyWaiting');
  return <div className="dns-view">
    <div className="insight-toolbar">
      <div className="flex items-center gap-2"><Database size={16} />
        <span>
          {t('dns.toolbarCount', {
            shown: list.length,
            total: rows.length,
            status: paused ? t('dns.statusPaused') : t('dns.statusMemory'),
          })}
        </span></div>
      <button className="soft" disabled={!running} aria-pressed={paused} onClick={() => setPaused(!paused)}>
        {paused ? <Play size={14} /> : <Pause size={14} />}{paused ? t('dns.resume') : t('dns.pause')}</button>
      <button className="icon-btn" title={t('dns.clearLog')} aria-label={t('dns.clearLog')} disabled={!rows.length}
        onClick={() => setRestart(v=>v+1)}><Trash2 size={16} /></button>
    </div>
    <div className="flex gap-3">
      <div className="field flex-1"><Search size={16} />
        <input aria-label={t('dns.searchAria')} placeholder={t('dns.searchPlaceholder')} value={query} onChange={e => setQuery(e.target.value)} />
        {query && <button aria-label={t('dns.clearSearchAria')} onClick={() => setQuery('')}><X size={15} /></button>}
      </div>
      <button className="soft dns-errors" aria-pressed={errors} onClick={() => setErrors(!errors)}>{t('dns.onlyErrors')}</button>
    </div>
    {problem && <div className="warning flex justify-between items-center">{problem}
      <button className="soft" onClick={() => setRestart(v=>v+1)}>{t('common.retry')}</button></div>}
    <div className="material dns-table">
      <div className="dns-grid dns-head">
        {cols.map(([field,labelKey]) => <button key={field}
          onClick={() => setSort({field,dir:sort.field === field && sort.dir===1 ? -1 : 1})}>
          {t(labelKey)}{field===sort.field && (sort.dir===1?<ArrowUp size={12}/>:<ArrowDown size={12}/>)}
        </button>)}
      </div>
      <div className="dns-scroll" ref={viewport} onScroll={e => setTop(e.currentTarget.scrollTop)}>
        {!list.length ? <div className="dns-empty"><Globe2 size={26} strokeWidth={1.4}/>{empty}</div> :
          <div style={{height:list.length*height,position:'relative'}}>
            {list.slice(start,end).map((q,i) =>
              <button key={q.id} data-caption className="dns-grid dns-row" style={{top:(start+i)*height,height}}
                onClick={() => {setSelected(q);setCopied(false);}}>
                <span>{timeFormatter.format(q.time)}</span><strong title={q.domain}>{q.domain}</strong>
                <span>{q.type}</span><span className={failure(q)?'dns-failed':'dns-result'} title={resultLabel(q)}>{resultLabel(q)}</span>
                <span title={sourceLabel(q)}>{sourceLabel(q)}</span><span>{t('common.ms', { value: q.elapsed })}</span>
              </button>)}
          </div>}
      </div>
    </div>
    <p className="usage-note">{t('dns.note')}</p>
    {selected && <Dialog title={t('dns.dialogTitle')} close={() => setSelected(null)}>
      <dl className="route-list dns-detail">
        <dt>{t('dns.colDomain')}</dt><dd>{selected.domain}</dd><dt>{t('dns.colTime')}</dt><dd>{timeFormatter.format(selected.time)}</dd>
        <dt>{t('dns.colType')}</dt><dd>{selected.type}</dd><dt>{t('dns.colAnswer')}</dt><dd>{resultLabel(selected)}</dd>
        <dt>{t('dns.detailStatus')}</dt><dd>{selected.code}</dd>
        <dt>{t('dns.colSource')}</dt><dd>{sourceLabel(selected)}</dd><dt>{t('dns.colLatency')}</dt><dd>{t('common.ms', { value: selected.elapsed })}</dd>
      </dl>
      <button className="soft" onClick={async () => {
        try { await navigator.clipboard.writeText(selected.domain); setCopied(true); }
        catch { window.getSelection()?.selectAllChildren(document.querySelector('.dns-detail dd')!); }
      }}>{copied ? <Check size={15}/> : <Copy size={15}/>}{copied ? t('common.copied') : t('dns.copyDomain')}</button>
    </Dialog>}
  </div>;
}
