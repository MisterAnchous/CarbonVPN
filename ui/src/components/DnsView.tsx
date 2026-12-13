import { useEffect, useMemo, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, Check, Copy, Database, Globe2, Pause, Play, Search, Trash2, X } from 'lucide-react';
import { bridge } from '../bridge';
import { usePresentationState } from '../motion';
import type { DnsQuery } from '../types';
import { Dialog } from './Controls';

const cols = [['time','Время'], ['domain','Домен'], ['type','Тип'], ['code','Ответ'], ['source','Источник'], ['elapsed','Задержка']] as const;
type Field = typeof cols[number][0];
const time = new Intl.DateTimeFormat('ru-RU', { hour:'2-digit', minute:'2-digit', second:'2-digit' });
const failure = (q: DnsQuery) => q.code !== 'NOERROR';
const source = (q: DnsQuery) => q.cached ? 'Кеш' : q.source;
const result = (q: DnsQuery) => failure(q) ? q.code : (q.answers.join(', ') || 'Нет записей');
function samples(): DnsQuery[] {
  return ['youtube.com','api.telegram.org','cdn.discordapp.com','example.invalid','github.com','fonts.gstatic.com','t.me','store.steampowered.com'].map(
    (domain,i) => ({ id:8-i,domain,time:Date.now()-i*6300,type:i===5?'AAAA':'A',code:i===3?'NXDOMAIN':'NOERROR',
      cached:i%3===1, source:i%3===1?'Cache':'1.1.1.1', elapsed:[24,0,45,17,0,31,26,0][i],
      answers: i===3 ? [] : i===5 ? ['2001:db8::4'] : ['192.0.2.'+(25+i)] }));
}

const height = 43;
export function DnsView({ running }: { running: boolean }) {
  const { visible } = usePresentationState();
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
        if (!disposed) { stop(); setProblem('Журнал недоступен. Проверьте подключение и версию ядра.'); }
      }
    };
    void poll();
    return () => { disposed = true; window.clearTimeout(timer); stop(); };
  },[visible, running, restart, paused]);

  const list = useMemo(() => {
    const find = query.toLowerCase().trim();
    const matching = rows.filter(q => (!errors || failure(q)) && (!find ||
      [q.domain, q.type, source(q), result(q)].some(v => v.toLowerCase().includes(find))));
    return matching.sort((a,b) => {
      const field = sort.field;
      if (field==='time' || field==='elapsed') return (a[field]-b[field])*sort.dir;
      const text = (row: DnsQuery) => field === 'source' ? source(row) : field === 'code' ? result(row) : row[field];
      return text(a).localeCompare(text(b),'ru')*sort.dir;
    });
  }, [rows, query, sort, errors]);

  useEffect(() => { viewport.current?.scrollTo(0,0); setTop(0); }, [sort, errors, query, restart]);
  const start = Math.max(0,Math.floor(top / height)-5);
  const end = start+Math.ceil((viewport.current?.clientHeight || 1200)/height)+12;
  const empty = !running ? 'Запустите ядро, чтобы увидеть DNS-запросы.' : rows.length ? 'Запросы с таким фильтром не найдены.' : 'Ожидаем DNS-запросы…';
  return <div className="dns-view">
    <div className="insight-toolbar">
      <div className="flex items-center gap-2"><Database size={16} />
        <span>{list.length} из {rows.length} · {paused ? 'сбор приостановлен' : 'до 2 000 записей в памяти'}</span></div>
      <button className="soft" disabled={!running} aria-pressed={paused} onClick={() => setPaused(!paused)}>
        {paused ? <Play size={14} /> : <Pause size={14} />}{paused ? 'Продолжить' : 'Пауза'}</button>
      <button className="icon-btn" title="Очистить журнал" aria-label="Очистить журнал" disabled={!rows.length}
        onClick={() => setRestart(v=>v+1)}><Trash2 size={16} /></button>
    </div>
    <div className="flex gap-3">
      <div className="field flex-1"><Search size={16} />
        <input aria-label="Поиск DNS" placeholder="Домен, IP, тип записи или ответ" value={query} onChange={e => setQuery(e.target.value)} />
        {query && <button aria-label="Очистить поиск" onClick={() => setQuery('')}><X size={15} /></button>}
      </div>
      <button className="soft dns-errors" aria-pressed={errors} onClick={() => setErrors(!errors)}>Только ошибки</button>
    </div>
    {problem && <div className="warning flex justify-between items-center">{problem}
      <button className="soft" onClick={() => setRestart(v=>v+1)}>Повторить</button></div>}
    <div className="material dns-table">
      <div className="dns-grid dns-head">
        {cols.map(([field,label]) => <button key={field}
          onClick={() => setSort({field,dir:sort.field === field && sort.dir===1 ? -1 : 1})}>
          {label}{field===sort.field && (sort.dir===1?<ArrowUp size={12}/>:<ArrowDown size={12}/>)}
        </button>)}
      </div>
      <div className="dns-scroll" ref={viewport} onScroll={e => setTop(e.currentTarget.scrollTop)}>
        {!list.length ? <div className="dns-empty"><Globe2 size={26} strokeWidth={1.4}/>{empty}</div> :
          <div style={{height:list.length*height,position:'relative'}}>
            {list.slice(start,end).map((q,i) =>
              <button key={q.id} data-caption className="dns-grid dns-row" style={{top:(start+i)*height,height}}
                onClick={() => {setSelected(q);setCopied(false);}}>
                <span>{time.format(q.time)}</span><strong title={q.domain}>{q.domain}</strong>
                <span>{q.type}</span><span className={failure(q)?'dns-failed':'dns-result'} title={result(q)}>{result(q)}</span>
                <span title={source(q)}>{source(q)}</span><span>{q.elapsed} мс</span>
              </button>)}
          </div>}
      </div>
    </div>
    <p className="usage-note">Только запросы, обработанные CarbonVPN. При уходе с вкладки или сворачивании окна журнал очищается.</p>
    {selected && <Dialog title="DNS-запрос" close={() => setSelected(null)}>
      <dl className="route-list dns-detail">
        <dt>Домен</dt><dd>{selected.domain}</dd><dt>Время</dt><dd>{time.format(selected.time)}</dd>
        <dt>Тип</dt><dd>{selected.type}</dd><dt>Ответ</dt><dd>{result(selected)}</dd>
        <dt>Статус</dt><dd>{selected.code}</dd>
        <dt>Источник</dt><dd>{source(selected)}</dd><dt>Задержка</dt><dd>{selected.elapsed} мс</dd>
      </dl>
      <button className="soft" onClick={async () => {
        try { await navigator.clipboard.writeText(selected.domain); setCopied(true); }
        catch { window.getSelection()?.selectAllChildren(document.querySelector('.dns-detail dd')!); }
      }}>{copied ? <Check size={15}/> : <Copy size={15}/>}{copied ? 'Скопировано' : 'Копировать домен'}</button>
    </Dialog>}
  </div>;
}
