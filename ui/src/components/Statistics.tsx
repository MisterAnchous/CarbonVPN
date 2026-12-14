import { useEffect, useMemo, useState } from 'react';
import { AppWindow, ArrowDown, ArrowUp, ChartNoAxesCombined, ChevronDown, Chrome, Gamepad2,
  Globe2, Music2, Play, Send, Trash2, Twitch, Youtube } from 'lucide-react';
import { bridge } from '../bridge';
import { translate, useI18n, type TranslationKey } from '../i18n';
import { usePresentationState } from '../motion';
import { profilesOf } from '../subscriptions';
import type { AppStateSnapshot, TrafficReport, TrafficRow } from '../types';
import { formatBytes } from '../utils/formatters';
import { Confirm } from './Controls';

type Amount = { upload: number; download: number };
type Bucket = Amount & { day: number; date: Date };
type Period = 1 | 7 | 30 | 365;
const periods: ReadonlyArray<readonly [Period, TranslationKey]> = [
  [1, 'stats.periodToday'],
  [7, 'stats.period7d'],
  [30, 'stats.period30d'],
  [365, 'stats.period12m'],
];
const bytes = (a: Amount) => a.upload + a.download;
const zero = () => ({ upload: 0, download: 0 });
const add = (a: Amount, b: Amount) => { a.upload += b.upload; a.download += b.download; };
const stamp = (d: Date) => 10000 * d.getFullYear() + 100 * (d.getMonth() + 1) + d.getDate();
function date(day: number) {
  return new Date(Math.floor(day / 10000), Math.floor(day / 100) % 100 - 1, day % 100, 12);
}
function offset(day: number, days: number) {
  const d = date(day);
  d.setDate(d.getDate() + days);
  return d;
}

const apps = {
  youtube: ['YouTube', Youtube, '#ff817d'], telegram: ['Telegram', Send, '#71c9fc'],
  discord: ['Discord', Gamepad2, '#aba1ff'], chrome: ['Chrome', Chrome, '#75dbc5'],
  spotify: ['Spotify', Music2, '#7ce3a6'], twitch: ['Twitch', Twitch, '#cda3ff'],
  netflix: ['Netflix', Play, '#ff8583'], msedge: ['Edge', Globe2, '#7fc6fb'],
  firefox: ['Firefox', Globe2, '#ffb081'], steam: ['Steam', Gamepad2, '#95bffc'],
  unknown: ['', AppWindow, '#a0a9b5'], other: ['', AppWindow, '#a0a9b5'],
} as const;

function summarize(report: TrafficReport, provider: string, period: Period) {
  const today = report.today;
  const month = period === 365;
  const totals = periods.map(() => zero());
  const first = date(today);
  first.setDate(1);
  first.setMonth(first.getMonth() - 11);
  const starts = periods.map(([n]) => n === 365 ? stamp(first) : stamp(offset(today, 1 - n)));
  const byApp = new Map<string,Amount>();
  const series: Bucket[] = [];
  if (month) {
    for (let d = new Date(first); stamp(d) <= today; d.setDate(1), d.setMonth(d.getMonth() + 1))
      series.push({ ...zero(), day: Math.floor(stamp(d)/100), date: new Date(d) });
  } else {
    for (let i=1-period; i<=0; i++) {
      const dt = offset(today,i);
      series.push({ ...zero(), day: stamp(dt), date:dt });
    }
  }
  const buckets = new Map(series.map(b => [b.day, b]));
  const selected = periods.findIndex(([n]) => n === period);
  for (const row of report.rows) {
    if ((provider && provider !== row.provider) || row.day > today) continue;
    starts.forEach((start, i) => { if (row.day >= start) add(totals[i], row); });
    if (row.day < starts[selected]) continue;
    const slot = buckets.get(month ? Math.floor(row.day/100) : row.day);
    if (slot) add(slot, row);
    const key = row.app.replace(/\.exe$/i, '').toLowerCase();
    const app = byApp.get(key) ?? zero();
    add(app, row);
    byApp.set(key, app);
  }
  return { series, totals, amount: totals[selected], ordered: [...byApp].sort((a,b) => bytes(b[1])-bytes(a[1])) };
}

function demoData(): TrafficReport {
  const today = stamp(new Date()), rows: TrafficRow[] = [];
  for (let i=0; i<70; i++) {
    const factor = i === 0 ? 1 : .45 + ((i*17)%11)/10;
    for (const [app,size] of Object.entries({ YouTube:6.4, Telegram:3.8, Discord:2.1, 'chrome.exe':1.7,
      'steam.exe':.5, 'example.exe':.3 })) {
      rows.push({ day:stamp(offset(today,-i)), provider:'demo', app,
        upload:Math.round(2**30*factor*size*.14), download:Math.round(2**30*factor*size*.86) });
    }
  }
  return { today, rows };
}

function Chart({ series, amount, period }: { series: Bucket[]; amount: Amount; period: Period }) {
  const { t, language, locale } = useI18n();
  const [focus, setFocus] = useState<number>();
  const peak = Math.max(1,...series.map(bytes));
  const hovered = focus == null ? null : series[focus];
  const shown = hovered ?? amount;
  const label = (d: Date, long = false) => d.toLocaleDateString(locale, period === 365 ?
    { month:'short', year:long ? 'numeric': undefined } : { day:'numeric', month:long || period === 7 ? 'short' : undefined });
  const downPct = bytes(amount) > 0 ? Math.round((100 * amount.download) / bytes(amount)) : 0;
  return <section className="material chart-card">
    <div className="chart-caption">
      <h2>{hovered ? label(hovered.date,true) : t('stats.chartTitle')}</h2>
      <span className="chart-down"><ArrowDown size={14} />{formatBytes(shown.download, language)}</span>
      <span className="chart-up"><ArrowUp size={14} />{formatBytes(shown.upload, language)}</span>
    </div>
    {bytes(amount) === 0 ? <div className="empty-chart">{t('stats.chartEmpty')}</div> :
      period === 1 ? <div className="today-split">
        <div><i style={{width: amount.download / bytes(amount) * 100 + '%'}} /></div>
        <p>{t('stats.todayDownload', { pct: downPct })}</p>
        <p>{t('stats.todayUpload', { pct: 100 - downPct })}</p>
      </div> :
      <div className="daily-bars" data-count={period} onMouseLeave={() => setFocus(undefined)}>
        {series.map((bucket,i) => <button key={bucket.day} type="button" className="daily-bar" data-caption
          aria-label={t('stats.barAria', {
            date: label(bucket.date, true),
            down: formatBytes(bucket.download, language),
            up: formatBytes(bucket.upload, language),
          })}
          data-hovered={focus === i} onFocus={() => setFocus(i)} onBlur={() => setFocus(undefined)}
          onMouseEnter={() => setFocus(i)} onClick={() => setFocus(i)}>
          <div className="bar-stack" style={{ height: Math.max(bytes(bucket) ? 2 : 0, 100*bytes(bucket)/peak) + '%' }}>
            <i style={{ flexGrow:bucket.upload }} /><i style={{ flexGrow:bucket.download }} />
          </div>
          <span>{period !== 30 || i%4 === 0 ? label(bucket.date) : ''}</span>
        </button>)}
      </div>}
  </section>;
}

export function Statistics({ state }: { state: AppStateSnapshot }) {
  const { t, language } = useI18n();
  const { visible } = usePresentationState();
  const [report,setReport] = useState<TrafficReport | null>(() => bridge.isNativeHost ? null : demoData());
  const [problem,setProblem] = useState('');
  const [period,setPeriod] = useState<Period>(7);
  const [provider,setProvider] = useState('');
  const [expanded,setExpanded] = useState(false);
  const [clear,setClear] = useState(false);
  const [clearing,setClearing] = useState(false);
  useEffect(() => {
    if (!bridge.isNativeHost || !visible || clearing) return;
    let active = true, timer = 0;
    const poll = async () => {
      try {
        const value = await bridge.getTraffic(true);
        if (active) { setReport(value); setProblem(''); }
      } catch {
        if (active) setProblem(translate('stats.loadFailed'));
      } finally {
        if (active && state.coreRunning) timer = window.setTimeout(poll, 5000);
      }
    };
    void poll();
    return () => { active = false; window.clearTimeout(timer); };
  },[visible, state.coreRunning, clearing]);

  const reset = async () => {
    setClearing(true);
    try {
      if (bridge.isNativeHost) await bridge.clearTraffic();
      setReport({ today: stamp(new Date()), rows: [] });
      setProvider('');
      setProblem('');
    } catch { setProblem(t('stats.clearFailed')); }
    finally { setClearing(false); }
  };

  const data = useMemo(() => report && summarize(report,provider,period),[report,provider,period]);
  const providers = profilesOf(state);
  if (!data || !report) return <p className="muted">{problem || t('stats.loading')}</p>;
  const known = new Map(providers.map(p => [p.id, p.title]));
  for (const row of report.rows) if (!known.has(row.provider))
    known.set(row.provider, t('stats.deletedProfile', { id: row.provider.slice(0,4) }));

  const { ordered, series, amount, totals } = data;
  const list = expanded || ordered.length <= 5 ? ordered : ordered.slice(0,4);
  if (list.length < ordered.length) {
    const rest = zero();
    ordered.slice(4).forEach(([,a]) => add(rest,a));
    list.push(['other', rest]);
  }

  return <div className="statistics">
    <div className="insight-toolbar">
      <div className="flex items-center gap-2"><ChartNoAxesCombined size={17} />
        <span>{t('stats.toolbarSubtitle')}</span></div>
      {known.size > 1 && <select className="provider-filter" value={provider} aria-label={t('stats.providerFilterAria')}
        onChange={e => setProvider(e.target.value)}>
        <option value="">{t('common.allSubscriptions')}</option>
        {[...known].map(([id,title]) => <option key={id} value={id}>{title}</option>)}
      </select>}
      <button className="icon-btn" title={t('stats.clearTitle')} aria-label={t('stats.clearTitle')}
        disabled={!report.rows.length || clearing} onClick={() => setClear(true)}><Trash2 size={16} /></button>
    </div>
    {(problem || report.warning) && <p className="warning">{problem || report.warning}</p>}
    <div className="periods" role="group" aria-label={t('stats.periodGroupAria')}>
      {periods.map(([n,labelKey],i) => <button key={n} className="material period" aria-pressed={n === period}
        onClick={() => {setPeriod(n); setExpanded(false);}}>
        <span>{t(labelKey)}</span>
        <strong>{formatBytes(bytes(totals[i]), language)}</strong>
      </button>)}
    </div>
    <Chart key={period + provider} series={series} amount={amount} period={period} />
    <section className="material app-usage">
      <div className="chart-caption"><h2>{t('stats.appsHeading')}</h2><span>{formatBytes(bytes(amount), language)}</span></div>
      {!list.length && <p className="muted">{t('stats.appsEmpty')}</p>}
      {list.map(([name, value]) => {
        const [rawTitle, Icon, color] = Object.hasOwn(apps, name)
          ? apps[name as keyof typeof apps] : [name, AppWindow, '#9eabbc'] as const;
        const title = name === 'unknown' ? t('stats.appUnknown') : name === 'other' ? t('stats.appOther') : rawTitle;
        const share = bytes(value) / Math.max(1,bytes(amount));
        return <div key={name} className="app-usage-row" title={t('stats.appRowTitle', {
          down: formatBytes(value.download, language),
          up: formatBytes(value.upload, language),
        })}>
          <div className="min-w-0 flex gap-2 items-center"><Icon size={16} color={color} /><span className="truncate">{title}</span></div>
          <div className="app-usage-track">
            <i style={{width: 100*value.download/bytes(amount)+'%'}} />
            <i style={{width: 100*value.upload/bytes(amount)+'%'}} />
          </div>
          <small>{share < .01 ? '<1' : Math.round(share*100)}%</small>
          <strong>{formatBytes(bytes(value), language)}</strong>
        </div>;
      })}
      {ordered.length > 5 && <button className="usage-more" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
        {expanded ? t('common.collapse') : t('stats.allApps', { count: ordered.length })}<ChevronDown size={14} /></button>}
    </section>
    <p className="usage-note">{t('stats.retentionNote')}</p>
    {clear && <Confirm title={t('stats.confirmClearTitle')} action={t('common.clear')} close={() => setClear(false)} accept={() => void reset()}
      body={t('stats.confirmClearBody')} />}
  </div>;
}
