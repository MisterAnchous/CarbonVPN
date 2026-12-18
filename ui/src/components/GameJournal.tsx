import { useEffect, useRef, useState } from 'react';
import { Upload } from 'lucide-react';
import { useI18n, type TranslationKey } from '../i18n';
import { gameCost, journalRegions, readCs2Log, regions, type Journal } from '../game';
import type { AppStateSnapshot } from '../types';
import { bridge } from '../bridge';

const key = (part: string) => ('game.' + part) as TranslationKey;
export function RegionPicker({ region, change, disabled = false, journal = false }: {
  region: string; change: (region: string) => void; disabled?: boolean; journal?: boolean;
}) {
  const { t } = useI18n();
  return <select aria-label={t('game.region')} value={region} disabled={disabled}
    onChange={e => change(e.target.value)}>
    {(journal ? journalRegions : regions).map(id => <option key={id} value={id}>{t(key(id))}</option>)}
  </select>;
}

const fields = ['typicalMs', 'p95Ms', 'loss', 'spikes', 'minutes', 'disconnects'] as const;
const initial = { typicalMs: '', p95Ms: '', loss: '', spikes: '', minutes: '', disconnects: '' };

export function GameJournal({ state, startRegion }: { state: AppStateSnapshot; startRegion: string }) {
  const { t } = useI18n();
  const [region, setRegion] = useState(startRegion);
  const [loaded, setLoaded] = useState(false);
  const [route, setRoute] = useState(state.gameServer || 'baseline');
  const [data, setData] = useState<Journal>();
  const [form, set] = useState(initial);
  const [voice, setVoice] = useState(0);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const file = useRef<HTMLInputElement>(null);
  const preview = !bridge.isNativeHost || state.isPreviewMode;
  const rows = new Map([['baseline', t('game.baseline')], ['exitlag', 'ExitLag']]);
  for (const n of state.servers) if (n.id && n.carriesUdp) rows.set(n.id, n.name);
  async function submit(action: string) {
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      const match = action === 'record' ? { region, loaded, route, voice, typicalMs: Number(form.typicalMs),
        p95Ms: Number(form.p95Ms), loss: Number(form.loss), spikes: Number(form.spikes), minutes: Number(form.minutes),
        disconnects: Number(form.disconnects) } : undefined;
      const result = await bridge.game(action, { region, loaded, match });
      if (result.history) {
        setData(result.history);
        if (match) set(initial);
      } else setError(result.state);
    } catch { setError('failed'); }
    finally { setBusy(false); setConfirm(false); }
  }
  useEffect(() => {
    if (preview) return;
    let valid = true;
    setData(undefined);
    setError('');
    bridge.game('history', { region, loaded }).then(res => {
      if (valid && res.history) setData(res.history);
      else if (valid) setError(res.state);
    }).catch(() => { if (valid) setError('failed'); });
    return () => { valid = false; };
  }, [region, loaded, preview]);

  return <>
    <section className="material tool-panel">
      <div className="game-route"><h2>{t('game.protocol')}</h2>
        <RegionPicker region={region} change={setRegion} disabled={busy} journal /></div>
      <label><input type="checkbox" checked={loaded} disabled={busy} onChange={() => setLoaded(!loaded)} />{t('game.loaded')}</label>
      <p className="muted">{t('game.protocolHint')}</p>
      {data?.comparisons.map(row => <div key={row.route} className="game-comparison">
        <div className="game-route">
          <strong>{rows.get(row.route) ?? t('game.missing')}</strong>
          <span className={row.outcome === 'better' ? 'tool-ok' : ''}>
            {t(key(row.outcome))} · {row.matches}</span>
        </div>
        <p>{t('game.summary', { p: row.typicalMs, high: row.p95Ms, loss: Number(row.loss.toFixed(2)),
          spikes: Number(row.spikesPerTen.toFixed(1)), drops: row.disconnects, voice: row.voiceIssues, calls: row.voiceMatches })}</p>
      </div>)}
      <p className="muted">{t('game.tolerance')}</p>
    </section>
    <section className="material tool-panel">
      <div className="game-route">
        <h2>{t('game.recordTitle')}</h2>
        <button className="soft" disabled={busy} onClick={() => file.current?.click()}><Upload size={15} />{t('game.import')}</button>
      </div>
      <input type="file" ref={file} hidden accept=".txt,.log" onChange={async event => {
        const f = event.target.files?.[0];
        event.target.value = '';
        if (!f) return;
        try {
          const values = readCs2Log(await f.slice(-1048576).text());
          if (!values) throw Error();
          set({ ...initial, ...values }); setError('');
        } catch { setError('logMissing'); }
      }} />
      <p className="muted">{t('game.logHelp')}</p>
      <label className="tool-field">{t('game.playedVia')}
        <select value={route} onChange={e => setRoute(e.target.value)}>
          {[...rows].map(([value, name]) => <option key={value} value={value}>{name}</option>)}
        </select>
      </label>
      <div className="tool-fields game-form">
        {fields.map(id => <label key={id}>{t(key(id))}
          <input type="number" step={id === 'loss' ? 0.01 : 1} min={0} value={form[id]}
            onChange={e => set({ ...form, [id]: e.target.value })} /></label>)}
      </div>
      <label className="tool-field">Discord
        <select value={voice} onChange={e => setVoice(Number(e.target.value))}>
          {['noVoice','clearVoice','badVoice'].map((id, i) => <option value={i} key={id}>{t(key(id))}</option>)}
        </select>
      </label>
      <p className="muted">{t('game.spikeHint')}</p>
      {error && <p className="error-box" role="alert">{t(key(error))}</p>}
      <div className="flex flex-wrap gap-2">
        <button className="primary" data-testid="game-record" disabled={busy || preview || !rows.has(route) ||
          fields.some(id => !form[id])} onClick={() => void submit('record')}>{t('game.record')}</button>
        {!!data?.matches.length && <button className="soft" disabled={busy} onClick={() => void submit('undo')}>
          {t('game.undo')}</button>}
        <button className="soft" disabled={busy || preview} onClick={() => confirm ? void submit('clear') : setConfirm(true)}>
          {t(confirm ? 'game.confirmClear' : 'game.clear')}</button>
        {confirm && <button className="soft" onClick={() => setConfirm(false)}>{t('common.cancel')}</button>}
      </div>
      <details>
        <summary>{t('game.logbook')} · {data?.matches.length ?? 0}</summary>
        {data?.matches.map((m, i) => <p key={i}>
          {m.savedAt && new Date(m.savedAt).toLocaleString()} · {rows.get(m.route) ?? t('game.missing')}
          {' · '}{m.typicalMs} / {t('common.ms', { value: m.p95Ms })} · {m.loss}%
        </p>)}
      </details>
    </section>
  </>;
}

export function GameCosts() {
  const { t, language } = useI18n();
  const [prices, setPrices] = useState(['', '0', '', '0']);
  const [paid, setPaid] = useState(false);
  const costs = prices.every(s => s.trim()) ? gameCost(+prices[0], +prices[1], +prices[2], +prices[3], paid) : null;
  const money = (v: number) => new Intl.NumberFormat(language, { style: 'currency', currency: 'RUB' }).format(v);
  return <section className="tool-panel material">
    <h2>{t('game.cost')}</h2>
    <p className="muted">{t('game.costHint')}</p>
    <div className="tool-fields game-prices">
      {['routeCost', 'trafficCost', 'exitCost', 'exitTraffic'].map((id, index) =>
        <label key={id}>{t(key(id))}
          <input type="number" min={0} max={1000000} step={0.01} value={prices[index]}
            onChange={e => setPrices(prices.map((v, i) => i === index ? e.target.value : v))} />
        </label>)}
    </div>
    <label><input type="checkbox" checked={paid} onChange={() => setPaid(!paid)} />{t('game.paid')}</label>
    {costs && <div className="game-cost" role="status">
      <p>{t('game.total')} · <strong>{money(costs.total)}</strong></p>
      <p>{t('game.additional')} · <strong>{money(costs.additional)}</strong></p>
      <p>{t('game.reference')} · <strong>{money(costs.reference)}</strong></p>
      <p>{t(costs.difference === 0 ? 'game.equal' : costs.difference < 0 ? 'game.higher' : 'game.lower')}
        {' · '}<strong>{money(Math.abs(costs.difference))}</strong></p>
    </div>}
  </section>;
}
