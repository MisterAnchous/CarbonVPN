import { useEffect, useRef, useState } from 'react';
import { Check, Signal, Server, Gamepad2, Mic, Activity } from 'lucide-react';
import { bridge } from '../bridge';
import { regions, type GameRequest, type GameResult, type GameStatus } from '../game';
import { useI18n, type TranslationKey } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot } from '../types';
import { formatBytes } from '../utils/formatters';
import { GameJournal, GameCosts, RegionPicker } from './GameJournal';
import { VpsWizard } from './VpsWizard';

type Props = { state: AppStateSnapshot; openProfiles: () => void };
const statusKey = (key: string) => ('game.' + key) as TranslationKey;

export function GameView({ state, openProfiles }: Props) {
  const { t } = useI18n();
  const [tab, setTab] = useState<'before' | 'history' | 'price'>('before');
  const [status, setStatus] = useState<GameStatus>();
  const [region, setRegion] = useState<string>(regions[0]);
  const [selected, setSelected] = useState<string[]>([]);
  const [source, setSource] = useState('all');
  const [result, setResult] = useState<GameResult>();
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState('');
  const [vps, setVps] = useState(false);
  const [process, setProcess] = useState(state.gamePriority?.process ?? 'steam.exe');
  const [down, setDown] = useState(String(state.gamePriority?.download ?? 10));
  const [up, setUp] = useState(String(state.gamePriority?.upload ?? 2));
  const [expand, setExpand] = useState(false);
  const [cancel, setCancel] = useState(false);
  const pending = useRef(false);
  const polling = useRef<Promise<void> | null>(null);
  const mounted = useRef(true);
  useDeepSleepBlocker(!!busy);
  const game = state.gameServer;
  const preview = !bridge.isNativeHost || state.isPreviewMode;
  const eligible = state.servers.filter(n => n.id && (preview ? n.carriesUdp : status?.eligible.includes(n.id)));
  const options = eligible.filter(n => source === 'all' || (source === 'vps' ? n.isPersonalServer : !n.isPersonalServer));
  const names = new Map(state.servers.map(n => [n.id, n.name]));
  const name = (id: string) => names.get(id) ?? (id === 'DIRECT' || id === 'REJECT' ? id : t('game.missing'));
  const current = game || status?.primary;

  useEffect(() => {
    mounted.current = true;
    if (preview || tab !== 'before') return;
    let valid = true;
    const fetch = () => {
      if (pending.current || polling.current || document.hidden) return;
      polling.current = bridge.game('status').then(r => {
        if (valid && r.status) setStatus(r.status);
        if (valid && r.state === 'failed') { setStatus(undefined); setMessage('failed'); }
      }).catch(() => { if (valid) setMessage('failed'); }).finally(() => { polling.current = null; });
    };
    fetch();
    const timer = window.setInterval(fetch, 3000);
    return () => { valid = false; clearInterval(timer); };
  }, [tab, preview, state.coreRunning, game]);

  useEffect(() => () => {
    mounted.current = false;
    if (pending.current) void bridge.game('cancel').catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!status || !eligible.length) return;
    setSelected(old => {
      const retained = old.filter(id => status.eligible.includes(id));
      return retained.length ? retained : current && status.eligible.includes(current) ? [current] : [];
    });
  }, [status?.eligible.join('/'), current]);

  async function run(action: string, options: GameRequest = {}) {
    if (pending.current) return;
    pending.current = true;
    setBusy(action);
    setCancel(false);
    setMessage('');
    if (action === 'measure') setResult(undefined);
    try {
      await polling.current;
      if (!mounted.current) return;
      const response = await bridge.game(action, options);
      if (response.status) setStatus(response.status);
      if (response.scores) setResult(response);
      else {
        setMessage(response.state);
        if (['applied', 'reset', 'expired'].includes(response.state)) setResult(undefined);
      }
    } catch { setMessage('failed'); }
    finally { pending.current = false; setBusy(''); }
  }

  const issue = preview ? 'preview' : status?.issue;
  const ms = (value: number) => t('common.ms', { value });
  return <div className="game-view space-y-4 pb-8" data-testid="game-view">
    <div className="flex items-center justify-between gap-3 flex-wrap">
      <h1 className="text-lg font-bold">{t('game.title')} · CS2</h1>
      <div className="segmented">
        {(['before', 'history', 'price'] as const).map(item =>
          <button key={item} disabled={!!busy} aria-pressed={tab === item} data-game-tab={item}
            onClick={() => setTab(item)}>{t(statusKey(item))}</button>)}
      </div>
    </div>
    {tab === 'before' && <>
      <section className="material tool-panel">
        <div className="game-presence">
          <div><Gamepad2 size={18} /><strong>CS2</strong>
            <span className={status?.cs2 || status?.playing ? 'tool-ok' : 'muted'}>
              {t(status?.playing ? 'game.traffic' : status?.cs2 ? 'game.found' : 'game.idle')}</span>
            {status?.playing && <span>{formatBytes(status.gameBytes)}</span>}
          </div>
          <div><Mic size={16} /><strong>Discord</strong>
            <span className={status?.discord || status?.voice ? 'tool-ok' : 'muted'}>
              {t(status?.voice ? 'game.traffic' : status?.discord ? 'game.found' : 'game.idle')}</span>
            {status?.voice && <span>{formatBytes(status.voiceBytes)}</span>}
          </div>
        </div>
        <div className="game-route">
          <div>
            <p className="muted">{t('game.selected')}</p>
            <strong>{game ? name(game) : t('game.normal')}</strong>
            {status?.route && <p className="tool-ok">{t('game.observed', { server: name(status.route) })}</p>}
          </div>
          {!!game && <button className="soft" disabled={!!busy || status?.playing}
            onClick={() => void run('reset')}>{t('game.restore')}</button>}
        </div>
        <p className="muted">{t('game.rulePriority')}</p>
        {status?.stalled && <p className="error-box">{t('game.stalled')}</p>}
        {game && status && !status.eligible.includes(game) && <p className="error-box">{t('game.blocked')}</p>}
        {issue && <p role="status" className="muted">{t(statusKey(issue))}</p>}
        {(!state.servers.length || !eligible.length) && <div className="flex flex-wrap gap-2">
          <button className="soft" onClick={openProfiles}>{t('game.add')}</button>
          <button className="soft" onClick={() => setVps(true)}><Server size={15} />{t('vps.title')}</button>
        </div>}
      </section>
      {!!state.servers.length && !status?.playing && <section className="material tool-panel">
        <div className="game-route">
          <h2>{t('game.compare')}</h2>
          <RegionPicker region={region} change={r => { setRegion(r); setResult(undefined); }} disabled={!!busy} />
        </div>
        <p className="muted">{t('game.scope')}</p>
        <div className="game-route">
          <div className="segmented">
            {['all', 'subscription', 'vps'].map(mode =>
              <button key={mode} disabled={!!busy} aria-pressed={source === mode}
                onClick={() => { setSource(mode); setExpand(false); }}>{t(statusKey(mode))}</button>)}
          </div>
          <span className="muted">{t('game.chosen', { n: selected.length })}</span>
        </div>
        <div className="game-servers">
          {options.slice(0, expand ? options.length : 6).map(n => {
            const id = n.id!;
            const checked = selected.includes(id);
            return <label key={id} title={n.providerTitle ?? ''}>
              <input type="checkbox" checked={checked} disabled={!!busy || !checked && selected.length >= 4}
                onChange={() => { setSelected(checked ? selected.filter(x => x !== id) : [...selected, id]); setResult(undefined); }} />
              <span>{n.name}</span>
              <small>{current === id ? t('game.current') : n.isPersonalServer ? 'VPS' : n.protocol}</small>
            </label>;
          })}
          {!options.length && <span className="muted">{t('game.none')}</span>}
        </div>
        {options.length > 6 && !expand && <div><button className="soft" onClick={() => setExpand(true)}>
          {t('game.more', { n: options.length - 6 })}</button></div>}
        {source === 'vps' && <div><button className="soft" onClick={() => setVps(true)}><Server size={15} />{t('vps.title')}</button></div>}
        {source !== 'all' && selected.some(id => !options.some(n => n.id === id)) &&
          <p className="muted">{t('game.also')} · {selected.filter(id => !options.some(n => n.id === id)).map(name).join(', ')}</p>}
        <div className="flex flex-wrap gap-2">
          <button className="primary" data-testid="measure-game" disabled={!!busy || !!issue || !selected.length}
            onClick={() => void run('measure', { region, servers: selected })}><Signal size={16} />
            {t(busy === 'measure' ? 'game.testing' : 'game.test')}</button>
          {busy === 'measure' && <button className="soft" disabled={cancel}
            onClick={() => { setCancel(true); void bridge.game('cancel').catch(() => setMessage('failed')); }}>
            {t('common.cancel')}</button>}
        </div>
        {result?.scores && <>
          <div className="game-results" data-testid="game-results">
            {result.scores.map(r => <div key={r.server} className="game-route">
              <div>
                <strong>{name(r.server)}</strong>
                {r.suggested && <span className="tool-ok"> · {t('game.suggest')}</span>}
                <p className="muted">{t('game.replies', { n: r.replies })}{!!r.replies && ' · ' +
                  t('game.stats', { median: ms(r.typicalMs), peak: ms(r.worstMs), jitter: ms(r.jitterMs), spikes: r.spikes })}</p>
              </div>
              {r.server === game ? <Check size={18} /> :
                <button className="soft" disabled={!!busy || !!issue || r.replies < 5}
                  onClick={() => void run('apply', { token: result.token, server: r.server })}>{t('game.choose')}</button>}
            </div>)}
          </div>
          {!result.scores.some(r => r.suggested) && <p className="muted">{t('game.keep')}</p>}
          <p>{t('game.lock')}</p>
        </>}
      </section>}
      {message && <p className={['priority','applied','reset','cancelled'].includes(message) ? 'tool-ok' : 'error-box'}
        role="status">{t(statusKey(message))}</p>}
      <section className="material tool-panel">
        <div className="game-route">
          <h2 className="flex gap-2 items-center"><Activity size={16} />{t('game.priorityTitle')}</h2>
          {!!state.gamePriority && <span className="tool-ok">{t(status?.priority ? 'game.limiting' : 'game.armed')}</span>}
        </div>
        <p className="muted">{t('game.priorityHelp')}</p>
        <div className="tool-fields">
          <label>{t('game.background')}<select value={process}
            onChange={e => setProcess(e.target.value)}>
            {['steam.exe', 'EpicGamesLauncher.exe', 'Battle.net.exe', 'EADesktop.exe', 'UbisoftConnect.exe',
              'qbittorrent.exe', 'OneDrive.exe', 'Dropbox.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe']
              .map(p => <option key={p}>{p}</option>)}
          </select></label>
          <label>↓ {t('limits.unit')}<input type="number" min={0} max={10000} value={down}
            onChange={e => setDown(e.target.value)} /></label>
          <label>↑ {t('limits.unit')}<input type="number" min={0} max={10000} value={up}
            onChange={e => setUp(e.target.value)} /></label>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className="soft" disabled={!!busy || preview || !process.trim() || !(Number(down) || Number(up))}
            onClick={() => void run('priority', { priority: { process: process.trim(), download: Number(down), upload: Number(up) } })}>
            {t('common.apply')}</button>
          {state.gamePriority && <button className="soft" disabled={!!busy}
            onClick={() => void run('priority')}>{t('game.stopPriority')}</button>}
        </div>
        {status?.priorityFault && <p className="error-box">{t('game.priorityFault')}</p>}
      </section>
    </>}
    {tab === 'history' && <GameJournal state={state} startRegion={region} />}
    {tab === 'price' && <GameCosts />}
    {vps && <VpsWizard state={state} close={() => setVps(false)} />}
  </div>;
}
