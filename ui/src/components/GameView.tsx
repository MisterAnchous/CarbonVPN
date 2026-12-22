import { useEffect, useMemo, useRef, useState } from 'react';
import { Activity, ArrowDownToLine, Check, ChevronDown, ChevronRight, Crosshair, Gamepad2,
  Globe, Info, LockKeyhole, Monitor, MousePointer2, RefreshCw, Search, WandSparkles } from 'lucide-react';
import { bridge } from '../bridge';
import type { GameRequest, GameStatus } from '../game';
import { useI18n, type TranslationKey } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import { pingGameList, pingTime, startPing, usePingRow } from '../ping';
import type { AppStateSnapshot, ServerNodeDto } from '../types';
import { formatBytes, formatPing, formatUpdatedTime, getPingTone, stripFlagEmojis } from '../utils/formatters';
import { serverId } from '../utils/servers';
import { CountryFlag } from './CountryFlag';
import { Dialog } from './Controls';

const background = ['steam.exe', 'EpicGamesLauncher.exe', 'Battle.net.exe', 'EADesktop.exe', 'UbisoftConnect.exe',
  'qbittorrent.exe', 'OneDrive.exe', 'Dropbox.exe', 'chrome.exe', 'msedge.exe', 'firefox.exe'];
const key = (name: string) => ('game.' + name) as TranslationKey;
const appName = (name: string) => name.replace(/\.exe$/i, '').replace(/^./, c => c.toUpperCase());
const label = (n: ServerNodeDto) => stripFlagEmojis(n.name);
const detail = (n: ServerNodeDto) => [n.providerTitle, n.protocol.toUpperCase()].filter(Boolean).join(' · ');

function Ping({ node, showTime = false }: { node: ServerNodeDto; showTime?: boolean }) {
  const { t, language } = useI18n();
  const result = usePingRow(serverId(node));
  const stamp = showTime ? pingTime(serverId(node)) : undefined;
  if (typeof result === 'string') return <span className="testing" aria-busy />;
  const ms = result === undefined ? node.pingMs : result;
  return <><b className={'ping ' + getPingTone(ms)}>{formatPing(ms, language)}</b>
    {showTime && stamp && !!ms && <span className="push">{t('game.updated', { time: formatUpdatedTime(stamp, language) })}</span>}</>;
}

export function GameView({ state, openProfiles }: { state: AppStateSnapshot; openProfiles: () => void }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<GameStatus>();
  const [busy, setBusy] = useState('');
  const [message, setMessage] = useState('');
  const [manual, setManual] = useState(!!state.gameServer && !state.gameRegion);
  const [picker, setPicker] = useState(false);
  const [region, setRegion] = useState(state.gameRegion || '');
  const [choice, setChoice] = useState(state.gameServer || '');
  const [query, setQuery] = useState('');
  const [limit, setLimit] = useState(false);
  const [process, setProcess] = useState(state.gamePriority?.process ?? 'steam.exe');
  const [down, setDown] = useState(String(state.gamePriority?.download ?? 10));
  const [up, setUp] = useState(String(state.gamePriority?.upload ?? 0));
  const [demo, setDemo] = useState<string | null>(null);
  const preview = !bridge.isNativeHost || state.isPreviewMode || state.isSelfTestMode;
  const pending = useRef(false);
  const polling = useRef<Promise<void> | null>(null);
  const mounted = useRef(true);
  useDeepSleepBlocker(!!busy);
  const game = preview ? demo : state.gameServer;
  const locked = !!status?.playing;
  const issue = preview ? '' : status?.issue;
  const available = useMemo(() => {
    const ids = new Set(status?.eligible);
    return state.servers.filter(n => preview ? n.carriesUdp !== false : ids.has(serverId(n)));
  }, [state.servers, preview, status]);
  const names = available.map(serverId);
  const regions = [...new Set(available.map(n => status?.areas?.[serverId(n)] || 'eu'))];
  const area = region || (regions.includes('eu') ? 'eu' : regions[0]) || 'eu';
  const selected = available.find(n => serverId(n) === choice) ?? available[0];
  const observed = status?.route;
  const current = state.servers.find(n => serverId(n) === (observed || game));
  const connected = locked && !!observed && !!current && !status?.stalled;
  const results = available.filter(n => [n.name, n.providerTitle, n.protocol, n.countryNameRu, n.countryCode]
    .some(s => s?.toLowerCase().includes(query.trim().toLowerCase())));
  const disabled = !!busy || locked;
  const priority = state.gamePriority;

  useEffect(() => {
    mounted.current = true;
    if (preview) return;
    let valid = true;
    function poll() {
      if (pending.current || polling.current || document.hidden) return;
      polling.current = bridge.game('status').then(r => {
        if (valid) setStatus(r.status);
        if (valid && r.state === 'failed') setMessage('failed');
      }).catch(() => { if (valid) setMessage('failed'); }).finally(() => { polling.current = null; });
    }
    poll();
    const timer = window.setInterval(poll, 3000);
    return () => { valid = false; clearInterval(timer); };
  }, [preview, state.coreRunning, game]);
  useEffect(() => () => {
    mounted.current = false;
    if (pending.current) void bridge.game('cancel').catch(() => undefined);
  }, []);
  const pingScope = names.join('\0');
  useEffect(() => {
    if (picker && pingScope && !locked && !state.isPreviewMode && !state.isSelfTestMode)
      return pingGameList(pingScope.split('\0'));
  }, [picker, locked, pingScope, state.isPreviewMode, state.isSelfTestMode]);

  async function run(action: string, options: GameRequest = {}) {
    if (pending.current) return;
    if (preview) {
      if (action === 'priority') { setMessage('preview'); return; }
      setDemo(action === 'reset' ? null : options.server || names[0] || null);
      setPicker(false);
      return;
    }
    pending.current = true;
    setBusy(action);
    setMessage('');
    try {
      await polling.current;
      if (!mounted.current) return;
      const response = await bridge.game(action, options);
      if (response.status) setStatus(response.status);
      if (response.state === 'applied' || response.state === 'reset') {
        setPicker(false);
        if (response.state === 'applied') {
          const snapshot = await bridge.getState();
          const id = snapshot.gameServer;
          setChoice(id || '');
          if (id && !snapshot.servers.find(n => serverId(n) === id)?.pingMs) void startPing([id]);
        }
      } else if (response.state === 'priority') setLimit(false);
      else setMessage(response.state);
    } catch { setMessage('failed'); }
    finally { pending.current = false; setBusy(''); }
  }

  function showManual() {
    setManual(true);
    setPicker(true);
    setQuery('');
    setMessage('');
    setChoice(game || status?.primary || '');
  }
  const action = () => manual ? selected && run('manual', { server: serverId(selected) }) : run('auto', { region: area });
  const changing = !!game && (!manual && state.gameRegion !== area || manual && picker);
  const primary = status?.primary || state.activeMainNode;
  const primaryNode = state.servers.find(n => serverId(n) === primary);
  const primaryLabel = primaryNode ? label(primaryNode) : t('game.normal');
  return <div className="studio game-view" data-testid="game-view">
    <div className="row top"><h1>{t('game.title')}</h1>
      {locked && <span className="sm row push"><LockKeyhole size={15}/>{t('game.during')}</span>}</div>
    <div className="stack">
      <section className="card">
        <div className="row banner gap16"><div className="icon"><Crosshair size={26}/></div>
          <div><h2>Counter-Strike 2</h2><small>{t(status?.cs2 || locked ? 'game.live' : 'game.closed')}</small></div>
          <div className="row push"><b>{t('game.separate')}</b>
            <button className={'toggle' + (game ? ' on' : '')} role="switch" aria-checked={!!game} aria-label={t('game.separate')}
              disabled={disabled || (!game && (!!issue || !selected || (!manual && !regions.includes(area))))}
              onClick={() => game ? void run('reset') : void action()}/></div>
        </div>
        <div className="selection">
          <div><span className="caption">{t('game.mode')}</span>
            <div className="seg">
              <button disabled={disabled} aria-pressed={!manual} onClick={() => {setManual(false);setPicker(false);setMessage('');}}>
                <WandSparkles size={16}/>{t('game.auto')}</button>
              <button disabled={disabled} aria-pressed={manual} data-testid="game-manual" onClick={showManual}>
                <MousePointer2 size={16}/>{t('game.manual')}</button>
            </div></div>
          <div><span className="caption">{t(manual ? 'game.exit' : 'game.area')}</span>
            {manual ? <button disabled={disabled} className="field" onClick={() => picker ? setPicker(false) : showManual()}>
              {selected && <CountryFlag code={selected.countryCode}/>}<span className="truncate">{selected ? label(selected) : t('game.pick')}</span>
              <ChevronDown size={16} className={picker ? 'rotate-180' : ''}/></button> :
              <label className="field"><Globe size={17}/><select aria-label={t('game.area')} disabled={disabled} value={area}
                onChange={e => setRegion(e.target.value)}>
                {[...new Set([area,...regions])].map(a => <option key={a} value={a}>{t(key(a))}</option>)}
              </select><ChevronDown size={16}/></label>}</div>
          {locked ? <span className="btn"><LockKeyhole size={15}/>{t('game.locked')}</span> :
            <button data-testid="game-apply" className={'btn ' + (!game || changing ? 'primary' : '')}
              disabled={disabled || !!issue || !selected || (!manual && !regions.includes(area))}
              onClick={() => manual && game && !picker ? showManual() : void action()}>
              {!!game && !manual && !changing && <RefreshCw size={15}/>}
              {t(busy ? 'game.searching' : changing ? 'common.apply' : !game ? 'game.enable' : manual ? 'game.pick' : 'game.try')}</button>}
        </div>
      </section>
      {busy && busy !== 'priority' && <button className="soft" onClick={() => void bridge.game('cancel')}>{t('common.cancel')}</button>}
      {((issue && !locked) || message) && <div role="status" className="row sm">
        <Info size={15}/>{t(key(message || issue!))}
        {!state.servers.length && <button className="btn push" onClick={openProfiles}>{t('game.add')}</button>}</div>}
      {status?.stalled && <p className="error-box">{t('game.stalled')}</p>}
      {game && !preview && status && !names.includes(game) && <p className="error-box">{t('game.blocked')}</p>}
      {picker && !locked ? <>
        <section className="card picker"><div className="row">
          <label className="field stretch"><Search size={16}/><input value={query} type="search"
            placeholder={t('game.search')} onChange={e=>setQuery(e.target.value)}/></label>
          <button className="btn" disabled={disabled || !!state.isPreviewMode || !!state.isSelfTestMode}
            onClick={() => void startPing(names)}><RefreshCw size={15}/>{t('game.refresh')}</button>
        </div>
        {!results.length && <p className="sm">{t(query ? 'dashboard.serversEmptySearch' : 'game.none')}</p>}
        {results.map(n => <button key={serverId(n)} className="server" disabled={disabled} aria-pressed={n===selected}
          onClick={() => setChoice(serverId(n))}>
          <CountryFlag code={n.countryCode}/><b className="truncate">{label(n)}</b>
          <span className="sm truncate">{n.providerTitle}</span><span className="sm truncate">{n.protocol.toUpperCase()}</span>
          <Ping node={n}/><span className="a">{n===selected && <Check size={18}/>}</span></button>)}</section>
        <p className="sm row"><Info size={15}/>{t('game.manualHint')}</p>
      </> : <>
        <section className="card"><div className="inner">
          <div className="row"><h3>{t(game || locked ? 'game.selected' : 'game.routeAfter')}</h3>
            <span className={'push state '+(connected ? 'green' : 'dim')}>
            {game || locked ? <><i className="point"/><span className="truncate">{connected ? t('game.active') : observed && !current ? observed :
              game && !current ? t('game.missing') : t('game.picked')}</span></> :
              <>{primaryNode && <CountryFlag code={primaryNode.countryCode}/>}
                <span className="truncate" title={primaryLabel}>{t('game.now')} · {primaryLabel}</span></>}</span></div>
          <div className="flow">
            <div className="node"><div className="icon"><Monitor size={22}/></div><div><b>{t('game.pc')}</b><small>Windows</small></div></div>
            <div className={'path '+(!current?'wait':'')}>{current && <label>{t(key(status?.areas?.[serverId(current)] || area))}</label>}</div>
            <div className="node"><div className="icon titleicon">{current ? <CountryFlag code={current.countryCode}/> : <Globe size={22}/>}</div>
              <div><b>{current ? label(current) : observed || (game ? t('game.missing') : manual && selected ? label(selected) : t(key(area)))}</b>
                <small>{current ? detail(current) : t(manual ? 'game.manual' : 'game.auto')}</small></div></div>
            <div className={'path '+(!connected?'wait':'')}/>
            <div className="node"><div className="icon"><Gamepad2 size={23}/></div><div><b>CS2</b>
              <small>{t(connected ? 'game.connected' : 'game.wait')}</small></div></div>
          </div>
          {!game && !locked && !manual && <p className="sm">{t('game.beforeHint')}</p>}
        </div>
        {current && <div className="hint row"><Activity size={16}/>{t('game.latency')}<Ping key={serverId(current)} node={current} showTime={!locked}/>
          {locked && <span className="push">{t('game.bytes')}　{formatBytes(status!.gameBytes)}</span>}</div>}
        </section>
        <button className="card inner row game-background" onClick={()=>setLimit(true)}><ArrowDownToLine size={18}/>
          <div><b>{t('game.downloads')}</b><small>{t('game.while')}</small></div>
          <span className="sm push">{priority ? appName(priority.process)+' · '+(priority.download||priority.upload)+' '+t('limits.unit') : t('limits.none')}</span>
          <ChevronRight size={16}/></button>
        {status?.priorityFault && <p className="error-box">{t('game.priorityFault')}</p>}
      </>}
    </div>
    {limit && <Dialog title={t('game.downloads')} close={()=>setLimit(false)}>
      <div className="tool-panel"><label>{t('game.background')}<select value={process} onChange={e=>setProcess(e.target.value)}>
        {background.map(p=><option value={p} key={p}>{appName(p)}</option>)}</select></label>
        <div className="tool-fields">{[down,up].map((v,i)=><label key={i}>{t(i?'limits.upload':'limits.download')} · {t('limits.unit')}
          <input type="number" value={v} placeholder={t('limits.none')} min={0} max={10000} onChange={e=>(i?setUp:setDown)(e.target.value)}/></label>)}</div>
        <p className="muted">{t('game.priorityHelp')}</p>
        {message && <p role="status">{t(key(message))}</p>}
        <div className="row">{priority && <button disabled={!!busy} className="soft" onClick={()=>void run('priority')}>{t('game.stopPriority')}</button>}
          <button className="primary push" disabled={!!busy || ![+down,+up].every(n=>Number.isInteger(n)&&n>=0&&n<=10000) || !(+down||+up)}
            onClick={()=>void run('priority',{priority:{process,download:+down,upload:+up}})}>{t('common.save')}</button></div>
      </div>
    </Dialog>}
  </div>;
}
