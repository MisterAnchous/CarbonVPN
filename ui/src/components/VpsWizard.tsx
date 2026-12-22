import { useEffect, useRef, useState } from 'react';
import { ArrowRight, Check, ChevronDown, Circle, CircleCheck, CircleHelp, Clipboard, ClipboardPaste,
  Globe, KeyRound, LoaderCircle, LockKeyhole, Plus, ServerCog } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { getCountryName } from '../i18n/countries';
import { useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot, ServerNodeDto, VpsResult } from '../types';
import { parseVpsDetails } from '../vpsDetails';
import { serverId } from '../utils/servers';
import { formatPing, getPingTone } from '../utils/formatters';
import { Dialog } from './Controls';
import { CountryFlag } from './CountryFlag';
import { VpsArt } from './VpsArt';

const codes = Object.keys(import.meta.glob('/node_modules/flag-icons/flags/4x3/*.svg', { query: '?url&no-inline' }))
  .map(k => k.slice(-6,-4).toUpperCase()).filter(k => /^[A-Z]{2}$/.test(k) && k !== 'XX');
const key = (name:string) => ('vps.' + name) as TranslationKey;
type Props = {
  state: AppStateSnapshot;
  sync: (snapshot: AppStateSnapshot) => void;
  connect: (country: string, id: string) => Promise<void>;
  disconnect: (expectedGuard: boolean) => void;
};

export function VpsWizard({ state, sync, connect, disconnect }: Props) {
  const { t, language } = useI18n();
  const saved = state.servers.filter(n => n.isPersonalServer);
  const [adding, setAdding] = useState(!saved.length);
  const [view, setView] = useState<VpsResult>();
  const [address, setAddress] = useState('');
  const [country, setCountry] = useState('');
  const [port, setPort] = useState('22');
  const [fingerprint, setFingerprint] = useState('');
  const [after, setAfter] = useState(!state.coreRunning);
  const [more, setMore] = useState(false);
  const [pasted, setPasted] = useState(false);
  const [hasPassword, setHasPassword] = useState(false);
  const [dialog, setDialog] = useState<'help'|'verify'|'manage'|'remove'|'switch'|'disconnect'|''>('');
  const [disconnectGuard, setDisconnectGuard] = useState(false);
  const [target, setTarget] = useState<ServerNodeDto>();
  const [error, setError] = useState('');
  const [step, setStep] = useState(-1);
  const password = useRef<HTMLInputElement>(null);
  const session = useRef<string | undefined>(undefined);
  const alive = useRef(true);
  const busy = useRef(false);
  const cancelled = useRef(false);
  const working = step >= 0;
  const completed = view?.state === 'saved';
  const unavailable = !bridge.isNativeHost || state.isPreviewMode || state.isSelfTestMode;
  const isConnected = (id?:string|null) => !!id && state.coreRunning && state.mainVpnEnabled && state.activeMainNode === id;
  useEffect(() => {
    if (dialog === 'disconnect' && (state.guardEnabled !== disconnectGuard || !state.coreRunning ||
        !state.mainVpnEnabled || !target || state.activeMainNode !== serverId(target))) setDialog('');
  }, [dialog, disconnectGuard, state.guardEnabled, state.coreRunning, state.mainVpnEnabled, state.activeMainNode, target]);
  useDeepSleepBlocker(working || !!session.current || hasPassword);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      cancelled.current = true;
      if (busy.current || session.current) void bridge.personalServer('cancel').catch(() => undefined);
    };
  }, []);

  useEffect(() => bridge.onVpsTesting(() => {
    if (busy.current && !cancelled.current) setStep(current => current === 1 ? 2 : current);
  }), []);

  function clearPassword() {
    if (password.current) password.current.value = '';
    setHasPassword(false);
  }
  function reset() {
    setView(undefined); setAddress(''); setCountry(''); setPort('22'); setError('');
    setPasted(false); setMore(false); setFingerprint(''); clearPassword(); setAdding(true);
  }
  function fill(raw: string) {
    const data = parseVpsDetails(raw);
    if (!data || (data.user && data.user !== 'root')) {
      clearPassword(); setPasted(false); setFingerprint(''); setError(t(data ? 'vps.needRoot' : 'vps.badPaste'));
      return;
    }
    const region = codes.includes(data.country) ? data.country : codes.find(code =>
      [language, 'en' as const].some(lang => getCountryName(code, '', lang).toUpperCase() === data.country)) || '';
    setAddress(data.address); setPort(data.port || '22'); setCountry(region);
    setFingerprint(data.fingerprint); setMore(!region && !!data.password); setError(''); setPasted(true);
    setView(undefined);
    if (password.current) password.current.value = data.password;
    setHasPassword(!!data.password);
  }
  async function paste(onlyPassword = false) {
    try {
      const raw = await navigator.clipboard.readText();
      if (!alive.current || busy.current) return;
      if (!onlyPassword) fill(raw);
      else if (password.current && raw.length <= 1024 && !/[\r\n\0]/.test(raw)) {
        password.current.value = raw; setHasPassword(!!raw); setError('');
      } else setError(t('vps.badPaste'));
    } catch { setError(t('vps.badPaste')); }
  }
  function switchTo(n: ServerNodeDto) {
    if (unavailable) return;
    if (isConnected(serverId(n))) {
      setTarget(n);
      setDisconnectGuard(state.guardEnabled);
      setDialog('disconnect');
      return;
    }
    if (state.coreRunning && state.mainVpnEnabled) { setTarget(n); setDialog('switch'); }
    else void connect(n.countryCode,serverId(n));
  }
  async function cancel() {
    cancelled.current = true;
    setDialog('');
    if (!session.current && !busy.current) return;
    try {
      const result = await bridge.personalServer('cancel');
      if (result.state !== 'cancelling') { setView(result); session.current = undefined; }
    } catch { setError(t('vps.rollback')); }
  }
  async function run(first: 'install'|'update'|'remove') {
    if (busy.current || unavailable) return;
    if (!codes.includes(country) || !/^\d{1,5}$/.test(port) || !+port || +port>65535 || +port===443) {
      setMore(true); setError(t(!codes.includes(country) ? 'vps.choose':'vps.input')); return;
    }
    if (first === 'install' && !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint.trim())) {
      setDialog('verify'); return;
    }
    setDialog(''); setError(''); setView(undefined);
    busy.current = true; cancelled.current = false;
    const call = async (action: string, expected: string, details?: Parameters<typeof bridge.personalServer>[2]) => {
      const op = bridge.personalServer(action,session.current,details);
      if (details) details.password = undefined;
      const result = await op;
      session.current = result.token;
      if (cancelled.current || !alive.current) {
        if (result.token) await bridge.personalServer('cancel');
        session.current = undefined;
        if (alive.current) setView(result.token ? { state:'cancelled' } : result);
        return;
      }
      if (result.state !== expected) { setView(result); return; }
      return result;
    };
    try {
      if (first==='install') {
        setStep(0);
        const remote = await call('fingerprint','fingerprint',{address:address.trim(),country,port:+port});
        if (!remote) return;
        if (remote.fingerprint !== fingerprint.trim() || !password.current?.value) {
          await cancel(); setView(undefined); setError(t('vps.mismatch')); return;
        }
        const check = call('inspect','ready',{fingerprint:fingerprint.trim(),password:password.current.value});
        clearPassword();
        const ready = await check;
        if (!ready) return;
        if (ready.existing) { setView(ready); setDialog('manage'); return; }
      }
      setStep(1);
      if (first==='remove') { const removed=await call('remove','removed'); if(removed)setView(removed); return; }
      const checked = await call(first,'preview');
      if (!checked) return;
      setStep(3);
      const result = await call('save','saved');
      if (!result) return;
      setView(result);
      const updated = await bridge.getState();
      if (!alive.current || cancelled.current) return;
      sync(updated);
      const node = updated.servers.find(n => n.isPersonalServer && n.id === result.serverId);
      if (first==='install' && after && node && !updated.coreRunning) {
        await connect(node.countryCode,serverId(node));
      }
    } catch {
      if (session.current || !cancelled.current) await cancel();
      setError(t('vps.ssh'));
    } finally { clearPassword(); busy.current=false; setStep(-1); }
  }
  const doneNode = saved.find(n => n.id === view?.serverId);
  const fields = <div className="form">
    <h2>{t('vps.setup')}</h2>
    <p className="formIntro">{pasted ? [country && getCountryName(country,'',language),t('vps.checkFirst')].filter(Boolean).join(' · ') : t('vps.fromPanel')}</p>
    {pasted ? <div className="row paste-ok"><CircleCheck size={17}/>{t('vps.pasted')}
      <button className="push" onClick={reset}>{t('common.clear')}</button></div> :
      <button onClick={()=>void paste()} className="btn paste"><ClipboardPaste size={17}/>{t('vps.paste')}<small>Ctrl + V</small></button>}
    <label htmlFor="vps-host" className="caption">{t('vps.addressLabel')}</label>
    <div className="field vinput"><Globe size={16}/><input id="vps-host" autoComplete="off" maxLength={15}
      spellCheck={false} value={address} placeholder={t('vps.placeholder')} onChange={e=>{
        setAddress(e.target.value); setPasted(false);setFingerprint('');setError('');
      }}/><button aria-label={t('vps.paste')} onClick={()=>void paste()}><Clipboard size={16}/></button></div>
    <label htmlFor="vps-password" className="caption">{t('vps.pass')}</label>
    <div className="field vinput"><KeyRound size={16}/><input id="vps-password" ref={password} type="password"
      maxLength={1024} autoComplete="new-password" placeholder={t('vps.pwHint')} onChange={e=>setHasPassword(!!e.target.value)}/>
      <button aria-label={t('vps.pass')} onClick={()=>void paste(true)}><Clipboard size={16}/></button></div>
    <button className={'adv '+(more?'on':'')} aria-expanded={more} data-testid="vps-options" onClick={()=>setMore(!more)}>
      {t('vps.params')}<ChevronDown size={15}/></button>
    {more && <div className="vmore">
      <label><span className="caption">{t('vps.login')}</span><span className="field">root</span></label>
      <label><span className="caption">{t('vps.port')}</span><span className="field"><input value={port} inputMode="numeric"
        maxLength={5} onChange={e=>{setPort(e.target.value.replace(/\D/g,''));setFingerprint('');}}/></span></label>
      <label><span className="caption">{t('vps.country')}</span><span className="field">
        <select value={country} onChange={e=>{setCountry(e.target.value);setError('')}}>
          <option value="">{t('vps.choose')}</option>
          {codes.map(code=>({code,name:getCountryName(code,'',language)})).sort((a,b)=>a.name.localeCompare(b.name,language))
            .map(({code,name})=><option key={code} value={code}>{name}</option>)}</select><ChevronDown size={13}/></span></label>
    </div>}
  </div>;
  const stages = ['checking','installing','testing',after && !state.coreRunning ? 'connecting' : 'adding'];
  useEffect(() => {
    if (working || dialog || completed || !adding) return;
    function receive(event: ClipboardEvent) {
      if (event.defaultPrevented || !event.clipboardData || document.querySelector('dialog[open]')) return;
      const raw = event.clipboardData.getData('text/plain');
      const el = event.target;
      if (el === password.current && !/[\r\n]/.test(raw)) return;
      if (el instanceof HTMLInputElement && el.id !== 'vps-host' && el !== password.current) return;
      event.preventDefault();
      fill(raw);
    }
    document.addEventListener('paste', receive);
    return () => document.removeEventListener('paste', receive);
  });
  return <div className="studio vps-page" data-testid="vps-wizard" tabIndex={-1}>
    <div className="row top"><h1>VPS</h1><button className="row sm push" onClick={()=>setDialog('help')}><CircleHelp size={16}/>{t('vps.getDetails')}</button></div>
    {adding && <section data-step={step} className={'card vcard3 '+(working?'running':completed?'finished':'')}>
      <div className="vbody">
        <div hidden={working||completed}>{fields}</div>
        {working && <div className="form working" role="status"><h2>{t('vps.progress')}</h2>
          <div className="formIntro row"><CountryFlag code={country}/>{address}</div>
          {stages.map((s,i)=><div key={s} className={'track '+(i===step?'now':i<step?'done':'')}>
            {i===step?<LoaderCircle size={19}/>:i<step?<CircleCheck size={19}/>:<Circle size={18}/>}{t(key(s))}</div>)}
        </div>}
        {completed && !working && <div className="form working">
          <div className="completeTitle"><CircleCheck size={24} className="green"/><h2>{t(isConnected(view.serverId)?'vps.connected':'vps.readyTitle')}</h2></div>
          <small>{t(view.existing?'vps.keepUpdate':'vps.added')}</small>
          <div className="srvPlace"><CountryFlag code={country}/><b>{getCountryName(country,'',language)}</b><span className="push dim">{address}</span></div>
          {doneNode && <div className="outRow"><span className="dim">{t('game.latency')}</span>
            <b className={'push '+getPingTone(doneNode.pingMs)}>{formatPing(doneNode.pingMs)}</b></div>}
          <div className="outRow">{t('vps.method')}<b className="push">{view.tcp?'VLESS · REALITY':'Hysteria 2'}</b></div>
          {view.count===2 && <div className="outRow">{t('vps.backup')}<b className="push">Hysteria 2</b></div>}
        </div>}
        <div className="figure"><VpsArt/></div>
      </div>
      {working && <div className="vstep"><i style={{width:((step+1)*100/stages.length)+'%'}}/></div>}
      <div className="row vfoot">{working ? <>
        <span className="row sm"><LockKeyhole size={15}/>{t('vps.noStore')}</span>
        {step<2 && <button className="btn push" onClick={()=>void cancel()}>{t('common.cancel')}</button>}</> :
        completed ? <><button className="btn" onClick={reset}><Plus size={16}/>{t('vps.add')}</button>
          {doneNode && <button className="btn push" onClick={()=>switchTo(doneNode)}>
            {t(isConnected(view.serverId)?'vps.disconnect':'vps.connect')}</button>}</> :
        <><button className="ck" disabled={state.coreRunning} aria-pressed={after&&!state.coreRunning} onClick={()=>setAfter(!after)}>
          <i><Check size={13}/></i>{t('vps.after')}</button>
          <button data-testid="vps-install" disabled={unavailable||!address.trim()||!hasPassword||!!session.current}
            className="btn primary push" onClick={()=>void run('install')}>{t('vps.begin')}<ArrowRight size={16}/></button></>}</div>
    </section>}
    {!working && <div role="status">
      {error && <p className="error-box">{error}</p>}
      {view && !completed && view.state!=='ready' && <p className={['removed','cancelled'].includes(view.state)?'sm mt':'error-box'}>{t(key(view.state))}</p>}
      {view?.clientRestored != null && <p>{t(view.clientRestored?'vps.clientOk':'vps.clientBad')}</p>}
      {view?.serverRestored != null && <p>{t(view.serverRestored?'vps.serverOk':'vps.serverBad')}</p>}
    </div>}
    {!working && !!saved.length && !completed && <section className="card inner mt">
      <div className="row"><h3>{t('vps.current')}</h3>
        {!adding && <button className="btn push" onClick={reset}><ServerCog size={16}/>{t('vps.add')}</button>}</div>
      {saved.map(n=><div key={serverId(n)} className="outRow"><CountryFlag code={n.countryCode}/><b>{n.name}</b>
        <span className="sm">{n.protocol}</span><button className="btn push" disabled={unavailable} onClick={()=>switchTo(n)}>
          {t(isConnected(serverId(n))?'vps.disconnect':'vps.connect')}</button></div>)}
      <button className="textlink mt" onClick={()=>{reset();setDialog('help')}}>{t('vps.manage')}</button>
    </section>}
    {dialog && <Dialog title={t(key(dialog==='help'?'getDetails':dialog==='manage'?'manage':dialog==='remove'?'remove':dialog==='switch'?'switch':dialog==='disconnect'?'disconnect':'verifyTitle'))}
      close={()=>{ if(dialog==='manage'||dialog==='remove') void cancel();else setDialog(''); }}>
      <div className="stack">
        {dialog==='help' && <><p>{t('vps.how')}</p><p>{t('vps.intro')}</p><p className="sm">{t('vps.installInfo')}</p>
          <p className="sm">{t('vps.checkInfo')} {t('vps.cost')}</p></>}
        {dialog==='verify' && <><p>{t('vps.needKey')}</p>
          <b>{address} · {getCountryName(country,'',language)}</b>
          <input className="field" placeholder="SHA256:…" autoFocus autoComplete="off" spellCheck={false} maxLength={64}
            aria-label={t('vps.hostKey')} value={fingerprint} onChange={e=>setFingerprint(e.target.value.trim())}/>
          <button className="btn primary push" disabled={!/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint)}
            onClick={()=>void run('install')}>{t('vps.begin')}</button></>}
        {dialog==='manage' && <><p>{t('vps.owned')}</p><div className="row">
          <button className="btn" onClick={()=>setDialog('remove')}>{t('vps.remove')}</button>
          <button className="btn primary push" onClick={()=>void run('update')}>{t('vps.update')}</button></div></>}
        {dialog==='remove' && <><b>{address}</b><p>{t('vps.removeWarning')}</p>
          <button className="btn" onClick={()=>void run('remove')}>{t('vps.confirmRemove')}</button></>}
        {dialog==='disconnect' && target && <><b>{target.name}</b>
          <p>{t(disconnectGuard ? 'recovery.guardStop' : 'recovery.ruleOff')}</p>
          <button className="btn primary" disabled={!isConnected(serverId(target)) || state.guardEnabled !== disconnectGuard}
            onClick={()=>{setDialog('');disconnect(disconnectGuard)}}>{t('vps.disconnect')}</button></>}
        {dialog==='switch' && target && <><p>{t('vps.switchHint')}</p><b>{target.name}</b>
          <button className="btn primary" onClick={()=>{setDialog('');void connect(target.countryCode,serverId(target))}}>{t('vps.connect')}</button></>}
      </div>
    </Dialog>}
  </div>;
}
