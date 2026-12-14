import { useEffect, useState } from 'react';
import {
  AppWindow, ArrowRightLeft, Ban, Check, ChevronDown, CircleCheck,
  Globe2, Info, ListFilter, Route, ShieldCheck, Undo2, Waypoints,
} from 'lucide-react';
import { bridge, type Assignment, type RouteQuery, type RouteReport, type RouteRequest } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import type { AppStateSnapshot, RadarItem, RunningAppInfo, TunnelRouteMode } from '../types';
import { targetLabel } from '../utils/servers';

type State = { state: AppStateSnapshot };
type Assign = (a: Assignment) => Promise<boolean>;

export function useReport(request: RouteRequest, state: AppStateSnapshot, enabled = true) {
  // Radar ticks change object identities. Recompute only on actual input changes.
  const key = JSON.stringify([request, state.tunnels, state.tunnelPriority, state.mainVpnEnabled,
    state.activeMainNode, state.guardEnabled, state.geminiCalibration?.enabled, state.coreRunning,
    state.providerRulesEnabled, state.ruDirect, state.adBlock, state.faceitMoscowWhitelistEnabled,
    state.faceitMoscowServer, state.faceitFarServer, state.dnsPreset, state.chromeCompatibilityEnabled]);
  const [result, setResult] = useState<{ key: string; report?: RouteReport }>();
  useEffect(() => {
    if (!enabled) return;
    let current = true;
    const timer = setTimeout(() => {
      bridge.analyzeRoute(JSON.parse(key)[0]).then(report => {
        if (current) setResult({ key, report });
      }).catch(() => { if (current) setResult({ key }); });
    }, 140);
    return () => { current = false; clearTimeout(timer); };
  }, [key, enabled]);
  return enabled && result?.key === key ? result.report ?? null : undefined;
}

export function useExitLabel(state: AppStateSnapshot) {
  const { t, getCountryName } = useI18n();
  return (value: string) => {
    if (value === 'REJECT') return t('route.blocked');
    if (value === 'DIRECT') return t('route.direct');
    if (value === 'none') return t('route.none');
    if (value === 'MOSCOW-AUTO') return t('radar.routeMoscowAuto');
    if (value.startsWith('cvpn-group-')) return t('route.subscriptionGroup');
    if (value === 'FACEIT-FAR-UDP') return t('route.sourceFaceit');
    if (value.startsWith('COUNTRY_')) {
      const cc = value.replace(/^COUNTRY_(LTE_)?/, '');
      return getCountryName(cc) + ' · ' + t('routeModeShort.CountryAuto');
    }
    return targetLabel(state.servers, value);
  };
}

type Result = ReturnType<typeof useReport>;
type Prediction = NonNullable<RouteReport['prediction']>;

function Fold({ title, count, children, icon }: {
  title: string; count?: number; children: React.ReactNode; icon?: React.ReactNode;
}) {
  return <details className="route-fold">
    <summary>{icon}{title}{count != null && <span>{count}</span>}<ChevronDown size={15} /></summary>
    {children}
  </details>;
}

function Explanation({ state, prediction: p, overridden }: State & { prediction: Prediction; overridden?: boolean }) {
  const { t } = useI18n();
  const tunnel = state.tunnels.find(x => x.id === p.tunnelId);
  const source = t(('route.source' + p.source) as TranslationKey);
  if (overridden) return <>{t(tunnel ? 'route.appliesFirst' : 'route.presetFirst', { name: tunnel?.name || source })}</>;
  if (p.reason === 'reasonUnavailable') return <>{t('route.reasonUnavailable')}</>;
  if (p.reason === 'mainOff') return <>{t('route.mainOff')}</>;
  if (p.source === 'Default') return <>{t('route.defaultWhy')}</>;
  const value = p.kind === 'PROCESS-PATH' ? p.value.split('\\').pop() : p.value;
  return <>{value && p.source === 'Tunnel' ? t('route.matches', { value }) : source}</>;
}

function Outcome({ state, prediction: p, caption, overridden }: State & {
  prediction: Prediction; caption: string; overridden?: boolean;
}) {
  const { t } = useI18n();
  const exit = useExitLabel(state);
  const name = state.tunnels.find(x => x.id === p.tunnelId)?.name;
  const Icon = p.target === 'REJECT' ? Ban : p.target === 'DIRECT' ? Globe2 : ShieldCheck;
  return <div data-prediction="" className="route-outcome">
    <span className="route-symbol"><Icon size={18} /></span>
    <div>
      <span className="route-caption">{caption}</span>
      <strong>{p.target === 'REJECT' ? t('route.blockedResult') : exit(p.target)}</strong>
      {name && !overridden && <span className="route-via">{name}</span>}
    </div>
  </div>;
}

function MoreInfo({ state, p, children }: State & { p: Prediction; children?: React.ReactNode }) {
  const { t } = useI18n();
  const exit = useExitLabel(state);
  return <Fold title={t('route.details')}>
    {children}
    <p className="px-4 muted">{t('route.forecast')}</p>
    <dl className="radar-details">
      <dt>{t('route.policy', { number: p.priority })}</dt>
      <dd>{t(('route.source' + p.source) as TranslationKey)}</dd>
      <dt>{t('route.scope')}</dt><dd>{p.kind} {p.value}</dd>
      <dt>DNS</dt><dd>{t(p.dns === 'direct' ? 'route.dnsDirect' :
        p.dns === 'vpn' ? 'route.dnsVpn' : 'route.dnsDefault')}</dd>
      <dt>{t('route.fallback')}</dt><dd>{exit(p.fallback)}</dd>
    </dl>
  </Fold>;
}

function Changes({ state, report, preview }: State & { report: RouteReport; preview?: boolean }) {
  const { t } = useI18n();
  const exit = useExitLabel(state);
  const name = (id?: string) => state.tunnels.find(t => t.id === id)?.name;
  return <>
    {report.conflicts.length > 0 && <Fold title={t('route.conflicts')} count={report.conflicts.length}>
      <ul className="route-list">
        {report.conflicts.map(c => <li key={c.earlier + '-' + c.later}>
          <div>{t('route.won', { first: name(c.winner) ?? t(('route.source' + c.source) as TranslationKey),
            second: name(c.loser) ?? t('route.assign') })}</div>
          <span>{t(('route.' + c.reason) as TranslationKey)} · {c.condition} · #{c.earlier} / #{c.later}</span>
        </li>)}
      </ul>
    </Fold>}
    {preview && <div data-impact="">
      {report.unavailable ? <p className="muted">{t('route.impact')} · {t('route.unknown')}</p> :
        report.affected.length ? <Fold title={t('route.impact')} count={report.affected.length}>
          <ul className="route-list">
            {report.affected.map((a, i) => <li key={i}>
              <div>{a.process} · {a.host}</div><span>{exit(a.from)} → {exit(a.to)}</span>
            </li>)}
          </ul>
        </Fold> : <p className="route-note"><Check size={15} />{t('route.keep')}</p>}
    </div>}
  </>;
}

type ReportProps = State & {
  report: Result; preview?: boolean; current?: string; exit?: string; overridden?: boolean; children?: React.ReactNode;
};

export function Report({ state, report, preview, current, exit, overridden, children }: ReportProps) {
  const { t } = useI18n();
  const p = report?.prediction;
  const field = p?.missing && t(p.missing === 'NETWORK' ? 'route.network' : p.missing === 'DST-PORT' ?
    'route.port' : p.missing === 'PROCESS-PATH' ? 'route.path' : p.missing === 'PROCESS-NAME' ?
    'route.appLabel' : p.missing.startsWith('IP-') ? 'route.ip' : 'route.address');
  return <div className="route-report">
    <div aria-live="polite">
      {(current || p) && <div className="route-outcomes">
        {current && <div className="route-outcome">
          <span className="route-symbol"><CircleCheck size={18} /></span>
          <div>
            <span className="route-caption">{t(state.isPreviewMode ? 'route.sample' : 'route.now')}</span>
            <strong>{exit || current}</strong>
            {exit && <span className="route-via">{current}</span>}
          </div>
        </div>}
        {p && <Outcome state={state} prediction={p} overridden={overridden}
          caption={t(preview ? 'route.draft' : 'route.expected')} />}
      </div>}
      {p && <p className="route-explanation">
        <Explanation state={state} prediction={p} overridden={overridden} />
        {field && !overridden && <> {t('route.missingHint', { field })}</>}
      </p>}
      {report === null && <p className="route-note"><Info size={15} />{t('route.previewError')}</p>}
      {report === undefined && <div className="route-wait" role="progressbar" aria-label={t('route.test')} />}
    </div>
    {report && <Changes state={state} report={report} preview={preview} />}
    {p ? <MoreInfo state={state} p={p}>{children}</MoreInfo> :
      children && <Fold title={t('route.details')}>{children}</Fold>}
  </div>;
}

export function RoutePreview({ state, request }: State & { request: RouteRequest }) {
  return <Report state={state} report={useReport(request, state)} preview />;
}

type ToolsProps = State & { undo: () => Promise<boolean>; load: () => Promise<RunningAppInfo[]> };

export function RouteDebugger({ state, undo, load, children }: ToolsProps & { children: React.ReactNode }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return <section className="route-tools">
    <div className="flex items-center gap-2">
      {children}
      <button className="soft" data-debug-toggle="" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Route size={16} />{t('route.test')}<ChevronDown size={14} />
      </button>
    </div>
    {open && <Simulator state={state} undo={undo} load={load} />}
  </section>;
}

function Simulator({ state, undo, load }: ToolsProps) {
  const { t } = useI18n();
  const [apps, setApps] = useState<RunningAppInfo[]>([]);
  const [exe, setExe] = useState('');
  const [host, setHost] = useState('');
  const [ip, setIp] = useState('');
  const [network, setNetwork] = useState('');
  const [port, setPort] = useState('');
  const [undoing, setUndoing] = useState(false);
  useEffect(() => { void load().then(setApps); }, [load]);
  const query = { host: host.trim(), destinationIp: ip.trim(), network, destinationPort: port, ...(/[\\/]/.test(exe)
    ? { processPath: exe.trim() } : { processName: exe.trim() }) };
  const report = useReport(exe || host || ip ? { query } : {}, state);
  return <div className="tunnel-card route-sheet" data-simulator="">
    <h2>{t('route.check')}</h2>
    <p className="muted">{t('route.chooseSite')}</p>
    <div className="route-fields">
      <div className="route-app-field">{t('route.appLabel')}
        <span className="route-input">
          <AppWindow size={16} />
          <input aria-label={t('route.app')} placeholder="chrome.exe" value={exe} onChange={e => setExe(e.target.value)} />
          <span className="route-picker">
            <ChevronDown size={16} />
            <select aria-label={t('route.choose')} value="" onChange={e => setExe(e.target.value)}>
              <option value="" disabled>{t('route.pickApp')}</option>
              {apps.map((app, i) => <option key={i} value={app.executablePath || app.processName}>
                {app.processName} · {app.executablePath || app.displayTitle}
              </option>)}
            </select>
          </span>
        </span>
      </div>
      <label>{t('route.address')}
        <span className="route-input">
          <Globe2 size={16} />
          <input aria-label={t('route.host')} placeholder="example.org" value={host} onChange={e => setHost(e.target.value)} />
        </span>
      </label>
    </div>
    <Fold title={t('route.more')} icon={<ListFilter size={15} />}>
      <div className="route-fields route-advanced">
        <label>{t('route.ip')}<input placeholder="192.0.2.1" value={ip} onChange={e => setIp(e.target.value)} /></label>
        <label>{t('route.network')}<select value={network} onChange={e => setNetwork(e.target.value)}>
          <option value="">—</option><option>TCP</option><option>UDP</option>
        </select></label>
        <label>{t('route.port')}<input placeholder="443" type="number" min={1} max={65535}
          value={port} onChange={e => setPort(e.target.value)} /></label>
      </div>
      <p className="muted">{t('route.offline')} {state.guardEnabled && t('route.guard')}</p>
    </Fold>
    <Report state={state} report={report} />
    {state.canUndoRoute && <div data-undo="">
      <Fold title={t('route.undo')} icon={<Undo2 size={15} />}>
        <RoutePreview state={state} request={{ undo: true }} />
        <button className="soft mt-2" disabled={undoing} onClick={async () => {
          setUndoing(true);
          await undo();
          setUndoing(false);
        }}>{t('route.undoAction')}</button>
      </Fold>
    </div>}
  </div>;
}

export function ConnectionTools({ state, item, assign, current, exit, children }: State & {
  item: RadarItem; assign: Assign; current: string; exit: string; children: React.ReactNode;
}) {
  const { t } = useI18n();
  const [scope, setScope] = useState(item.host || item.destinationIp ? 'site' : 'process');
  const [target, setTarget] = useState(':MainVpn');
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState(false);
  const query: RouteQuery = { host: item.host, processName: item.processName, processPath: item.processPath,
    network: item.network, destinationPort: item.destinationPort, destinationIp: item.destinationIp };
  const assignment: Assignment = {
    host: scope === 'site' ? item.host || item.destinationIp : '',
    processName: scope === 'process' ? item.processName : '',
    processPath: scope === 'path' ? item.processPath : undefined,
    targetTunnelId: target.startsWith(':') ? '__new__' : target,
    routeMode: target.startsWith(':') ? target.slice(1) as TunnelRouteMode : undefined,
    newTunnelName: scope === 'site' ? item.host || item.destinationIp : item.processName,
  };
  const report = useReport(open ? { assignment, query } : { query }, state);
  const id = report?.prediction?.tunnelId;
  const overridden = !!(open && report && (assignment.targetTunnelId === '__new__'
    ? !id || state.tunnels.some(x => x.id === id) : id !== assignment.targetTunnelId));
  return <div className="route-tools route-sheet route-inline">
    <div className="route-heading">
      <Waypoints size={18} />
      <h2>{t(open ? 'route.assign' : 'route.why')}</h2>
      {!open && <button className="soft" onClick={() => setOpen(true)}>
        <ArrowRightLeft size={14} />{t('route.adjust')}
      </button>}
    </div>
    {open && <div className="route-fields">
      <label>{t('route.for')}
        <select value={scope} onChange={e => setScope(e.target.value)}>
          {(item.host || item.destinationIp) && <option value="site">{t(item.host && item.host !== item.destinationIp ?
            'route.domainScope' : 'route.onlyIP')}</option>}
          {item.processName && <option value="process">{t('route.process')}</option>}
          {item.processPath && <option value="path">{t('route.path')}</option>}
        </select>
      </label>
      <label>{t('route.destination')}
        <select value={target} onChange={e => setTarget(e.target.value)}>
          <option value=":MainVpn">{t('radar.routeMainVpn')}</option>
          <option value=":Direct">{t('route.direct')}</option>
          <option value=":Block">{t('route.blocked')}</option>
          {state.tunnels.filter(x => !x.isHidden).map(x => <option key={x.id} value={x.id}>{x.name}</option>)}
        </select>
      </label>
    </div>}
    <Report state={state} report={report} current={current} exit={exit} preview={open} overridden={overridden}>
      {children}
    </Report>
    {open && <div className="route-actions">
      <button className="soft" disabled={busy} onClick={() => setOpen(false)}>{t('common.cancel')}</button>
      <button className="primary" disabled={!report || busy} onClick={async () => {
        setBusy(true);
        if (await assign(assignment)) setOpen(false);
        setBusy(false);
      }}>{t('common.apply')}</button>
    </div>}
  </div>;
}
