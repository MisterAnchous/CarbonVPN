import { useEffect, useState } from 'react';
import {
  AppWindow, ArrowRightLeft, Ban, Check, ChevronDown, CircleCheck,
  Globe2, Info, ListFilter, Route, ShieldCheck, Undo2, Waypoints,
} from 'lucide-react';
import { bridge, type Assignment, type RouteQuery, type RouteReport, type RouteRequest } from '../bridge';
import { useI18n } from '../i18n';
import type { AppStateSnapshot, RadarItem, RunningAppInfo, TunnelRouteMode } from '../types';
import { serverId, serverLabel, targetLabel } from '../utils/servers';
import { siteHost } from '../utils/formatters';
import { Dialog } from './Controls';

type State = { state: AppStateSnapshot };
export type Assign = (a: Assignment) => Promise<boolean>;

export function useReport(request: RouteRequest, state: AppStateSnapshot, enabled = true, revision = 0) {
  // Radar ticks change object identities. Recompute only on actual input changes.
  const key = JSON.stringify([request, state.tunnels, state.tunnelPriority, state.mainVpnEnabled,
    state.activeMainNode, state.mainPinnedServer, state.mainCountryCode, state.mainRecovery,
    state.subscriptions?.map(s => [s.id, s.enabled, s.accessWithdrawn, s.meta.updatedAt]), state.hotspotLteMode,
    state.mainBlocked, state.guardEnabled, state.geminiCalibration?.enabled, state.coreRunning,
    state.providerRulesEnabled, state.ruDirect, state.adBlock, state.faceitMoscowWhitelistEnabled,
    state.faceitMoscowServer, state.faceitFarServer, state.dnsPreset, state.chromeCompatibilityEnabled, revision]);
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
    if (/^AUTO_(MAIN|TUNNEL_.+)_[A-Z]{2}$/.test(value))
      return getCountryName(value.slice(-2)) + ' · ' + t('routeModeShort.CountryAuto');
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
  const source = t(`route.source${p.source}`);
  if (p.reason === 'udpUnsupported') return <>{t('route.udpUnsupported')}</>;
  if (overridden && p.reason !== 'reasonUnavailable') return <>{t(tunnel ? 'route.appliesFirst' : 'route.presetFirst', { name: tunnel?.name || source })}</>;
  if (p.reason === 'reasonUnavailable') return <>{t('route.reasonUnavailable')}</>;
  if (p.reason === 'mainOff') return <>{t('route.mainOff')}</>;
  if (p.source === 'Default') return <>{t('route.defaultWhy')}</>;
  const value = p.kind === 'PROCESS-PATH' ? p.value.split('\\').pop() : p.value;
  return <>{value && p.source === 'Tunnel' ? t('route.matches', { value }) : source}</>;
}

function Outcome({ state, prediction: p, caption }: State & {
  prediction: Prediction; caption: string; overridden?: boolean;
}) {
  const { t } = useI18n();
  const exit = useExitLabel(state);
  const name = state.tunnels.find(x => x.id === p.tunnelId)?.name ?? t(`route.source${p.source}`);
  const Icon = p.target === 'REJECT' ? Ban : p.target === 'DIRECT' ? Globe2 : ShieldCheck;
  return <div data-prediction="" className="route-outcome">
    <span className="route-symbol"><Icon size={18} /></span>
    <div>
      <span className="route-caption">{caption}</span>
      <strong>{p.target === 'REJECT' ? t('route.blockedResult') : exit(p.target)}</strong>
      <span className="route-via">{name} · #{p.priority}</span>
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
      <dd>{t(`route.source${p.source}`)}</dd>
      <dt>{t('route.scope')}</dt><dd>{p.kind} {p.value}</dd>
      <dt>DNS</dt><dd>{t(p.dns === 'direct' ? 'route.dnsDirect' :
        p.dns === 'vpn' ? 'route.dnsVpn' : 'route.dnsDefault')}</dd>
      <dt>{t('route.fallback')}</dt><dd>{exit(p.fallback)}</dd>
    </dl>
  </Fold>;
}

function ConflictList({ state, report }: State & { report: RouteReport }) {
  const { t } = useI18n();
  const name = (id?: string) => state.tunnels.find(t => t.id === id)?.name;
  if (!report.conflicts.length) return <p className="route-note">{t('route.noConflicts')}</p>;
  return (
    <ul className="route-list">
      {report.conflicts.map(c => <li key={c.earlier + '-' + c.later}>
        <div>{t('route.won', { first: name(c.winner) ?? t(`route.source${c.source}`),
          second: name(c.loser) ?? t('route.assign') })}</div>
        <span>{t(`route.${c.reason}`)} · {c.condition} · #{c.earlier} / #{c.later}</span>
      </li>)}
    </ul>
  );
}

function RuleConflicts({ state }: State) {
  const { t } = useI18n();
  const report = useReport({}, state);
  if (!report) return <p role="status" className="route-note">
    {t(report === null ? 'route.previewError' : 'route.checkingRules')}
  </p>;
  return <ConflictList state={state} report={report} />;
}

function Changes({ state, report, preview }: State & { report: RouteReport; preview?: boolean }) {
  const { t } = useI18n();
  const exit = useExitLabel(state);
  return <>
    {report.conflicts.length > 0 && <Fold title={t('route.conflicts')} count={report.conflicts.length}>
      <ConflictList state={state} report={report} />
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
  action?: React.ReactNode;
};

export function Report({ state, report, preview, current, exit, overridden, children, action }: ReportProps) {
  const { t } = useI18n();
  const p = report?.prediction;
  const describe = useExitLabel(state);
  overridden ??= report?.overridden;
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
        {preview && report?.before && <Outcome state={state} prediction={report.before} caption={t('route.expected')} />}
        {p && <Outcome state={state} prediction={p} overridden={overridden}
          caption={t(preview ? 'route.draft' : 'route.expected')} />}
        {action}
      </div>}
      {p && <p className="route-explanation">
        <Explanation state={state} prediction={p} overridden={overridden} />
        {field && !overridden && <> {t('route.missingHint', { field })}</>}
      </p>}
      {preview && p && <p className="route-note">{t('route.fallback')} · {describe(p.fallback)}</p>}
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

type ToolsProps = State & { assign: Assign; undo: () => Promise<boolean>; load: () => Promise<RunningAppInfo[]> };

export function RouteDebugger({ state, undo, load, assign, children }: ToolsProps & { children: React.ReactNode }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  return <section className="route-tools">
    <div className="flex items-center gap-2">
      {children}
      <button className="soft" data-debug-toggle="" aria-expanded={open} onClick={() => setOpen(!open)}>
        <Route size={16} />{t('route.test')}<ChevronDown size={14} />
      </button>
    </div>
    {open && <Simulator state={state} undo={undo} load={load} assign={assign} />}
  </section>;
}

function Simulator({ state, undo, load, assign }: ToolsProps) {
  const { t } = useI18n();
  const [apps, setApps] = useState<RunningAppInfo[]>([]);
  const [exe, setExe] = useState('');
  const [host, setHost] = useState('');
  const [ip, setIp] = useState('');
  const [network, setNetwork] = useState('');
  const [port, setPort] = useState('');
  const [extra, setExtra] = useState<'conditions' | 'conflicts' | null>(null);
  const [editing, setEditing] = useState(false);
  useEffect(() => { void load().then(setApps); }, [load]);
  const query = { host: siteHost(host), destinationIp: ip.trim(), network, destinationPort: port, ...(/[\\/]/.test(exe)
    ? { processPath: exe.trim() } : { processName: exe.trim() }) };
  const invalid = host.trim() && !query.host;
  const hasInput = !!(host.trim() || exe.trim() || ip.trim());
  return <section className="material route-sheet" data-simulator="" aria-label={t('route.check')}>
    <p className="sr-only">{t('route.chooseSite')}</p>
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
    <div className="simulator-actions">
      <button type="button" data-route-conditions="" aria-expanded={extra === 'conditions'}
        onClick={() => setExtra(extra === 'conditions' ? null : 'conditions')}>
        <ListFilter size={15} />{t('route.more')}<ChevronDown size={14} />
      </button>
      {!hasInput && <button type="button" data-rule-conflicts="" aria-expanded={extra === 'conflicts'}
        onClick={() => setExtra(extra === 'conflicts' ? null : 'conflicts')}>
        {t('route.conflicts')}<ChevronDown size={14} />
      </button>}
    </div>
    {extra === 'conditions' && <>
      <div className="route-fields route-advanced">
        <label>{t('route.ip')}<input placeholder="192.0.2.1" value={ip} onChange={e => setIp(e.target.value)} /></label>
        <label>{t('route.network')}<select value={network} onChange={e => setNetwork(e.target.value)}>
          <option value="">—</option><option>TCP</option><option>UDP</option>
        </select></label>
        <label>{t('route.port')}<input placeholder="443" type="number" min={1} max={65535}
          value={port} onChange={e => setPort(e.target.value)} /></label>
      </div>
      <p className="muted">{t('route.offline')} {state.guardEnabled && t('route.guard')}</p>
    </>}
    {!hasInput && extra === 'conflicts' && <div className="simulator-conflicts"><RuleConflicts state={state} /></div>}
    {invalid ? <p role="alert">{t('route.invalidSite')}</p> : hasInput && <RouteChoice
      key={JSON.stringify(query)} compact state={state} query={query} assign={assign} editing={editing} edit={setEditing} />}
    <UndoRoute state={state} undo={undo} />
  </section>;
}

export function UndoRoute({ state, undo }: Pick<ToolsProps, 'state' | 'undo'>) {
  const { t } = useI18n();
  const [undoing, setUndoing] = useState(false);
  if (!state.canUndoRoute) return null;
  return <div data-undo="">
    <Fold title={t('route.undo')} icon={<Undo2 size={15} />}>
      <RoutePreview state={state} request={{ undo: true }} />
      <button type="button" className="soft mt-2" disabled={undoing} onClick={async () => {
        setUndoing(true);
        try { await undo(); } finally { setUndoing(false); }
      }}>{t('route.undoAction')}</button>
    </Fold>
  </div>;
}

type ChoiceProps = State & {
  assign: Assign; editing: boolean; edit: (open: boolean) => void; current?: string; exit?: string;
  children?: React.ReactNode; simple?: boolean;
};

function Destinations({ state, value, change, narrow, simple }: State & {
  value: string; change: (key: string) => void; narrow?: boolean; simple?: boolean;
}) {
  const { t, getCountryName } = useI18n();
  const countries = new Map<string, string>();
  for (const n of state.servers) {
    if (n.requiresHop || n.isLte && !state.hotspotLteMode || !/^[A-Z]{2}$/.test(n.countryCode)) continue;
    const provider = n.providerId || '';
    const key = ':CountryAuto/' + n.countryCode + '/' + provider;
    const title = getCountryName(n.countryCode, n.countryNameRu);
    countries.set(key, title + (n.providerTitle ? ' · ' + n.providerTitle : ''));
  }
  const existing = state.tunnels.filter(x => x.enabled && !x.isHidden && (narrow == null || !!x.exactDomains === narrow));
  return <label>{t('route.destination')}
    <select data-destination="" value={value} onChange={e => change(e.target.value)}>
      <option value="" disabled>{t('route.chooseExit')}</option>
      <option value=":MainVpn">{t('radar.routeMainVpn')}</option>
      {!!countries.size && <optgroup label={t('routeMode.CountryAuto')}>
        {[...countries].map(([key, title]) => <option key={key} value={key}>{title}</option>)}
      </optgroup>}
      {!simple && state.servers.length > 0 && <optgroup label={t('routeMode.PinnedServer')}>
        {state.servers.map(n => <option key={serverId(n)} value={':PinnedServer/' + serverId(n)}>
          {serverLabel(n)}
        </option>)}
      </optgroup>}
      {!simple && !!existing.length && <optgroup label={t('route.sourceTunnel')}>
        {existing.map(x => <option key={x.id} value={x.id}>{x.name}</option>)}
      </optgroup>}
      <option value=":Direct">{t('route.direct')}</option>
      {!simple && <option value=":Block">{t('route.blocked')}</option>}
    </select>
  </label>;
}

export function DirectConsent({ checked, change }: { checked: boolean; change: (next: boolean) => void }) {
  const { t } = useI18n();
  return <label className="route-consent">
    <input type="checkbox" checked={checked} onChange={e => change(e.target.checked)} />
    {t('route.ipConsent')}
  </label>;
}

function RouteChoice({ state, query, assign, current, exit, children, editing, edit, simple, compact }: ChoiceProps & {
  query: RouteQuery; compact?: boolean;
}) {
  const { t } = useI18n();
  const address = query.host || query.destinationIp || '';
  const domain = !!query.host && !/^[\d.]+$|:/.test(query.host);
  const process = query.processPath?.split(/[\\/]/).pop() || query.processName || '';
  const [scope, setScope] = useState(address ? 'site' : query.processPath ? 'path' : 'process');
  const [target, setTarget] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [revision, setRevision] = useState(0);
  const choosing = editing && !!(address || process);
  const site = scope === 'site' || scope === 'suffix';
  const narrow = site && domain ? scope === 'site' : undefined;
  const [mode, key, profileId] = target.split('/');
  const assignment: Assignment | undefined = choosing && target ? {
    host: site ? address : '', processName: scope === 'process' ? process : '',
    processPath: scope === 'path' ? query.processPath : undefined,
    targetTunnelId: target.startsWith(':') ? '__new__' : target,
    routeMode: target.startsWith(':') ? mode.slice(1) as TunnelRouteMode : undefined,
    targetKey: mode === ':PinnedServer' ? target.slice(mode.length + 1) : mode === ':CountryAuto' ? key : undefined,
    newTunnelName: site ? address : process.replace(/\.exe$/i, ''),
    profileId: mode === ':CountryAuto' ? profileId || undefined : undefined,
    exactDomains: narrow, context: query,
  } : undefined;
  const report = useReport(address || process ? { assignment, query } : {}, state, true, revision);
  const p = report?.prediction;
  const id = p?.tunnelId;
  const selected = state.tunnels.find(r => r.id === target);
  const blocked = (assignment?.routeMode ?? selected?.routeMode) === 'Block';
  const wrongRule = !!(assignment && report && (report.overridden || !id || (target.startsWith(':')
    ? state.tunnels.some(x => x.id === id) : id !== target) || p?.target === 'REJECT' && !blocked));
  const direct = !!assignment && p?.target === 'DIRECT' && !wrongRule;
  useEffect(() => { if (!direct) setConfirmed(false); }, [direct]);
  const change = (next: string) => { setTarget(next); setConfirmed(false); };
  const toggle = (open: boolean) => {
    change('');
    edit(open);
    setSaved(false);
  };
  const adjust = !choosing && !!(address || process) && (
    <button className="soft" type="button" data-adjust="" onClick={() => toggle(true)}>
      <ArrowRightLeft size={14} />{t('route.adjust')}
    </button>
  );
  return <div className="route-choice">
    {(!simple || address) && (!compact || choosing) && <div className="route-heading">
      <Waypoints size={18} />
      <h2>{t(choosing ? 'route.assign' : 'route.why')}</h2>
      {adjust}
    </div>}
    {choosing && <>
      <div className="route-fields">
        {simple ? <p className="route-explanation">{t('route.onlySite', { name: address })}</p> :
          <label>{t('route.for')}
            <select data-scope="" autoFocus value={scope} onChange={e => { setScope(e.target.value); change(''); }}>
              {address && <option value="site">{domain ? t('route.onlySite', { name: address }) : t('route.onlyIP')}</option>}
              {domain && <option value="suffix">{t('route.domainScope')}</option>}
              {query.processPath && <option value="path">{t('route.path')}</option>}
              {process && <option value="process">{t('route.process')} · {process}</option>}
            </select>
          </label>}
        <Destinations state={state} value={target} change={change} narrow={narrow} simple={simple} />
      </div>
      {!simple && <p className="muted">{t(site ? domain ? 'route.siteHint' : 'route.sharedIp' :
        scope === 'path' ? 'route.pathHint' : 'route.nameHint')}</p>}
      {state.guardEnabled && <p className="muted">{t('route.directGuard')}</p>}
      {mode === ':PinnedServer' && state.servers.find(n => serverId(n) === assignment?.targetKey)?.isLte &&
        <p className="muted">{t('route.lteCost')}</p>}
    </>}
    <Report state={state} report={report} current={current} exit={exit} preview={!!assignment} overridden={wrongRule}
      action={compact && adjust}>
      {children}
    </Report>
    {saved && <p className="route-note" role="status"><Check size={15} />{t('route.reconnect')}</p>}
    {direct && <DirectConsent checked={confirmed} change={setConfirmed} />}
    {choosing && <div className="route-actions">
      <button className="soft" type="button" disabled={busy} onClick={() => toggle(false)}>{t('common.cancel')}</button>
      <button className="primary" type="button" disabled={!assignment || !p || wrongRule || busy ||
        direct && !confirmed} onClick={async () => {
        if (!assignment) return;
        setBusy(true);
        try {
          if (await assign({ ...assignment, confirmDirect: direct && confirmed })) {
            toggle(false);
            setSaved(true);
          }
          setRevision(r => r + 1);
        } finally { setBusy(false); }
      }}>{t('common.apply')}</button>
    </div>}
  </div>;
}

export function SiteHelp({ state, undo, assign, close }: Pick<ToolsProps, 'state' | 'undo' | 'assign'> & {
  close: () => void;
}) {
  const { t } = useI18n();
  const [value, setValue] = useState('');
  const [editing, setEditing] = useState(false);
  const host = siteHost(value);
  return <Dialog title={t('route.help')} close={close}>
    <div className="route-tools" data-site-help="">
      <p className="muted">{t('route.helpHint')}</p>
      <label className="route-app-field mt-3">{t('route.address')}
        <input autoFocus placeholder="example.org" value={value} onChange={e => { setValue(e.target.value); setEditing(false); }} />
      </label>
      {value.trim() && (!host || /^[\d.]+$|:/.test(host)) ? <p role="alert">{t('route.invalidSite')}</p> :
        host && <RouteChoice key={host} simple state={state} query={{ host }} editing={editing} edit={setEditing} assign={assign} />}
      <UndoRoute state={state} undo={undo} />
    </div>
  </Dialog>;
}

export function ConnectionTools({ item, undo, ...props }: ChoiceProps & {
  item: RadarItem; undo: ToolsProps['undo'];
}) {
  const query: RouteQuery = { host: item.host, processName: item.processName, processPath: item.processPath,
    network: item.network, destinationPort: item.destinationPort, destinationIp: item.destinationIp };
  return <div className="route-tools route-sheet route-inline">
    <RouteChoice query={query} {...props} />
    <UndoRoute state={props.state} undo={undo} />
  </div>;
}
