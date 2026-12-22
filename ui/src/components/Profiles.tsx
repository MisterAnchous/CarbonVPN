import { HelpButton } from './Diagnostics';
import { CompatibilityList } from './CompatibilityList';
import { useEffect, useState } from 'react';
import { AlertCircle, CalendarClock, Clock3, ExternalLink, Fingerprint, KeyRound, LifeBuoy, Link2, MonitorSmartphone, MoreHorizontal, Pencil, Plus, Route, Server, ShieldOff, Trash2 } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { ActionIcon, Disclosure, SwitchThumb, useDeepSleepBlocker } from '../motion';
import { affectedImportNodes, extractHwidConsentRequest, hasSavedList, profilesOf } from '../subscriptions';
import type {
  AppStateSnapshot,
  EditSubscription,
  HwidConsentRequest,
  ProtocolRegistrationStatus,
  SubscriptionChange,
  SubscriptionImportIssue,
  SubscriptionImportReport,
  SubscriptionView,
} from '../types';
import { formatBytes, formatExpireDate, formatUpdatedTime } from '../utils/formatters';
import { Confirm, Dialog } from './Controls';
import { ImportConfirmation } from './ImportConfirmation';
import { SourceDialog } from './SourceDialog';
import { noRecovery, sourceIds } from './RouteRecovery';

function Toggle({ label, checked, onChange, disabled = false }: {
  label: string; checked: boolean; onChange: () => void; disabled?: boolean;
}) {
  return <button type="button" className="cv-toggle" role="switch" aria-label={label} aria-checked={checked}
    disabled={disabled} onClick={onChange}><SwitchThumb checked={checked} /></button>;
}

type Action = {
  mode: 'add' | 'source' | 'rename' | 'remove' | 'disable' | 'routing' | 'hwidConsent' | 'support' | 'renew';
  profile?: SubscriptionView;
  hwidConsent?: HwidConsentRequest;
};

function hasImportWarnings(report?: SubscriptionImportReport | null): boolean {
  if (!report) return false;
  return (
    report.skippedNodes > 0 ||
    report.brokenChains > 0 ||
    report.skippedParameters > 0 ||
    report.skippedRules > 0 ||
    report.truncatedNodes > 0 ||
    (report.partialNodes ?? 0) > 0 ||
    (report.incompatibleNodes ?? 0) > 0 ||
    (report.ignoredClientSections ?? 0) > 0 ||
    Boolean(report.usedFallbackUserAgent)
  );
}

function formatFallbackUa(id?: string | null): string {
  switch (id) {
    case 'clash-verge':
      return 'clash-verge';
    case 'flclashx':
      return 'FlClashX';
    case 'v2rayn':
      return 'v2rayN';
    default:
      return id || 'legacy';
  }
}

function formatImportFormat(format: string, t: ReturnType<typeof useI18n>['t']): string {
  switch (format) {
    case 'wireguard-conf':
      return 'WireGuard';
    case 'clash-yaml':
      return 'Clash YAML';
    case 'base64-yaml':
      return 'Base64 YAML';
    case 'xray-json':
      return 'Xray JSON';
    case 'base64-xray-json':
      return 'Base64 Xray JSON';
    case 'singbox-json':
      return 'sing-box JSON';
    case 'base64-singbox-json':
      return 'Base64 sing-box JSON';
    case 'uri-list':
      return 'URI';
    case 'base64-uri':
      return 'Base64 URI';
    case 'single-uri':
      return 'URI';
    default:
      return format || t('profiles.importFormatUnknown');
  }
}

function formatImportIssue(issue: SubscriptionImportIssue, t: ReturnType<typeof useI18n>['t']): string {
  switch (issue.code) {
    case 'broken_chain':
      return t('profiles.issueBrokenChain', { count: issue.count });
    case 'unsupported_protocol':
      return issue.detail
        ? t('profiles.issueUnsupportedProtocolDetail', { count: issue.count, detail: issue.detail })
        : t('profiles.issueUnsupportedProtocol', { count: issue.count });
    case 'invalid_node':
      return t('profiles.issueInvalidNode', { count: issue.count });
    case 'duplicate_node':
      return t('profiles.issueDuplicateNode', { count: issue.count });
    case 'truncated_nodes':
      return t('profiles.issueTruncatedNodes', { count: issue.count });
    case 'incompatible_parameters':
      return t('profiles.issueIncompatibleParams', { count: issue.count });
    case 'unsupported_rules':
      return t('profiles.issueUnsupportedRules', { count: issue.count });
    case 'invalid_groups':
      return t('profiles.issueInvalidGroups', { count: issue.count });
    case 'partial_compatibility':
      return t('profiles.issuePartialCompat', { count: issue.count });
    case 'ignored_client_sections':
      return t('profiles.issueIgnoredClientSections', { count: issue.count });
    default:
      return t('profiles.issueGeneric', { count: issue.count });
  }
}

export function Profiles({ state, edit, busy, done, lastRefresh, onOpenSubscriptionUrl }: {
  state: AppStateSnapshot;
  edit: EditSubscription;
  busy: string | null;
  done: number;
  lastRefresh?: string;
  onOpenSubscriptionUrl: (id: string, kind: 'renew' | 'support', origin: string) => Promise<void> | void;
}) {
  const { t, language, formatNodeCount } = useI18n();
  const profiles = profilesOf(state);
  const [dialog, setDialog] = useState<Action>();
  const [dismissRecovery, setDismissRecovery] = useState(false);
  useDeepSleepBlocker(Boolean(dialog));
  const [menu, setMenu] = useState('');
  const [title, setTitle] = useState('');
  const [error, setError] = useState('');
  const [protocolStatus, setProtocolStatus] = useState<ProtocolRegistrationStatus | null>(null);
  const [registeringProtocol, setRegisteringProtocol] = useState(false);

  useEffect(() => {
    if (!bridge.isNativeHost) return;
    let active = true;
    bridge.getProtocolRegistration()
      .then(status => { if (active) setProtocolStatus(status); })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  const claimProtocols = async () => {
    if (!bridge.isNativeHost || registeringProtocol) return;
    setRegisteringProtocol(true);
    setError('');
    try {
      const next = await bridge.registerProtocolHandlers(true);
      setProtocolStatus(next);
    } catch (ex) {
      setError(ex instanceof Error ? ex.message : t('profiles.claimError'));
    } finally {
      setRegisteringProtocol(false);
    }
  };
  const close = () => { setDialog(undefined); setError(''); };
  const submit = async (change: SubscriptionChange, profileForConsent?: SubscriptionView) => {
    setError('');
    try { await edit(change); close(); }
    catch (ex) {
      const consent = extractHwidConsentRequest(ex);
      if (consent && change.action === 'refresh' && change.id && (consent.renewal ? !change.renewHwid : change.hwidConsent === undefined)) {
        const target = profileForConsent ?? profiles.find(p => p.id === change.id);
        setDialog({ mode: 'hwidConsent', profile: target, hwidConsent: consent });
        return;
      }
      if (change.action === 'refresh') {
        setDialog(undefined);
      }
      setError(ex instanceof Error ? ex.message : t('profiles.changeError'));
    }
  };
  const current = state.servers.find(s => (s.id ?? s.name) === state.activeMainNode)?.providerId;
  const pinnedTo = (id: string, key?: string | null) => {
    const prefix = 'cvpn-' + id + '-';
    const chain = state.userChains?.find(c => c.id === key);
    return key?.startsWith(prefix) || chain?.firstId.startsWith(prefix) || chain?.exitId.startsWith(prefix);
  };
  const mainPin = state.mainSelectionMode === 'PinnedServer' ? state.mainPinnedServer : null;
  const mainSources = sourceIds(state.mainRecovery ?? noRecovery, state, mainPin);
  const usesMainSource = (id: string) => current === id || pinnedTo(id, mainPin) ||
    (!mainPin || state.mainRecovery?.enabled) && mainSources.includes(id);
  const impacts = (id: string) => state.tunnels.filter(t => {
    if (t.routeMode === 'PinnedServer')
      return pinnedTo(id, t.targetKey) || t.recovery?.enabled && t.recovery.profileIds?.includes(id);
    return (t.routeMode === 'CountryAuto' || t.routeMode === 'MoscowAuto') &&
      sourceIds(t.recovery ?? noRecovery, state).includes(id);
  });
  const selected = dialog?.profile;
  const removing = dialog?.mode === 'remove';

  return <section className="provider-list" onKeyDown={e => { if (e.key === 'Escape') setMenu(''); }}>
    <div className="provider-toolbar">
      <div>
        <h2>{t('profiles.title')}</h2>
        <p className="muted">
          {profiles.length
            ? t('profiles.totalInList', { count: formatNodeCount(state.servers.length) })
            : t('profiles.emptySubtitle')}
        </p>
      </div>
      <div className="flex flex-wrap gap-2">
      <button className="primary" disabled={!!busy} onClick={() => setDialog({ mode: 'add' })}>
        <Plus size={17} />{t('dashboard.addSubscription')}</button>
      </div>
    </div>
    {!dialog && error && <p role="alert" className="error-box">{error}</p>}
    {(state.recoverableProfiles ?? 0) > 0 && (
      <div className="material profile-card" data-testid="recovery-offer">
        <h2>{t('profiles.recoveryTitle')}</h2>
        <p className="muted mt-2">{t('profiles.recoveryHint')}</p>
        <div className="backup-actions">
          <button className="primary" disabled={!!busy} data-testid="recover-local"
            onClick={() => void submit({ action: 'recoverLocal' })}>{t('profiles.restoreDisabled')}</button>
          <button className="soft" disabled={!!busy}
            onClick={() => setDismissRecovery(true)}>{t('profiles.ignoreRecovery')}</button>
        </div>
        {dismissRecovery && <Confirm title={t('profiles.ignoreRecovery')} body={t('profiles.ignoreRecoveryBody')}
          action={t('profiles.ignoreRecovery')} close={() => setDismissRecovery(false)}
          accept={() => void submit({ action: 'dismissRecovery' })} />}
      </div>
    )}
    {profiles.map(p => {
      const { meta, id } = p;
      const used = Math.max(0, meta.uploadBytes) + Math.max(0, meta.downloadBytes);
      const unreadable = !!p.storageStatus && p.storageStatus !== 'recovered';
      const active = p.enabled && !p.needsSource && !unreadable;
      const nowMs = Date.now();
      const hasDeviceInfo = meta.deviceLimit != null || meta.activeDevices != null || Boolean(meta.deviceLimitReached);
      const deviceAtLimit = !!meta.deviceLimitReached;
      const allowed = active && !p.accessWithdrawn && !deviceAtLimit && !meta.hwidConsentNeeded &&
        (!meta.accessIssue || ['SUBSCRIPTION_TIMEOUT', 'SUBSCRIPTION_NETWORK', 'SUBSCRIPTION_RATE_LIMIT',
          'SUBSCRIPTION_PROVIDER_ERROR', 'SUBSCRIPTION_INCOMPLETE'].includes(meta.accessIssue));
      const cached = hasSavedList(p);
      const knownExpiry = allowed && !!meta.expiryConfirmedAt && meta.expireUnix > 0;
      const expired = knownExpiry && meta.expireUnix * 1000 <= nowMs;
      // Match the logon reminder through the end of the third local calendar day.
      const cutoff = new Date(nowMs);
      cutoff.setDate(cutoff.getDate() + 4);
      cutoff.setHours(0, 0, 0, 0);
      const renewUrgent = knownExpiry && meta.expireUnix * 1000 < cutoff.getTime();
      const cabinetLabel = deviceAtLimit ? t('profiles.devicesAction')
        : renewUrgent ? t('profiles.renewBtn') : t('profiles.account');
      const deviceText = meta.activeDevices != null && meta.deviceLimit != null
        ? t('profiles.devicesCount', { active: meta.activeDevices, limit: meta.deviceLimit })
        : meta.deviceLimit != null
          ? (meta.deviceLimitReached
              ? t('profiles.devicesLimitReached', { limit: meta.deviceLimit })
              : t('profiles.devicesLimit', { limit: meta.deviceLimit }))
          : meta.activeDevices != null
            ? t('profiles.devicesActive', { active: meta.activeDevices })
            : t('profiles.devicesLimitGeneric');
      const last = meta.updatedAt
        ? t(cached ? 'profiles.savedAt' : 'profiles.updatedAt', { time: formatUpdatedTime(meta.updatedAt, language) })
        : t('profiles.neverUpdated');
      const open = (mode: Action['mode']) => {
        setMenu(''); setError(''); setTitle(p.title); setDialog({ mode, profile: p });
      };
      return <article key={id} className="material profile-card" data-active={active && !p.accessWithdrawn} data-open={menu === id}>
        <div className="profile-heading">
          <div className="tile-symbol">{p.isLocal ? <Server size={19} /> : <KeyRound size={19} />}</div>
          <div className="min-w-0 flex-1">
            <div className="profile-name"><h2 title={p.title}>{p.title}</h2>
              {state.coreRunning && current === id && <span>{t('dashboard.mainVpnTitle')}</span>}
            </div>
            <p className="muted">
              {unreadable ? meta.lastError : p.storageStatus === 'recovered' ? t('profiles.recovered') : p.needsSource
                ? t('profiles.needsLink')
                : !active
                  ? t('common.disabled')
                  : p.accessWithdrawn ? t('profiles.noAccess')
                  : `${formatNodeCount(meta.nodeCount)} · ${p.isLocal ? t('profiles.localSource') : last}`}
            </p>
            {cached && <p className="muted" data-testid="saved-servers" title={meta.lastError ?? undefined}>
              {t('profiles.savedServers')}
            </p>}
          </div>
          {p.needsSource ?
            <button className="soft" disabled={!!busy} onClick={() => open('source')}>{t('profiles.connectBtn')}</button> : <>
              {unreadable && <button className="soft" disabled={!!busy} data-testid="retry-local"
                onClick={() => void submit({ action: 'retryLocal', id })}>{t('profiles.localRetry')}</button>}
              {!unreadable && !p.isLocal && <button className="icon-btn" disabled={!!busy}
                aria-label={t('profiles.refreshAria', { title: p.title })} title={t('profiles.refreshTitle')}
                onClick={() => void submit({ action: 'refresh', id }, p)}>
                <ActionIcon busy={busy === id || (busy === '*' && active)}
                  done={lastRefresh === id || (lastRefresh === '*' && active) ? done : 0} />
              </button>}
              <Toggle label={t('profiles.useAria', { title: p.title })} checked={active} disabled={!!busy || unreadable}
                onChange={() => active && (impacts(id).length > 0 || usesMainSource(id))
                  ? open('disable') : void submit({ action: 'edit', id, enabled: !active })} />
            </>}
          <button className="icon-btn" aria-expanded={menu === id} aria-label={t('tunnels.actionsAria', { name: p.title })}
            disabled={!!busy} onClick={() => setMenu(menu === id ? '' : id)}><MoreHorizontal size={19} /></button>
          {menu === id && <>
            <div className="fixed inset-0 z-30" onClick={() => setMenu('')} />
            <div className="menu-surface profile-menu" onBlur={e => {
              if (e.relatedTarget && !e.currentTarget.contains(e.relatedTarget)) setMenu('');
            }}>
              <button onClick={() => open('rename')}><Pencil size={15} />{t('profiles.rename')}</button>
              <button onClick={() => open('source')}><Link2 size={15} />{p.needsSource ? t('profiles.linkSource') : t('profiles.changeSource')}</button>
              {!p.isLocal && !p.needsSource && (p.hwidMode === 'pseudonym' || p.hwidMode === 'legacy') && (
                <button
                  data-testid="profile-hwid-revoke"
                  onClick={() => { setMenu(''); void submit({ action: 'edit', id, hwidMode: 'denied' }); }}
                >
                  <ShieldOff size={15} />{t('profiles.hwidRevoke')}
                </button>
              )}
              {!p.isLocal && !p.needsSource && p.hwidMode === 'denied' && (
                <button
                  data-testid="profile-hwid-reset"
                  onClick={() => { setMenu(''); void submit({ action: 'edit', id, hwidMode: 'private' }); }}
                >
                  <Fingerprint size={15} />{t('profiles.hwidResetDeny')}
                </button>
              )}
              {meta.supportOrigin && <button onClick={() => open('support')}>
                <LifeBuoy size={15} />{t('profiles.support')}
              </button>}
              <button className="danger" onClick={() => open('remove')}><Trash2 size={15} />{t('common.delete')}</button>
            </div>
          </>}
        </div>

        {!p.needsSource && !p.isLocal && <>
          <div className="quota-details">
            <div className="flex items-center justify-between gap-3">
              <span className="truncate" title={meta.maskedSourceUrl}>{meta.maskedSourceUrl}</span>
              {knownExpiry && <span className={renewUrgent ? 'warn-text' : ''}><CalendarClock size={14} />
                {expired && t('profiles.expired') + ' '}{formatExpireDate(meta.expireUnix, language)}</span>}
            </div>
            {active && !deviceAtLimit && !meta.hwidConsentNeeded && (renewUrgent || !knownExpiry || (meta.lastError && !cached)) &&
              <div className="quota-meta-row" data-testid="expiry-status">
                <small>{knownExpiry ? t('profiles.expirySeen', { date: formatUpdatedTime(meta.expiryConfirmedAt!, language, true) })
                  : t('profiles.expiryUnknown')}</small>
                <button type="button" disabled={!!busy} className="soft" data-testid="expiry-check"
                  onClick={() => void submit({ action: 'refresh', id }, p)}>
                  {renewUrgent || p.accessWithdrawn ? t('profiles.renewed') : t('profiles.checkExpiry')}
                </button>
              </div>}
            {(used > 0 || meta.totalBytes > 0) && <>
              <div className="run-track"><i style={{transform: 'scaleX(' + (meta.totalBytes ? Math.min(1, used / meta.totalBytes) : 0) + ')'}} /></div>
              <div className="flex justify-between gap-3">
                <strong>
                  {formatBytes(used, language)}
                  {meta.totalBytes > 0 && t('profiles.usedOfTotal', { total: formatBytes(meta.totalBytes, language) })}
                </strong>
                {meta.totalBytes > 0 && (
                  <span>{t('profiles.remaining', { amount: formatBytes(Math.max(0, meta.totalBytes - used), language) })}</span>
                )}
              </div>
            </>}
            {(hasDeviceInfo || meta.providerOrigin) && (
              <div className="quota-meta-row">
                {hasDeviceInfo && (
                  <span data-testid="profile-device-limit" className={deviceAtLimit ? 'quota-device warn-text' : 'quota-device'}>
                    <MonitorSmartphone size={14} />
                    {deviceText}
                  </span>
                )}
                {meta.providerOrigin && (
                  <button
                    type="button"
                    data-testid="profile-renew-btn"
                    data-urgent={renewUrgent ? 'true' : 'false'}
                    className="profile-renew"
                    onClick={() => open('renew')}
                    title={meta.providerOrigin}
                  >
                    <span>{cabinetLabel}</span>
                    <ExternalLink size={13} />
                  </button>
                )}
              </div>
            )}
          </div>
          <div className="profile-auto">
            <span><Clock3 size={15} />{t('profiles.autoUpdate')}</span>
            {p.autoUpdate && <div role="group" aria-label={t('profiles.autoUpdateIntervalAria')} className="segmented">
              {[1,3,6,12,24,48].map(h => <button key={h} disabled={!!busy || !active}
                aria-pressed={p.intervalHours === h}
                onClick={() => void submit({ action: 'edit', id, intervalHours: h })}>
                {t('time.hoursShort', { hours: h })}
              </button>)}
            </div>}
            <Toggle checked={p.autoUpdate} label={t('profiles.autoUpdateAria')} disabled={!!busy || !active}
              onChange={() => void submit({ action: 'edit', id, autoUpdate: !p.autoUpdate })} />
          </div>
          {state.providerRulesEnabled && p.clashRules && !p.clashRules.approved &&
            <p className="inline-warning"><AlertCircle size={16} />{t('profiles.reviewPending')}</p>}
          {meta.routingOffer && meta.routingOffer.totalRules > 0 && (
            <div className="profile-routing-row" data-testid="profile-routing-row">
              <div className="min-w-0 flex items-center gap-2">
                <Route size={15} className="shrink-0" />
                <span className="truncate">
                  {meta.routingOffer.approved
                    ? t('profiles.routingAppliedSummary', { count: meta.routingOffer.totalRules })
                    : t('profiles.routingAvailableSummary', { count: meta.routingOffer.totalRules })}
                </span>
              </div>
              <button
                type="button"
                className="soft profile-routing-btn"
                data-testid="profile-routing-open"
                disabled={!!busy}
                onClick={() => open('routing')}
              >
                {meta.routingOffer.approved ? t('profiles.routingManageBtn') : t('profiles.routingReviewBtn')}
              </button>
            </div>
          )}
          {meta.hwidConsentNeeded && !state.hideDeviceHwid && (
            <div className="profile-routing-row" data-testid="profile-hwid-needed">
              <div className="min-w-0 flex items-center gap-2">
                <Fingerprint size={15} className="shrink-0" />
                <span className="truncate">{t('profiles.hwidNeededRow')}</span>
              </div>
              <button
                type="button"
                className="soft profile-routing-btn"
                data-testid="profile-hwid-confirm-btn"
                disabled={!!busy}
                onClick={() => void submit({ action: 'refresh', id }, p)}
              >
                {t('profiles.hwidConfirmBtn')}
              </button>
            </div>
          )}
          {meta.announceText && <details className="profile-announcement">
            <summary>{t('profiles.announcement')}</summary><p>{meta.announceText}</p></details>}
        </>}
        {!p.needsSource && hasImportWarnings(meta.importReport) && meta.importReport && (() => {
          const rep = meta.importReport;
          const affectedNodes = affectedImportNodes(rep);
          return (
            <details className="profile-announcement profile-report" data-testid="profile-import-report">
              <summary>
                {rep.skippedNodes > 0
                  ? t('profiles.importReportSkipped', { count: rep.skippedNodes })
                  : t('profiles.importReportNotes')}
              </summary>
              {rep.issues.length > 0 && (
                <ul>
                  {rep.issues.map((issue, idx) => (
                    <li key={`${issue.code}-${idx}`}>{formatImportIssue(issue, t)}</li>
                  ))}
                </ul>
              )}
              {affectedNodes.length > 0 && (
                <details className="profile-report-nodes">
                  <summary>{t('profiles.importReportNodeDetails', { count: affectedNodes.length })}</summary>
                  <CompatibilityList nodes={affectedNodes} />
                </details>
              )}
              {rep.usedFallbackUserAgent && (
                <p className="profile-report-meta" data-testid="profile-fallback-ua">
                  {t('profiles.importReportFallbackUa', {
                    agent: formatFallbackUa(rep.fallbackUserAgentId),
                  })}
                </p>
              )}
              <p className="profile-report-meta">
                {t('profiles.importReportMeta', {
                  format: formatImportFormat(rep.format, t),
                  imported: rep.importedNodes,
                })}
              </p>
            </details>
          );
        })()}
        <Disclosure open={!unreadable && !cached && !!meta.lastError}><div className="inline-warning"><AlertCircle size={16} />{meta.lastError}</div><HelpButton /></Disclosure>
      </article>;
    })}
    {protocolStatus && !protocolStatus.clashRegistered && (
      <div className="protocol-strip" data-testid="protocol-registration-strip">
        <div className="min-w-0">
          <strong>{t('profiles.oneClickTitle')}</strong>
          <p className="muted">
            {protocolStatus.clashClaimedByOther && protocolStatus.clashCurrentHandler
              ? t('profiles.oneClickClaimed', { handler: protocolStatus.clashCurrentHandler })
              : t('profiles.oneClickUnclaimed')}
          </p>
        </div>
        <button type="button" className="soft" disabled={registeringProtocol} onClick={() => void claimProtocols()}>
          {registeringProtocol ? t('profiles.connecting') : t('profiles.connectBtn')}
        </button>
      </div>
    )}
    {dialog && (dialog.mode === 'add' || dialog.mode === 'source') &&
      <SourceDialog state={state} profile={selected} available={profiles.filter(p => !p.needsSource)} edit={edit} close={close} />}
    {(dialog?.mode === 'support' || dialog?.mode === 'renew') && selected && (() => {
      const kind = dialog.mode;
      const origin = kind === 'support' ? selected.meta.supportOrigin : selected.meta.providerOrigin;
      return origin && <Dialog title={t('profiles.openLink')} close={close}>
        <div className="source-form" data-testid="provider-link">
          <p>{t('profiles.linkWarning')}</p>
          <strong dir="ltr" className="break-all">{origin}</strong>
          <div className="dialog-actions">
            <button type="button" className="soft" onClick={close}>{t('common.cancel')}</button>
            <button type="button" className="primary" onClick={() => {
              close(); void onOpenSubscriptionUrl(selected.id, kind, origin);
            }}>{t('profiles.openLinkAction')}</button>
          </div>
        </div>
      </Dialog>;
    })()}
    {dialog?.mode === 'rename' && selected && <Dialog title={t('profiles.renameDialogTitle')} close={close}>
      <form className="source-form" onSubmit={e => { e.preventDefault(); void submit({ action: 'edit', id: selected.id, title: title.trim() }); }}>
        <label>{t('profiles.nameLabel')}<div className="field"><input maxLength={80} required value={title} autoFocus onChange={e => setTitle(e.target.value)} /></div></label>
        {error && <p role="alert" className="error-box">{error}</p>}
        <div className="dialog-actions"><button type="button" className="soft" onClick={close}>{t('common.cancel')}</button>
          <button className="primary" disabled={!!busy || !title.trim()}>{t('common.save')}</button></div>
      </form>
    </Dialog>}
    {dialog?.mode === 'routing' && selected && selected.meta.routingOffer && (() => {
      const offer = selected.meta.routingOffer;
      return (
        <Dialog title={t('profiles.routingDialogTitle')} close={close}>
          <div className="source-form" data-testid="provider-routing-dialog">
            <p className="muted">
              {t('profiles.routingDialogLead', { name: offer.name || selected.title })}
            </p>
            <dl className="route-list routing-offer-stats">
              <div><dt>{t('profiles.routingStatDirect')}</dt><dd>{offer.directCount}</dd></div>
              <div><dt>{t('profiles.routingStatVpn')}</dt><dd>{offer.proxyCount}</dd></div>
              <div><dt>{t('profiles.routingStatBlock')}</dt><dd>{offer.blockCount}</dd></div>
            </dl>
            {offer.sampleRules.length > 0 && (
              <div className="routing-offer-samples">
                <p className="muted">{t('profiles.routingSamplesTitle')}</p>
                <ul>
                  {offer.sampleRules.map((sample, idx) => <li key={idx}>{sample}</li>)}
                </ul>
              </div>
            )}
            <p className="muted">{t('profiles.routingPriorityNote')}</p>
            {(offer.ignoredSystemSettings || offer.ignoredCount > 0) && (
              <p className="muted" data-testid="provider-routing-ignored">
                {t('profiles.routingIgnoredNote', { count: offer.ignoredCount })}
              </p>
            )}
            {state.guardEnabled && offer.directCount > 0 && (
              <p className="warn-text">{t('profiles.routingGuardNote')}</p>
            )}
            {error && <p role="alert" className="error-box">{error}</p>}
            <div className="dialog-actions">
              <button type="button" className="soft" disabled={!!busy} onClick={close}>{t('common.close')}</button>
              {offer.approved ? (
                <button
                  type="button"
                  className="soft danger"
                  disabled={!!busy}
                  data-testid="provider-routing-revoke"
                  onClick={() => void submit({ action: 'edit', id: selected.id, approveRoutingFingerprint: '' })}
                >
                  {t('profiles.routingDisableBtn')}
                </button>
              ) : (
                <button
                  type="button"
                  className="primary"
                  disabled={!!busy}
                  data-testid="provider-routing-approve"
                  onClick={() => void submit({ action: 'edit', id: selected.id, approveRoutingFingerprint: offer.fingerprint })}
                >
                  {t('profiles.routingApplyBtn')}
                </button>
              )}
            </div>
          </div>
        </Dialog>
      );
    })()}
    {dialog?.mode === 'hwidConsent' && selected && dialog.hwidConsent && (
      <Dialog title={selected.title} close={() => { if (!busy) close(); }}>
        <div className="source-form" data-testid="hwid-consent-dialog">
          <ImportConfirmation busy={!!busy}
            prompt={{ kind: 'identity', consent: dialog.hwidConsent, change: { action: 'refresh', id: selected.id } }}
            cancel={() => void submit({ action: 'refresh', id: selected.id, hwidConsent: false })}
            submit={submit} />
        </div>
      </Dialog>
    )}
    {(removing || dialog?.mode === 'disable') && selected && (
      <Dialog title={removing ? t('profiles.removeDialogTitle') : t('profiles.disableDialogTitle')} close={close}>
        <div className="source-form">
          <p>
            {t('profiles.removeServersGone', { title: selected.title })}
            {removing && t('profiles.removeNeedLinkAgain')}
          </p>
          {usesMainSource(selected.id) && (
            <p className="warn-text">
              {pinnedTo(selected.id, mainPin) || !mainPin && mainSources.length === 1 && mainSources.includes(selected.id)
                ? t('profiles.removeMainBlocked')
                : t('profiles.removeMainChanges')}
            </p>
          )}
          {impacts(selected.id).length > 0 && (
            <p className="muted">
              {t('profiles.removeCheckTunnels', {
                tunnels: impacts(selected.id).map((tunnel) => tunnel.name).join(', '),
              })}
            </p>
          )}
          {error && <p className="error-box" role="alert">{error}</p>}
          <div className="dialog-actions">
            <button className="soft" onClick={close}>{t('common.cancel')}</button>
            <button
              className="soft danger"
              disabled={!!busy}
              onClick={() => void submit({ action: removing ? 'remove' : 'edit', id: selected.id, enabled: false })}
            >
              {removing ? t('common.delete') : t('profiles.disableBtn')}
            </button>
          </div>
        </div>
      </Dialog>
    )}
  </section>;
}
