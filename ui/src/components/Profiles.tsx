import { useEffect, useState } from 'react';
import { AlertCircle, CalendarClock, Clock3, ExternalLink, KeyRound, LifeBuoy, Link2, MonitorSmartphone, MoreHorizontal, Pencil, Plus, Server, Trash2 } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n } from '../i18n';
import { ActionIcon, Disclosure, SwitchThumb } from '../motion';
import { profilesOf } from '../subscriptions';
import type { AppStateSnapshot, EditSubscription, ProtocolRegistrationStatus, SubscriptionChange, SubscriptionView } from '../types';
import { formatBytes, formatExpireDate, formatUpdatedTime } from '../utils/formatters';
import { Dialog } from './Controls';
import { SourceDialog } from './SourceDialog';

export function Toggle({ label, checked, onChange, disabled = false }: {
  label: string; checked: boolean; onChange: () => void; disabled?: boolean;
}) {
  return <button type="button" className="cv-toggle" role="switch" aria-label={label} aria-checked={checked}
    disabled={disabled} onClick={onChange}><SwitchThumb checked={checked} /></button>;
}

type Action = { mode: 'add' | 'source' | 'rename' | 'remove' | 'disable'; profile?: SubscriptionView };

export function Profiles({ state, edit, busy, done, lastRefresh, onOpenSubscriptionUrl }: {
  state: AppStateSnapshot;
  edit: EditSubscription;
  busy: string | null;
  done: number;
  lastRefresh?: string;
  onOpenSubscriptionUrl: (id: string, kind: 'renew' | 'support') => Promise<void> | void;
}) {
  const { t, language, formatNodeCount } = useI18n();
  const profiles = profilesOf(state);
  const [dialog, setDialog] = useState<Action>();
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
  const submit = async (change: SubscriptionChange) => {
    setError('');
    try { await edit(change); close(); }
    catch (ex) { setError(ex instanceof Error ? ex.message : t('profiles.changeError')); }
  };
  const current = state.servers.find(s => (s.id ?? s.name) === state.activeMainNode)?.providerId;
  const impacts = (id: string) => state.tunnels.filter(t => t.routeMode === 'PinnedServer' && t.targetKey.startsWith('cvpn-' + id + '-'));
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
      <button className="primary" disabled={!!busy} onClick={() => setDialog({ mode: 'add' })}>
        <Plus size={17} />{t('dashboard.addSubscription')}</button>
    </div>
    {!dialog && error && <p role="alert" className="error-box">{error}</p>}
    {profiles.map(p => {
      const { meta, id } = p;
      const used = meta.uploadBytes + meta.downloadBytes;
      const active = p.enabled && !p.needsSource;
      const nowMs = Date.now();
      const expired = meta.expireUnix > 0 && meta.expireUnix * 1000 < nowMs;
      const expiringSoon = !expired && meta.expireUnix > 0 && meta.expireUnix * 1000 - nowMs <= 7 * 86400 * 1000;
      const trafficAlmostOut = meta.totalBytes > 0 && used / meta.totalBytes >= 0.9;
      const hasDeviceInfo = meta.deviceLimit != null || meta.activeDevices != null || Boolean(meta.deviceLimitReached);
      const deviceAtLimit = Boolean(
        meta.deviceLimitReached ||
        (meta.deviceLimit != null && meta.deviceLimit > 0 && meta.activeDevices != null && meta.activeDevices >= meta.deviceLimit)
      );
      const renewUrgent = expired || expiringSoon || trafficAlmostOut || Boolean(meta.deviceLimitReached);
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
        ? t('profiles.updatedAt', { time: formatUpdatedTime(meta.updatedAt, language) })
        : t('profiles.neverUpdated');
      const open = (mode: Action['mode']) => {
        setMenu(''); setError(''); setTitle(p.title); setDialog({ mode, profile: p });
      };
      return <article key={id} className="material profile-card" data-active={active} data-open={menu === id}>
        <div className="profile-heading">
          <div className="tile-symbol">{p.isLocal ? <Server size={19} /> : <KeyRound size={19} />}</div>
          <div className="min-w-0 flex-1">
            <div className="profile-name"><h2 title={p.title}>{p.title}</h2>
              {state.coreRunning && current === id && <span>{t('dashboard.mainVpnTitle')}</span>}
            </div>
            <p className="muted">
              {p.needsSource
                ? t('profiles.needsLink')
                : !active
                  ? t('common.disabled')
                  : `${formatNodeCount(meta.nodeCount)} · ${p.isLocal ? t('profiles.localSource') : last}`}
            </p>
          </div>
          {p.needsSource ?
            <button className="soft" disabled={!!busy} onClick={() => open('source')}>{t('profiles.connectBtn')}</button> : <>
              {!p.isLocal && <button className="icon-btn" disabled={!!busy}
                aria-label={t('profiles.refreshAria', { title: p.title })} title={t('profiles.refreshTitle')}
                onClick={() => void submit({ action: 'refresh', id })}>
                <ActionIcon busy={busy === id || (busy === '*' && active)}
                  done={lastRefresh === id || (lastRefresh === '*' && active) ? done : 0} />
              </button>}
              <Toggle label={t('profiles.useAria', { title: p.title })} checked={active} disabled={!!busy}
                onChange={() => active && (impacts(id).length > 0 || current === id)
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
              {meta.supportUrl && <button onClick={() => { setMenu(''); void onOpenSubscriptionUrl(id, 'support'); }}>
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
              {meta.expireUnix > 0 && <span className={expired ? 'warn-text' : ''}><CalendarClock size={14} />
                {expired ? t('profiles.expired') : formatExpireDate(meta.expireUnix, language)}</span>}
            </div>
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
            {(hasDeviceInfo || meta.providerWebPageUrl) && (
              <div className="quota-meta-row">
                {hasDeviceInfo && (
                  <span data-testid="profile-device-limit" className={deviceAtLimit ? 'quota-device warn-text' : 'quota-device'}>
                    <MonitorSmartphone size={14} />
                    {deviceText}
                  </span>
                )}
                {meta.providerWebPageUrl && (
                  <button
                    type="button"
                    data-testid="profile-renew-btn"
                    data-urgent={renewUrgent ? 'true' : 'false'}
                    className="profile-renew"
                    onClick={() => void onOpenSubscriptionUrl(id, 'renew')}
                    title={t('profiles.renewTitle')}
                  >
                    <span>{meta.renewLabel || t('profiles.renewBtn')}</span>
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
          {meta.announceText && <details className="profile-announcement">
            <summary>{t('profiles.announcement')}</summary><p>{meta.announceText}</p></details>}
        </>}
        <Disclosure open={!!meta.lastError}><div className="inline-warning"><AlertCircle size={16} />{meta.lastError}</div></Disclosure>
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
      <SourceDialog profile={selected} available={profiles.filter(p => !p.needsSource)} edit={edit} close={close} />}
    {dialog?.mode === 'rename' && selected && <Dialog title={t('profiles.renameDialogTitle')} close={close}>
      <form className="source-form" onSubmit={e => { e.preventDefault(); void submit({ action: 'edit', id: selected.id, title: title.trim() }); }}>
        <label>{t('profiles.nameLabel')}<div className="field"><input maxLength={80} required value={title} autoFocus onChange={e => setTitle(e.target.value)} /></div></label>
        {error && <p role="alert" className="error-box">{error}</p>}
        <div className="dialog-actions"><button type="button" className="soft" onClick={close}>{t('common.cancel')}</button>
          <button className="primary" disabled={!!busy || !title.trim()}>{t('common.save')}</button></div>
      </form>
    </Dialog>}
    {(removing || dialog?.mode === 'disable') && selected && (
      <Dialog title={removing ? t('profiles.removeDialogTitle') : t('profiles.disableDialogTitle')} close={close}>
        <div className="source-form">
          <p>
            {t('profiles.removeServersGone', { title: selected.title })}
            {removing && t('profiles.removeNeedLinkAgain')}
          </p>
          {selected.id === current && (
            <p className="warn-text">
              {state.mainSelectionMode === 'PinnedServer'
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
