import { useCallback, useEffect, useState } from 'react';
import { Globe, ListFilter, Shield, Ban, Server, ChevronLeft, ChevronRight } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { SwitchThumb } from '../motion';
import { Dialog } from './Controls';
import type { AppStateSnapshot, ProviderRuleRow, SmartRuleKey, SmartRuleReview } from '../types';

const rules: ReadonlyArray<{
  key: SmartRuleKey;
  titleKey: TranslationKey;
  descriptionKey: TranslationKey;
  icon: typeof Globe;
}> = [
  {
    key: 'ruDirect',
    titleKey: 'smartRules.ruDirectTitle',
    descriptionKey: 'smartRules.ruDirectDesc',
    icon: Globe,
  },
  {
    key: 'adBlock',
    titleKey: 'smartRules.adBlockTitle',
    descriptionKey: 'smartRules.adBlockDesc',
    icon: Shield,
  },
];

function statusKey(state: AppStateSnapshot, key: SmartRuleKey): TranslationKey {
  const item = state[key];
  if (!item.enabled) return 'common.off';
  if (state.isPreviewMode) return 'smartRules.statusPreview';
  if (!item.updatedAt && item.pendingCount) return 'smartRules.waitApproval';
  if (!item.updatedAt && item.updateFailed && !item.updating) return 'smartRules.statusUnavailableRetry';
  if (key === 'ruDirect' && state.guardEnabled) return 'smartRules.statusPausedGuard';
  if (!state.coreRunning || !state.mainVpnEnabled) return 'smartRules.statusWaitVpn';
  if (state.mainBlocked || state.mainDirect) return 'route.noExit';
  if (!item.updatedAt) return 'smartRules.statusLoading';
  if ((state.guardEnabled && state.guardState !== 'connected') || !item.applied) {
    return 'smartRules.statusPaused';
  }
  if (item.updating) return 'smartRules.statusUpdating';
  return item.updateFailed ? 'smartRules.statusCached' : 'common.enabled';
}

export function SmartRulesCard({ regional = false, state, onSnapshot, busy, onSetProviderRules }: {
  regional?: boolean;
  onSetProviderRules: (enabled: boolean, reviewed?: string[]) => void;
  state: AppStateSnapshot;
  onSnapshot: (state: AppStateSnapshot) => void;
  busy: boolean;
}) {
  const { t } = useI18n();
  const [sites, setSites] = useState<string[]>();
  async function showSites() {
    setSaving(true);
    setError('');
    setQuery('');
    try {
      const list = await bridge.previewRegionalList();
      if (list.length) setSites(list);
      else setError(t('smartRules.listFailed'));
    } catch { setError(t('smartRules.listFailed')); }
    finally { setSaving(false); }
  }
  const [saving, setSaving] = useState(false);
  const listKey = regional ? 'ruDirect' : 'adBlock';
  const [changes, setChanges] = useState<SmartRuleReview>();
  const [query, setQuery] = useState('');
  const matching = (sites ?? changes?.domains)?.filter(domain => domain.includes(query.trim().toLowerCase())) ?? [];
  async function reviewList(accept?: SmartRuleReview) {
    setSaving(true);
    setError('');
    try {
      if (accept) {
        onSnapshot(await bridge.approveSmartRule(listKey, accept.token));
        setChanges(undefined);
      } else {
        setQuery('');
        setChanges(await bridge.reviewSmartRule(listKey));
      }
    } catch (ex) {
      setChanges(undefined);
      setError(ex instanceof Error ? ex.message : t('smartRules.toggleFailed'));
    } finally { setSaving(false); }
  }
  const offers = (state.subscriptions ?? []).flatMap(p =>
    p.enabled && p.clashRules ? [{ ...p.clashRules, title: p.title }] : []);
  const [review, setReview] = useState<typeof offers>();
  const count = offers.reduce((total, o) => total + o.totalRules, 0);
  const pendingApproval = state.providerRulesEnabled && count > 0 && !offers.some(o => o.approved);
  const rulesActive = state.providerRulesEnabled && !pendingApproval;
  const [loaded, setLoaded] = useState<Record<string, boolean>>({});
  const markLoaded = useCallback((id: string, value: boolean) => {
    setLoaded(prev => ({ ...prev, [id]: value }));
  }, []);
  const openRules = () => {
    setLoaded({});
    setReview(offers.map(o => ({ ...o, approved: offers.length === 1 || o.approved })));
  };
  const [error, setError] = useState('');
  async function toggle(key: SmartRuleKey) {
    setSaving(true);
    setError('');
    const enabled = !state[key].enabled;
    try {
      if (bridge.isNativeHost) onSnapshot(await bridge.setSmartRule(key, enabled));
      else onSnapshot({ ...state, [key]: { enabled, applied: enabled, updatedAt: new Date().toISOString() } });
    } catch {
      setError(t('smartRules.toggleFailed'));
    } finally { setSaving(false); }
  }

  const item = state[listKey];
  const { titleKey, descriptionKey, icon: Icon } = rules.find(r => r.key === listKey)!;
  const title = t(titleKey);
  const status = statusKey(state, listKey);
  return (
    <section data-testid={regional ? 'regional-rules' : 'smart-rules'} className={regional ? '' : 'card inner'}>
      {!regional && <h3 className="mb-1">{t('smartRules.title')}</h3>}
      <div className="setting row">
        {regional ? <span className="route-symbol"><Icon size={18} aria-hidden /></span> : <Icon size={18} aria-hidden />}
        <div className="flex-1 min-w-0">
          <b>{title}</b>
          <div id={listKey + '-info'}>
            <small className={regional ? '' : 'sr-only'}>{t(descriptionKey)}</small>
            {item.enabled && status !== 'common.enabled' && status !== 'smartRules.statusPreview' &&
              <small role="status" className={item.updateFailed ? 'text-amber-300' : ''}>{t(status)}</small>}
          </div>
        </div>
        {regional && <button className="textlink" disabled={saving} onClick={() => void showSites()}>{t('smartRules.list')}</button>}
        <button type="button" className="cv-toggle" role="switch" aria-label={title} aria-checked={item.enabled}
          aria-describedby={listKey + '-info'} disabled={busy || saving} onClick={() => void toggle(listKey)}>
          <SwitchThumb checked={item.enabled} />
        </button>
      </div>
      {sites && <Dialog title={t('smartRules.list')} close={() => setSites(undefined)}>
        <div className="source-form">
          <p>{t('smartRules.ruDirectDesc')}</p>
          <input type="search" className="input" placeholder={t('smartRules.filter')} aria-label={t('smartRules.filter')}
            value={query} onChange={e => setQuery(e.currentTarget.value)} />
          <span role="status">{t('smartRules.results', { count: matching.length, total: sites.length })}</span>
          <textarea readOnly rows={8} aria-label={t('smartRules.domains')} value={matching.join('\n')} />
        </div>
      </Dialog>}
      {!regional && <div className="setting row">
        <ListFilter size={18} aria-hidden />
        <div className="flex-1 min-w-0">
          <b>{t('advanced.providerRulesTitle')}</b>
          <small id="provider-rules-help">{t(pendingApproval ? 'profiles.rulesConfirm' :
            count ? 'advanced.providerRulesDesc' : 'profiles.rulesNone')}</small>
        </div>
        {!!count && <button className="textlink" disabled={busy} data-testid="clash-review" onClick={openRules}>
          {t('profiles.showRules')} ({count})
        </button>}
        {(!!count || state.providerRulesEnabled) && <button type="button" className="cv-toggle" role="switch"
          aria-label={t('advanced.providerRulesTitle')} aria-describedby="provider-rules-help" aria-checked={rulesActive}
          disabled={busy} onClick={() => rulesActive ? onSetProviderRules(false) : openRules()}>
          <SwitchThumb checked={rulesActive} />
        </button>}
      </div>}
      {!!state[listKey].pendingCount && state[listKey].enabled &&
        <button type="button" className="soft mt-2" data-review-list={listKey} disabled={busy || saving}
          onClick={() => void reviewList()}>
          {t('smartRules.review', { count: state[listKey].pendingCount ?? 0 })}
        </button>}
      {changes && <Dialog title={t(regional ? 'smartRules.ruDirectTitle' : 'smartRules.adBlockTitle')}
        close={() => setChanges(undefined)}>
        <div className="source-form" data-review-domains="">
          <p className="warn-text">{t(regional ? 'smartRules.wider' : 'smartRules.weaker')}</p>
          <p>{t('smartRules.scope')}</p>
          <input type="text" inputMode="search" className="input" placeholder={t('smartRules.filter')} aria-label={t('smartRules.filter')}
            value={query} onChange={e => setQuery(e.currentTarget.value)} />
          <span role="status">{t('smartRules.results', { count: matching.length, total: changes.domains.length })}</span>
          <textarea readOnly rows={5} aria-label={t('smartRules.domains')} value={matching.join('\n')} />
          <div className="dialog-actions">
            <button type="button" className="soft" onClick={() => setChanges(undefined)}>{t('common.cancel')}</button>
            <button type="button" className="primary" disabled={saving || busy} onClick={() => void reviewList(changes)}>
              {t('smartRules.accept', { count: changes.domains.length })}
            </button>
          </div>
        </div>
      </Dialog>}
      {review && <Dialog title={t('advanced.providerRulesTitle')} close={() => setReview(undefined)}>
        <div className="source-form" data-testid="clash-review-dialog">
          {review.map(offer => <div key={offer.fingerprint}>
            <label className="flex items-center gap-2 mb-3">
              {review.length > 1 && <input type="checkbox" checked={offer.approved} onChange={() =>
                setReview(review.map(x => x === offer ? { ...x, approved: !x.approved } : x))} />}
              <strong className="min-w-0 break-words">{offer.title}</strong>
              <span className="ml-auto muted">{offer.totalRules}</span>
            </label>
            <RulePage fingerprint={offer.fingerprint} total={offer.totalRules} markLoaded={markLoaded} />
          </div>)}
          <p>{t('profiles.rulesFirst')}</p>
          {review.some(o => o.directCount > 0) &&
            <p className="warn-text">{t(state.guardEnabled ? 'profiles.routingGuardNote' : 'profiles.directWarning')}</p>}
          <div className="dialog-actions">
            <button type="button" className="soft" onClick={() => setReview(undefined)}>{t('common.cancel')}</button>
            <button type="button" className="primary" disabled={busy || !review.some(x => x.approved) || review.some(x => x.approved && !loaded[x.fingerprint])}
              onClick={() => { onSetProviderRules(true, review.filter(x => x.approved).map(x => x.fingerprint)); setReview(undefined); }}>
              {t(rulesActive ? 'profiles.routingApplyBtn' : 'profiles.allowRules')}
            </button>
          </div>
        </div>
      </Dialog>}
      {error && <p role="alert" className="mt-2 text-xs text-red-300">{error}</p>}
    </section>
  );
}

function RulePage({ fingerprint, total, markLoaded }: {
  fingerprint: string; total: number; markLoaded: (id: string, loaded: boolean) => void;
}) {
  const { t } = useI18n();
  const [offset, setOffset] = useState(0);
  const [rows, setRows] = useState<ProviderRuleRow[]>();
  useEffect(() => {
    let current = true;
    setRows(undefined);
    markLoaded(fingerprint, false);
    void bridge.previewProviderRules(fingerprint, offset)
      .then(data => {
        if (current) {
          setRows(data ?? []);
          markLoaded(fingerprint, !!data?.length);
        }
      })
      .catch(() => { if (current) setRows([]); });
    return () => { current = false; };
  }, [fingerprint, offset, markLoaded]);
  return <>
    <div className="rule-preview" aria-busy={!rows}>
      {rows?.length === 0 && <p role="alert">{t('profiles.rulesChanged')}</p>}
      {rows?.map((row, i) => <div key={i}>
        <span title={row.type} className="break-all">{row.type === 'DOMAIN-SUFFIX' ? '*.' : ''}{row.value}</span>
        <span className={row.action === 'direct' ? 'text-amber-300' : ''}>
          {row.action === 'direct' ? <><Globe size={15}/>{t('profiles.without')}</> :
            row.action === 'block' ? <><Ban size={15}/>{t('profiles.deny')}</> :
              <><Server size={15}/>{t('profiles.viaVpn')}{row.target && ' · ' + row.target}</>}
        </span>
      </div>)}
    </div>
    {total > 100 && <div className="flex items-center justify-end gap-3">
      <button disabled={!offset} aria-label={t('profiles.prevRules')} onClick={() => setOffset(offset - 100)}><ChevronLeft /></button>
      {offset + 1}–{Math.min(total,offset + 100)} / {total}
      <button disabled={offset + 100 >= total} aria-label={t('profiles.nextRules')} onClick={() => setOffset(offset + 100)}><ChevronRight /></button>
    </div>}
  </>;
}
