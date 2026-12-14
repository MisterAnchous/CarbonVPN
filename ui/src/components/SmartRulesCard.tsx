import { useMemo, useState } from 'react';
import { Globe, ListFilter, ShieldMinus } from 'lucide-react';
import { bridge } from '../bridge';
import { useI18n, type TranslationKey } from '../i18n';
import { SwitchThumb } from '../motion';
import type { AppStateSnapshot, SmartRuleKey } from '../types';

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
    icon: ShieldMinus,
  },
];

function statusKey(state: AppStateSnapshot, key: SmartRuleKey): TranslationKey {
  const item = state[key];
  if (!item.enabled) return 'common.off';
  if (state.isPreviewMode) return 'smartRules.statusPreview';
  if (key === 'ruDirect' && state.guardEnabled) return 'smartRules.statusPausedGuard';
  if (!item.updatedAt) {
    return item.updateFailed && !item.updating
      ? 'smartRules.statusUnavailableRetry'
      : 'smartRules.statusLoading';
  }
  if (!state.coreRunning || !state.mainVpnEnabled) return 'smartRules.statusWaitVpn';
  if (state.mainBlocked || (state.guardEnabled && state.guardState !== 'connected') || !item.applied) {
    return 'smartRules.statusPaused';
  }
  if (item.updating) return 'smartRules.statusUpdating';
  return item.updateFailed ? 'smartRules.statusCached' : 'common.enabled';
}

export function SmartRulesCard({ regional = false, children, state, onSnapshot, busy, onSetProviderRules }: {
  regional?: boolean;
  children?: React.ReactNode;
  onSetProviderRules: (enabled: boolean) => void;
  state: AppStateSnapshot;
  onSnapshot: (state: AppStateSnapshot) => void;
  busy: boolean;
}) {
  const { t, locale } = useI18n();
  const dateFormatter = useMemo(
    () => new Intl.DateTimeFormat(locale, { dateStyle: 'short', timeStyle: 'short' }),
    [locale],
  );
  const [saving, setSaving] = useState(false);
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

  return (
    <section data-testid={regional ? 'regional-rules' : 'smart-rules'} className="route-rules material">
      {!regional && <><h2 className="text-sm font-bold text-zinc-100">{t('smartRules.title')}</h2>
      <p className="mt-1 mb-3 text-xs text-zinc-400">{t('smartRules.subtitle')}</p></>}
      <div className="rule-list">
        {rules.filter(rule => (rule.key === 'ruDirect') === regional).map(({ key, titleKey, descriptionKey, icon: Icon }) => {
          const item = state[key];
          const title = t(titleKey);
          const description = t(descriptionKey);
          return (
            <label key={key} className="rule-line">
              <Icon size={18} aria-hidden className={`shrink-0 ${item.enabled ? 'text-[var(--accent)]' : 'text-zinc-400'}`} />
              <span className="flex-1 min-w-0">
                <span className="block text-xs font-semibold text-zinc-100">{title}</span>
                <span id={key + '-info'} className="setting-hint">
                  {description}
                  {(item.enabled || item.updatedAt) && <span aria-live="polite" className="flex flex-wrap gap-x-2 mt-1 tabular-nums">
                    <span className={item.enabled && item.updateFailed ? 'text-amber-300' :
                      item.enabled && item.applied ? 'text-[var(--accent)]' : ''}>{t(statusKey(state, key))}</span>
                    {item.updatedAt && (
                      <span>{t('smartRules.updatedAt', { date: dateFormatter.format(new Date(item.updatedAt)) })}</span>
                    )}
                  </span>}
                </span>
              </span>
              <button type="button" role="switch" aria-label={title} aria-checked={item.enabled}
                aria-describedby={key + '-info'} disabled={busy || saving} onClick={() => void toggle(key)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full cursor-pointer disabled:opacity-70 border ${
                item.enabled ? 'bg-zinc-200 border-zinc-100' : 'bg-zinc-800 border-zinc-700'
              }`}>
                <SwitchThumb checked={item.enabled} />
              </button>
            </label>
          );
        })}
        {!regional && <label className="rule-line">
          <ListFilter size={18} aria-hidden className={state.providerRulesEnabled ? 'text-[var(--accent)]' : 'muted'} />
          <span className="flex-1 min-w-0">
            <span className="block text-xs font-semibold">{t('advanced.providerRulesTitle')}</span>
            <span id="provider-rules-help" className="setting-hint">{t('advanced.providerRulesDesc')}</span>
          </span>
          <button type="button" className="cv-toggle" role="switch" aria-label={t('advanced.providerRulesTitle')}
            aria-describedby="provider-rules-help" aria-checked={state.providerRulesEnabled}
            onClick={() => onSetProviderRules(!state.providerRulesEnabled)}>
            <SwitchThumb checked={state.providerRulesEnabled} />
          </button>
        </label>}
      </div>
      {children}
      {error && <p role="alert" className="mt-2 text-xs text-red-300">{error}</p>}
    </section>
  );
}
