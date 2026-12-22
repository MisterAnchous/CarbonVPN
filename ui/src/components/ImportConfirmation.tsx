import { useEffect, useRef } from 'react';
import { Check, Fingerprint, SlidersHorizontal } from 'lucide-react';
import { useI18n } from '../i18n';
import { RefreshGlyph } from '../motion';
import { affectedImportNodes, extractHwidConsentRequest, extractPartialConfirmReport } from '../subscriptions';
import type { HwidConsentRequest, SubscriptionChange, SubscriptionImportReport } from '../types';
import { CompatibilityList } from './CompatibilityList';

export type ImportPrompt = { change: SubscriptionChange } & (
  | { kind: 'identity'; consent: HwidConsentRequest }
  | { kind: 'partial'; report: SubscriptionImportReport }
);

// Keep the exact source/token that led to this prompt. Each decision can
// trigger at most one retry, even if the provider repeats the same request.
export function importPrompt(change: SubscriptionChange, error: unknown): ImportPrompt | null {
  const consent = extractHwidConsentRequest(error);
  if (consent && (consent.renewal ? !change.renewHwid : change.hwidConsent === undefined)) return { kind: 'identity', change, consent };
  const report = extractPartialConfirmReport(error);
  if (report && change.partialMode === undefined) return { kind: 'partial', change, report };
  return null;
}

export function ImportConfirmation({ prompt, busy, cancel, submit }: {
  prompt: ImportPrompt;
  busy: boolean;
  cancel: () => void;
  submit: (change: SubscriptionChange) => void;
}) {
  const { t } = useI18n();
  const { change } = prompt;
  const panel = useRef<HTMLDivElement>(null);
  useEffect(() => { panel.current?.focus(); }, [prompt.kind]);
  if (prompt.kind === 'identity') {
    const hwidConsent = prompt.consent;
    return (
      <div ref={panel} tabIndex={-1} role="group"
        aria-label={t(hwidConsent.renewal ? 'profiles.hwidRenewTitle' : 'profiles.hwidConsentTitle')}
        className="hwid-consent-box" data-testid="hwid-consent-box">
        <div className="hwid-consent-head">
          <Fingerprint size={20} />
          <div>
            <strong>{t(hwidConsent.renewal ? 'profiles.hwidRenewTitle' : 'profiles.hwidConsentTitle')}</strong>
            <p className="muted">{t('profiles.hwidConsentOrigin', { origin: hwidConsent.origin })}</p>
          </div>
        </div>
        <p>{t(hwidConsent.renewal ? 'profiles.hwidRenewDesc' : 'profiles.hwidConsentDesc')}</p>
        {hwidConsent.deviceLimit != null && hwidConsent.deviceLimit > 0 && (
          <p className="muted">{t('profiles.devicesLimit', { limit: hwidConsent.deviceLimit })}</p>
        )}
        <div className="dialog-actions">
          <button
            type="button"
            className="soft"
            disabled={busy}
            data-testid="hwid-consent-deny"
            onClick={cancel}
          >
            {t('profiles.hwidConsentDeny')}
          </button>
          <button
            type="button"
            className="primary"
            disabled={busy}
            data-testid="hwid-consent-allow"
            onClick={() => submit({ ...change, hwidConsent: true, renewHwid: hwidConsent.renewal })}
          >
            {busy ? <RefreshGlyph busy /> : <Check size={16} />}
            {busy ? t('sourceDialog.checking') : t(hwidConsent.renewal ? 'profiles.hwidRenewAllow' : 'profiles.hwidConsentAllow')}
          </button>
        </div>
      </div>
    );
  }
  const partialConfirm = prompt.report;
  const partialAffectedNodes = affectedImportNodes(partialConfirm);
  const partialCompatibleCount = partialConfirm.compatibleNodes ?? 0;
  const partialCount = partialConfirm.partialNodes;
  const incompatibleCount = partialConfirm.incompatibleNodes;
  return (
    <div ref={panel} tabIndex={-1} className="hwid-consent-box" data-testid="partial-compat-box">
      <div className="hwid-consent-head">
        <SlidersHorizontal size={20} />
        <div>
          <strong>{t('sourceDialog.partialTitle')}</strong>
          <p className="muted">{t('sourceDialog.partialLead')}</p>
        </div>
      </div>
      <div className="compat-summary-grid">
        <div className="compat-stat" data-kind="compatible">
          <span>{t('compat.statCompatible')}</span>
          <strong>{partialCompatibleCount}</strong>
        </div>
        <div className="compat-stat" data-kind="partial">
          <span>{t('compat.statPartial')}</span>
          <strong>{partialCount}</strong>
        </div>
        <div className="compat-stat" data-kind="incompatible">
          <span>{t('compat.statIncompatible')}</span>
          <strong>{incompatibleCount}</strong>
        </div>
      </div>
      {partialAffectedNodes.length > 0 && (
        <CompatibilityList nodes={partialAffectedNodes} testId="partial-compat-nodes" />
      )}
      {(partialConfirm.ignoredClientSections ?? 0) > 0 && (
        <p className="muted">{t('sourceDialog.partialIgnoredSections', { count: partialConfirm.ignoredClientSections ?? 0 })}</p>
      )}
      <div className="dialog-actions">
        <button
          type="button"
          className="soft"
          disabled={busy}
          data-testid="partial-compat-cancel"
          onClick={cancel}
        >
          {t('common.cancel')}
        </button>
        {partialCompatibleCount > 0 && (
          <button
            type="button"
            className="soft"
            disabled={busy}
            data-testid="partial-compat-only"
            onClick={() => submit({ ...change, partialMode: 'compatible-only' })}
          >
            {t('sourceDialog.partialOnlyCompatibleBtn', { count: partialCompatibleCount })}
          </button>
        )}
        <button
          type="button"
          className="primary"
          disabled={busy}
          data-testid="partial-compat-include"
          onClick={() => submit({ ...change, partialMode: 'include' })}
        >
          {busy ? <RefreshGlyph busy /> : <Check size={16} />}
          {busy ? t('sourceDialog.checking') : t('sourceDialog.partialIncludeBtn')}
        </button>
      </div>
    </div>
  );
}
