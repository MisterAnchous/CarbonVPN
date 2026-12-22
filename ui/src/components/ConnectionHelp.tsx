import { useState } from 'react';
import { useI18n, type TranslationKey } from '../i18n';
import { useDeepSleepBlocker } from '../motion';
import type { AppStateSnapshot } from '../types';
import { Dialog } from './Controls';
import { Diagnostics } from './Diagnostics';
import { RetryRecovery } from './RouteRecovery';

const explanations = new Map<string, TranslationKey>([
  ['offline', 'help.offline'], ['route', 'help.route'], ['tunnel', 'help.tunnel'],
  ['empty', 'help.empty'], ['conflict', 'help.conflict'], ['guard', 'help.guard'],
  ['storage', 'help.storage'], ['device', 'help.device'], ['access', 'help.access'],
  ['consent', 'simple.consent'], ['core', 'help.core'], ['subscription', 'help.subscription'],
]);

export function ConnectionHelp({ state, close, profiles }: {
  state: AppStateSnapshot;
  close: () => void;
  profiles: () => void;
}) {
  const { t, locale } = useI18n();
  const issue = state.recentIssue;
  const [dialogAlreadyOpen] = useState(() => !!document.querySelector('dialog[open]'));
  useDeepSleepBlocker(true);
  const seen = issue && Date.parse(issue.observedAt);
  const profileIssue = issue && ['storage', 'device', 'access', 'consent', 'subscription'].includes(issue.kind);
  const verified = state.coreRunning && state.mainVpnEnabled && state.mainConfirmed && !state.mainBlocked &&
    !state.mainDirect && (!state.guardEnabled || state.guardState === 'connected') &&
    (state.activeConnectionMode !== 'SystemProxy' || state.systemProxyActive);
  const other = state.routeHealth?.filter(h => h.group !== 'MAIN-VPN' && h.state === 'verified').length ?? 0;
  return <Dialog title={t('help.title')} close={close}>
    <div className="source-form" data-connection-help="">
      <section>
        <h3 className="font-semibold">{t(issue?.active ? 'help.current' : 'help.recent')}</h3>
        {seen && Number.isFinite(seen) ? <time className="muted text-xs" dateTime={issue?.observedAt}>
          {new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'medium' }).format(seen)}
        </time> : null}
        <p>{t(explanations.get(issue?.kind ?? '') ?? (issue || state.lastError ? 'help.unknown' : 'help.none'))}</p>
      </section>
      <section>
        <h3 className="font-semibold">{t('help.now')}</h3>
        <p role="status">{t(verified ? 'simple.confirmed' : state.guardEnabled && state.guardState !== 'connected'
          ? 'help.locked' : state.mainDirect || !state.coreRunning || !state.mainVpnEnabled ? 'help.noProtection' : 'help.unverified')}</p>
        {verified && <p>{t(state.activeConnectionMode === 'SystemProxy' ? 'start.proxyOnly' : 'start.all')}</p>}
        {state.coreRunning && other > 0 && (!state.guardEnabled || state.guardState === 'connected') &&
          <p>{t('help.others', { count: other })}</p>}
      </section>
      {profileIssue && !dialogAlreadyOpen ?
        <button type="button" className="primary" onClick={() => { close(); profiles(); }}>{t('simple.profiles')}</button> :
        issue?.active && (state.coreRunning || state.waitingForNetwork) && <RetryRecovery />}
      <details data-offline-guide="">
        <summary>{t('help.offlineGuide')}</summary>
        <ul className="mt-2 grid list-disc gap-2 pl-5">
          <li>{t('help.offline')}</li>
          <li>{t('help.empty')}</li>
          <li>{t('help.storage')}</li>
          <li>{t('help.offlineUpdate')}</li>
          <li>{t('help.offlineGuard')}</li>
        </ul>
      </details>
      <details data-help-contact="">
        <summary>{t('help.contact')}</summary>
        <p className="mt-2">{t('help.provider')}</p>
        <p className="mt-2">{t('help.project')}</p>
        <p className="mt-2">{t('help.private')}</p>
      </details>
      <p className="muted">{t('help.local')}</p>
      <div className="dialog-actions">
        <Diagnostics />
        <button type="button" className="soft" onClick={close}>{t('common.close')}</button>
      </div>
    </div>
  </Dialog>;
}
