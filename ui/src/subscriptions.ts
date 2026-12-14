import { formatNodeCount, translate } from './i18n';
import type { AppStateSnapshot, SubscriptionChange, SubscriptionView } from './types';

export function nodeCount(n: number) {
  return formatNodeCount(n);
}

export function profilesOf(state: AppStateSnapshot): SubscriptionView[] {
  return state.subscriptions ?? (state.subscription.hasSourceUrl ? [{
    id: 'demo', title: state.subscription.title, meta: state.subscription, enabled: true,
    autoUpdate: !!state.autoUpdateSubscriptionEnabled, intervalHours: state.autoUpdateSubscriptionIntervalHours ?? 12,
    needsSource: false, isLocal: false,
  }] : []);
}

// Browser-only fixture. It never follows a link pasted into a preview.
export function editDemoProfile(state: AppStateSnapshot, change: SubscriptionChange): AppStateSnapshot {
  const profiles = profilesOf(state);
  const updatedAt = new Date().toISOString();
  let next = profiles.map(p => {
    if (change.id && p.id !== change.id) return p;
    const updated = change.action === 'replace' || change.action === 'refresh';
    return { ...p, title: change.title || p.title, enabled: change.enabled ?? p.enabled,
      autoUpdate: change.autoUpdate ?? p.autoUpdate, intervalHours: change.intervalHours ?? p.intervalHours,
      meta: updated ? { ...p.meta, updatedAt } : p.meta };
  });
  if (change.action === 'remove') next = next.filter(p => p.id !== change.id);
  if (change.action === 'add') {
    const title = change.title || translate('app.demo.newSubscription');
    next.push({ id: crypto.randomUUID(), title, enabled: true, isLocal: false, needsSource: false,
      intervalHours: 12, autoUpdate: false, meta: { ...state.subscription, title, hasSourceUrl: true,
        maskedSourceUrl: 'https://demo.invalid/••••', nodeCount: 0, uploadBytes: 0, downloadBytes: 0,
        totalBytes: 0, expireUnix: 0, announceText: '', updatedAt } });
  }
  const main = next.find(p => p.enabled) ?? next[0];
  return { ...state, subscriptions: next, subscription: main ? { ...main.meta, title: main.title } :
    { ...state.subscription, hasSourceUrl: false, title: translate('app.demo.noSubscriptions'), nodeCount: 0 } };
}
