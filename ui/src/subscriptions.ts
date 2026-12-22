import { translate } from './i18n';
import type {
  AppStateSnapshot,
  BridgeError,
  HwidConsentRequest,
  SubscriptionChange,
  SubscriptionImportReport,
  SubscriptionView,
} from './types';

const TEMPORARY_SAVED_SERVER_ISSUES = new Set([
  'SUBSCRIPTION_TIMEOUT',
  'SUBSCRIPTION_NETWORK',
  'SUBSCRIPTION_RATE_LIMIT',
  'SUBSCRIPTION_PROVIDER_ERROR',
  'SUBSCRIPTION_INCOMPLETE',
]);

export function usingSavedServers(meta: AppStateSnapshot['subscription']) {
  return !!meta.lastError && meta.hasSourceUrl && meta.nodeCount > 0 && !!meta.updatedAt &&
    !meta.deviceLimitReached && !meta.hwidConsentNeeded &&
    (!!meta.accessIssue && TEMPORARY_SAVED_SERVER_ISSUES.has(meta.accessIssue));
}

export function hasSavedList(profile: SubscriptionView) {
  return profile.enabled && !profile.isLocal && !profile.needsSource && !profile.accessWithdrawn &&
    (!profile.storageStatus || profile.storageStatus === 'recovered') && usingSavedServers(profile.meta);
}

export function affectedImportNodes(report: SubscriptionImportReport | null) {
  return (report?.nodeDetails ?? []).filter(node => node.status !== 'compatible');
}

export function extractPartialConfirmReport(ex: unknown): SubscriptionImportReport | null {
  if (!ex || typeof ex !== 'object') return null;
  const err = ex as BridgeError;
  if (err.code !== 'PARTIAL_COMPATIBILITY_CONFIRM') return null;
  const details = err.details as SubscriptionImportReport | undefined;
  if (!details || typeof details !== 'object') return null;
  return details;
}

export function formatCompatibilityDifference(code: string, t: typeof translate): string {
  const [base, detail] = code.split(':', 2);
  switch (base) {
    case 'xray_mux_disabled':
      return t('compat.diff.xrayMuxDisabled');
    case 'ignored_sockopt_tuning':
      return t('compat.diff.ignoredSockoptTuning');
    case 'ignored_dialer_tuning':
      return t('compat.diff.ignoredDialerTuning');
    case 'ignored_send_through':
      return t('compat.diff.ignoredSendThrough');
    case 'ignored_tls_tuning':
      return t('compat.diff.ignoredTlsTuning');
    case 'ignored_transport_tuning':
      return t('compat.diff.ignoredTransportTuning');
    case 'ignored_reality_spiderx':
      return t('compat.diff.ignoredRealitySpiderx');
    case 'utls_fingerprint_fallback':
      return t('compat.diff.utlsFingerprintFallback');
    case 'grpc_authority_merged':
      return t('compat.diff.grpcAuthorityMerged');
    case 'xray_fragment_packets_normalized':
      return t('compat.diff.xrayFragmentNormalized');
    case 'xray_fragment_range_clamped':
      return t('compat.diff.xrayFragmentRangeClamped');
    case 'xray_noise_ignored':
      return t('compat.diff.xrayNoiseIgnored');
    case 'singbox_tls_fragment_normalized':
      return t('compat.diff.singboxTlsFragmentNormalized');
    case 'wg_system_interface_ignored':
      return t('compat.diff.wgSystemInterfaceIgnored');
    case 'udp_only_network_hint':
      return t('compat.diff.udpOnlyNetworkHint');
    case 'ignored_utls_for_protocol':
      return t('compat.diff.ignoredUtlsForProtocol');
    case 'ignored_vmess_experiments':
      return t('compat.diff.ignoredVmessExperiments');
    case 'depends_on_partial_hop':
      return t('compat.diff.dependsOnPartialHop');
    case 'broken_chain':
      return t('compat.diff.brokenChain');
    case 'ambiguous_chain_target':
      return t('compat.diff.ambiguousChainTarget');
    case 'unsupported_chain_target':
      return t('compat.diff.unsupportedChainTarget');
    case 'unsupported_protocol':
      return detail ? t('compat.diff.unsupportedProtocolDetail', { detail }) : t('compat.diff.unsupportedProtocol');
    case 'unsupported_transport':
    case 'incompatible_transport':
      return detail ? t('compat.diff.unsupportedTransportDetail', { detail }) : t('compat.diff.unsupportedTransport');
    case 'unsupported_security':
    case 'incompatible_security_for_protocol':
    case 'unsupported_tls_security_option':
      return t('compat.diff.unsupportedTlsSecurity');
    case 'unsupported_reality_mldsa65':
      return t('compat.diff.unsupportedRealityMldsa65');
    case 'missing_reality_public_key':
    case 'invalid_reality_short_id':
      return t('compat.diff.invalidReality');
    case 'unsupported_flow':
    case 'incompatible_vision_transport':
      return t('compat.diff.incompatibleFlow');
    case 'trojan_requires_tls':
    case 'hysteria2_requires_tls':
    case 'hysteria_requires_tls':
    case 'tuic_requires_tls':
    case 'anytls_requires_tls':
      return t('compat.diff.protocolRequiresTls');
    case 'unsupported_cipher':
    case 'unsupported_vless_encryption':
      return t('compat.diff.unsupportedCipher');
    case 'unsupported_ss_plugin':
      return detail ? t('compat.diff.unsupportedSsPluginDetail', { detail }) : t('compat.diff.unsupportedSsPlugin');
    case 'unsupported_local_file_reference':
      return t('compat.diff.unsupportedLocalFile');
    case 'schema_validation_failed':
      return t('compat.diff.schemaValidationFailed');
    default:
      return t('compat.diff.generic');
  }
}

export function extractHwidConsentRequest(ex: unknown): HwidConsentRequest | null {
  if (!ex || typeof ex !== 'object') return null;
  const err = ex as BridgeError;
  if (err.code !== 'HWID_CONSENT_REQUIRED' && err.code !== 'HWID_RENEW_REQUIRED') return null;
  const details = err.details as { origin?: unknown; profileId?: unknown; deviceLimit?: unknown } | undefined;
  const origin = typeof details?.origin === 'string' && details.origin.trim() ? details.origin.trim() : '';
  if (!origin) return null;
  return {
    origin,
    renewal: err.code === 'HWID_RENEW_REQUIRED',
    profileId: typeof details?.profileId === 'string' ? details.profileId : null,
    deviceLimit: typeof details?.deviceLimit === 'number' ? details.deviceLimit : null,
  };
}

export function profilesOf(state: AppStateSnapshot): SubscriptionView[] {
  return state.subscriptions ?? (state.subscription.hasSourceUrl ? [{
    id: 'demo', title: state.subscription.title, meta: state.subscription, enabled: true,
    autoUpdate: !!state.autoUpdateSubscriptionEnabled, intervalHours: state.autoUpdateSubscriptionIntervalHours ?? 12,
    needsSource: false, isLocal: false, hwidMode: 'private',
  }] : []);
}

// Browser-only fixture. It never follows a link pasted into a preview.
export function editDemoProfile(state: AppStateSnapshot, change: SubscriptionChange): AppStateSnapshot {
  const profiles = profilesOf(state);
  const updatedAt = new Date().toISOString();
  let next = profiles.map(p => {
    if (change.id && p.id !== change.id) return p;
    const updated = change.action === 'replace' || change.action === 'refresh';
    const nextHwidMode = change.hwidMode
      ? change.hwidMode
      : change.action === 'refresh' && change.hwidConsent === true
        ? 'pseudonym'
        : change.action === 'refresh' && change.hwidConsent === false
          ? 'denied'
          : p.hwidMode;
    const nextHwidOrigin = change.hwidMode
      ? null
      : change.action === 'refresh' && change.hwidConsent === false
        ? null
        : p.hwidOrigin;
    const nextRoutingOffer = change.approveRoutingFingerprint !== undefined && p.meta.routingOffer
      ? { ...p.meta.routingOffer, approved: change.approveRoutingFingerprint === p.meta.routingOffer.fingerprint }
      : p.meta.routingOffer;
    const nextMeta = {
      ...p.meta,
      ...(updated ? { updatedAt, lastError: null, hwidConsentNeeded: false } : {}),
      ...(change.hwidMode ? { hwidConsentNeeded: false } : {}),
      ...(nextRoutingOffer !== p.meta.routingOffer ? { routingOffer: nextRoutingOffer } : {}),
    };
    return {
      ...p,
      title: change.title || p.title,
      enabled: change.enabled ?? p.enabled,
      autoUpdate: change.autoUpdate ?? p.autoUpdate,
      intervalHours: change.intervalHours ?? p.intervalHours,
      hwidMode: nextHwidMode,
      hwidOrigin: nextHwidOrigin,
      meta: nextMeta,
    };
  });
  if (change.action === 'remove') next = next.filter(p => p.id !== change.id);
  if (change.action === 'add') {
    const title = change.title || translate('app.demo.newSubscription');
    next.push({ id: crypto.randomUUID(), title, enabled: true, isLocal: false, needsSource: false,
      intervalHours: 12, autoUpdate: false, hwidMode: change.hwidConsent ? 'pseudonym' : 'private',
      meta: { ...state.subscription, title, hasSourceUrl: true,
        maskedSourceUrl: 'https://demo.invalid/••••', nodeCount: 0, uploadBytes: 0, downloadBytes: 0,
        totalBytes: 0, expireUnix: 0, announceText: '', updatedAt } });
  }
  const main = next.find(p => p.enabled) ?? next[0];
  return { ...state, subscriptions: next, subscription: main ? { ...main.meta, title: main.title } :
    { ...state.subscription, hasSourceUrl: false, title: translate('app.demo.noSubscriptions'), nodeCount: 0 } };
}
