export type NavTabId = 'dashboard' | 'tunnels' | 'radar' | 'game' | 'vps' | 'settings';

export type ConnectionMode = 'Tun' | 'SystemProxy';

export type TunnelRouteMode =
  | 'PinnedServer'
  | 'CountryAuto'
  | 'MoscowAuto'
  | 'MainVpn'
  | 'Direct'
  | 'Block';

export interface RecoveryPolicy {
  enabled: boolean;
  restricted: boolean;
  countries: string[];
  profileIds?: string[] | null;
}

export interface RouteHealth {
  group: string;
  state: 'checking' | 'verified' | 'retrying' | 'empty' | 'offline' | 'failed';
  restricted: boolean;
}

export interface TunnelRule {
  id: string;
  name: string;
  icon: string;
  enabled: boolean;
  alwaysOn: boolean;
  killSwitch: boolean;
  recovery?: RecoveryPolicy;
  routeMode: TunnelRouteMode;
  targetKey: string;
  processPaths?: string[];
  processes: string[];
  domains: string[];
  exactDomains?: boolean;
  ipCidrs: string[];
  isBuiltInPreset: boolean;
  isFavorite?: boolean;
  isHidden?: boolean;
}

interface ProtocolCapabilitiesDto {
  tlsFragment: boolean;
  ech: boolean;
  smux: boolean;
  vision: boolean;
  reality: boolean;
  xhttp: boolean;
  http3: boolean;
  udp: boolean;
  chains: boolean;
}

interface NodeCompatibilityStep {
  id: string;
  status: 'ok' | 'warn' | 'failed' | 'skipped' | string;
  label: string;
  detail: string;
  elapsedMs?: number | null;
}

type NodeCompatibilityFailureKind =
  | 'ok'
  | 'dns_error'
  | 'unreachable'
  | 'tls_error'
  | 'server_mismatch'
  | 'transport_incompatible'
  | 'intermediate_hop_failed'
  | 'no_confirmed_exit'
  | string;

export interface NodeCompatibilityReport {
  nodeId: string;
  nodeName: string;
  protocol: string;
  transport?: string | null;
  security?: string | null;
  compatible: boolean;
  failureKind: NodeCompatibilityFailureKind;
  summary: string;
  recommendation: string;
  latencyMs?: number | null;
  canAutoTune: boolean;
  autoTuned: boolean;
  appliedModeId?: string | null;
  appliedModeLabel?: string | null;
  hasActiveOverride: boolean;
  usesChain: boolean;
  firstHopName?: string | null;
  capabilities: ProtocolCapabilitiesDto;
  steps: NodeCompatibilityStep[];
  testedModes: string[];
  checkedAtUtc: string;
}

interface UserChain {
  id: string;
  firstId: string;
  exitId: string;
}

export interface VpsResult {
  state: string; token?: string; fingerprint?: string; existing?: boolean; serverId?: string | null;
  memoryMb?: number; freeMb?: number; serviceMb?: number; tcp?: boolean | null; tcpUdp?: boolean | null;
  quic?: boolean | null; quicUdp?: boolean | null; count?: number;
  serverRestored?: boolean | null; clientRestored?: boolean | null;
}

export interface ServerNodeDto {
  isPersonalServer?: boolean;
  canChain?: boolean;
  requiresHop?: boolean;
  carriesUdp?: boolean;
  requiresUdp?: boolean;
  id?: string;
  providerId?: string;
  providerTitle?: string;
  name: string;
  countryCode: string;
  countryNameRu: string;
  protocol: string;
  transport?: string | null;
  security?: string | null;
  hasTlsFragment?: boolean;
  hasEch?: boolean;
  hasSmux?: boolean;
  capabilities?: ProtocolCapabilitiesDto | null;
  compatibilityModeId?: string | null;
  sourceFormat?: string | null;
  port: number;
  isGaming: boolean;
  isAiReady: boolean;
  isAdFreeYt: boolean;
  isLte: boolean;
  lteMultiplier?: string | null;
  isAuto: boolean;
  isBridge: boolean;
  isTorrentFriendly: boolean;
  subscriptionIndex?: number;
  section?: string | null;
  pingMs?: number | null;
}

export interface CountrySummary {
  countryCode: string;
  countryNameRu: string;
  nodeCount: number;
  lteNodeCount: number;
  bestPingMs?: number | null;
  hasAiReady: boolean;
  hasGaming: boolean;
  hasAdFreeYt: boolean;
  recommendedServer: string;
  recommendedLteServer?: string | null;
}

export interface SubscriptionImportIssue {
  code: string;
  count: number;
  detail?: string | null;
}

export interface NodeCompatibilitySummary {
  name: string;
  protocol: string;
  status: 'compatible' | 'partial' | 'incompatible' | string;
  differences: string[];
}

export interface ProviderRuleRow {
  type: string;
  value: string;
  action: 'block' | 'direct' | 'vpn';
  target?: string | null;
}

interface ProviderRoutingOffer {
  name: string;
  fingerprint: string;
  directCount: number;
  proxyCount: number;
  blockCount: number;
  totalRules: number;
  ignoredCount: number;
  ignoredSystemSettings: boolean;
  approved: boolean;
  sampleRules: string[];
}

export interface SubscriptionImportReport {
  format: string;
  importedNodes: number;
  compatibleNodes?: number;
  partialNodes?: number;
  incompatibleNodes?: number;
  partialNodesIncluded?: boolean;
  ignoredClientSections?: number;
  skippedNodes: number;
  brokenChains: number;
  unsupportedNodes: number;
  invalidNodes: number;
  duplicateNodes: number;
  truncatedNodes: number;
  skippedParameters: number;
  skippedRules: number;
  providerRulesCount: number;
  usedFallbackUserAgent?: boolean;
  fallbackUserAgentId?: string | null;
  fallbackReason?: string | null;
  redirectedCrossOrigin?: boolean;
  issues: SubscriptionImportIssue[];
  nodeDetails?: NodeCompatibilitySummary[];
}

interface SubscriptionMeta {
  maskedSourceUrl: string;
  hasSourceUrl: boolean;
  title: string;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireUnix: number;
  expiryConfirmedAt?: string | null;
  accessIssue?: string | null;
  announceText: string;
  updatedAt?: string | null;
  nodeCount: number;
  lastError?: string | null;
  providerOrigin?: string | null;
  supportOrigin?: string | null;
  renewLabel?: string | null;
  deviceLimit?: number | null;
  activeDevices?: number | null;
  deviceLimitReached?: boolean;
  hwidActive?: boolean;
  hwidConsentNeeded?: boolean;
  suggestedUpdateIntervalHours?: number | null;
  refillUnix?: number | null;
  importReport?: SubscriptionImportReport | null;
  routingOffer?: ProviderRoutingOffer | null;
}

export interface SubscriptionView {
  id: string;
  title: string;
  enabled: boolean;
  autoUpdate: boolean;
  intervalHours: number;
  isLocal: boolean;
  needsSource: boolean;
  storageStatus?: string | null;
  clashRules?: ProviderRoutingOffer | null;
  accessWithdrawn?: boolean;
  hwidMode?: 'private' | 'pseudonym' | 'denied' | 'legacy' | string;
  hwidOrigin?: string | null;
  allowPartialNodes?: boolean;
  meta: SubscriptionMeta;
}

export interface SubscriptionChange {
  action: 'add' | 'replace' | 'edit' | 'remove' | 'refresh' | 'link' | 'retryLocal' | 'recoverLocal' | 'dismissRecovery';
  id?: string;
  source?: string;
  title?: string;
  enabled?: boolean;
  autoUpdate?: boolean;
  intervalHours?: number;
  importToken?: string;
  matchId?: string;
  hwidConsent?: boolean;
  renewHwid?: boolean;
  hwidMode?: 'private' | 'denied';
  approveRoutingFingerprint?: string;
  partialMode?: 'include' | 'compatible-only';
}

export interface HwidConsentRequest {
  renewal?: boolean;
  origin: string;
  profileId?: string | null;
  deviceLimit?: number | null;
}

export type BridgeError = Error & {
  code?: string;
  details?: unknown;
};
export type EditSubscription = (change: SubscriptionChange, reviewToken?: string) => Promise<void>;
export type ImportPreview = {
  token: string;
  description: string;
  isLocal: boolean;
  suggestedTitle?: string | null;
  scheme?: string | null;
};
export interface ProtocolRegistrationStatus {
  carbonVpnRegistered: boolean;
  clashRegistered: boolean;
  clashClaimedByOther: boolean;
  clashCurrentHandler?: string | null;
}
export interface SmartRuleReview {
  token: string;
  domains: string[];
}

interface SmartRuleStatus {
  pendingCount?: number;
  enabled: boolean;
  updatedAt?: string | null;
  updating?: boolean;
  updateFailed?: boolean;
  applied?: boolean;
}

export type SmartRuleKey = 'ruDirect' | 'adBlock';

export interface AntiDpiSettingsPayload {
  tlsFragmentEnabled?: boolean;
  tlsFragmentPreset?: string;
  tlsFragmentLength?: string;
  tlsFragmentInterval?: string;
  echEnabled?: boolean;
  echQueryServerName?: string;
  echConfig?: string;
  smuxEnabled?: boolean;
  smuxProtocol?: string;
  smuxMaxConnections?: number;
  smuxPadding?: boolean;
  smuxOnlyTcp?: boolean;
}
export type CloudBackupProvider = 'yandex' | 'nextcloud' | 'koofr' | 'custom';

export interface CloudBackupStatus {
  configured: boolean;
  provider: CloudBackupProvider | string;
  serverUrl: string;
  remotePath: string;
  hasUsername: boolean;
  maskedUsername: string;
  hasPassword: boolean;
  hasEncryptionPassword: boolean;
  lastSyncAt?: string | null;
  lastSyncAction?: 'upload' | 'restore' | 'test' | string | null;
  lastSyncOk?: boolean | null;
  lastSyncMessage?: string | null;
  lastBackupCreatedAt?: string | null;
  loadError?: string | null;
}

export interface CloudBackupSaveRequest {
  provider: CloudBackupProvider | string;
  serverUrl: string;
  remotePath: string;
  username?: string;
  password?: string;
  encryptionPassword?: string;
}

export interface CloudBackupTestResult {
  ok: boolean;
  remoteBackupExists: boolean;
  remoteBackupSizeBytes?: number | null;
  remoteBackupModifiedAt?: string | null;
  message: string;
}

export type BackupSummary = {
  createdAt: string; tunnels: number; previousTunnels: number; favorites: number; profiles: number;
  missingSources: number; unresolvedServers?: number; older?: boolean; accent: string; language?: string | null; changesRouting: boolean; undo: boolean; source?: 'file' | 'undo' | 'cloud' | string;
};
export type TrafficRow = { day: number; provider: string; app: string; upload: number; download: number };
export type TrafficReport = { today: number; rows: TrafficRow[]; warning?: string };
export type DnsQuery = {
  id: number; time: number; domain: string; type: string; source: string;
  answers: string[]; code: string; elapsed: number; cached: boolean;
};

interface ForeignVpnWarning {
  hasConflict: boolean;
  summary: string;
  activeAdapters: string[];
  activeProcesses: string[];
}

interface AdapterCandidate {
  name: string;
  description: string;
  type: 'Wi-Fi' | 'Ethernet' | 'Other' | string;
  isUp: boolean;
  hasDefaultGateway: boolean;
  hasInternetAccess: boolean;
  ipAddress?: string | null;
}

interface TunnelRuntimeStatus {
  tunnelId: string;
  effectiveTarget: string;
  pingMs?: number | null;
  isDirect?: boolean;
  isBlockedKillSwitch: boolean;
  warning?: string | null;
  activeConnectionsCount: number;
}

export interface RadarItem {
  key: string;
  processName: string;
  processPath: string;
  iconBase64?: string | null;
  host: string;
  destinationIp: string;
  network?: string;
  destinationPort?: string;
  dnsMode?: string;
  currentChain: string;
  matchedRule: string;
  matchedTunnelId: string;
  uploadBytes: number;
  downloadBytes: number;
  downloadSpeedBps: number;
  connectionCount: number;
}

export interface AppSpeedLimit {
  process: string;
  download: number;
  upload: number;
}

export interface RunningAppInfo {
  processName: string;
  displayTitle: string;
  executablePath?: string | null;
  iconBase64?: string | null;
}

type AppUpdateStatus =
  | 'idle'
  | 'checking'
  | 'up_to_date'
  | 'available'
  | 'downloading'
  | 'ready'
  | 'verifying'
  | 'installing'
  | 'error';

interface AppUpdateInfo {
  currentVersion: string;
  latestVersion?: string | null;
  updateAvailable: boolean;
  installAtBoot?: boolean;
  bootInstallAttempted?: boolean;
  status: AppUpdateStatus | string;
  downloadProgress?: number | null;
  downloadedBytes: number;
  totalBytes: number;
  assetName?: string | null;
  assetKind?: 'installer' | 'portable' | string | null;
  downloadUrl?: string | null;
  expectedSha256?: string | null;
  verifiedKeyId?: string | null;
  manifestExpiresAt?: string | null;
  releaseUrl?: string | null;
  releaseNotes?: string | null;
  publishedAt?: string | null;
  checkedAt?: string | null;
  checkUnavailable?: boolean;
  error?: string | null;
}

type GeminiCalibrationState = 'idle' | 'calibrating' | 'ready' | 'error';

export interface GoogleRouteStatus {
  state: string;
  activeNode?: string | null;
  standby?: string | null;
  checked: number;
  total: number;
  checkedAt?: string | null;
}

interface GeminiCalibrationStatus {
  webCheck?: GoogleRouteStatus | null;
  codeCheck?: GoogleRouteStatus | null;
  enabled: boolean;
  status: GeminiCalibrationState | string;
  activeNode?: string | null;
  activeNodePingMs?: number | null;
  reserveCount: number;
  reserveNodes: string[];
  probedCount: number;
  totalCandidates: number;
  lastCheckedAt?: string | null;
  lastSwitchedAt?: string | null;
  lastError?: string | null;
}

export interface AppStateSnapshot {
  sequence?: number;
  firstRun?: boolean;
  recentIssue?: { kind: string; observedAt: string; active: boolean } | null;
  initialSetupPending?: boolean;
  recoverableProfiles?: number;
  customDataFolder?: boolean;
  language?: string;
  coreRunning: boolean;
  waitingForNetwork?: boolean;
  starting?: boolean;
  connectedSinceUtc?: string | null;
  connectionMode?: ConnectionMode | string;
  activeConnectionMode?: ConnectionMode | string | null;
  systemProxyActive?: boolean;
  systemProxyPort?: number | null;
  suggestSystemProxyFallback?: boolean;
  isElevated: boolean;
  serviceModeAvailable?: boolean;
  isSelfTestMode: boolean;
  isPreviewMode?: boolean;
  mainVpnEnabled: boolean;
  mainSelectionMode: 'CountryAuto' | 'PinnedServer' | string;
  mainCountryCode: string;
  mainPinnedServer?: string | null;
  mainRecovery?: RecoveryPolicy;
  routeHealth?: RouteHealth[];
  simpleMode?: boolean;
  expiryReminders?: boolean;
  gameServer?: string | null;
  gameRegion?: string | null;
  gamePriority?: AppSpeedLimit | null;
  gamePriorityActive?: boolean;
  zapret?: {
    state: string; preference: number; running: number; conflicts: number; installed: boolean; available: boolean;
    pendingAction?: 'disable' | 'remove' | null;
    videoReachable?: boolean | null; voiceReachable?: boolean | null; revision: number; canRollback: boolean;
  };
  mainConfirmed?: boolean;
  mainBlocked?: boolean;
  mainAccessWithdrawn?: boolean;
  mainDirect?: boolean;
  specialRoutes?: Record<string, string>;
  activeMainNode?: string | null;
  hotspotLteMode: boolean;
  preferredHotspotInterface?: string | null;
  networkAdapters: AdapterCandidate[];
  autostartEnabled: boolean;
  autostartStatus?: 'off' | 'current' | 'otherTask' | 'otherRun' | 'unavailable' | 'conflict';
  autostartPreviousPath?: string | null;
  autostartCurrentPath?: string | null;
  autostartPreviousVersion?: string | null;
  canMoveAutostart?: boolean;
  startMinimizedToTray: boolean;
  chromeCompatibilityEnabled: boolean;
  providerRulesEnabled: boolean;
  ruDirect: SmartRuleStatus;
  adBlock: SmartRuleStatus;
  speedLimits: AppSpeedLimit[];
  dnsPreset?: string;
  customDnsServers?: string[];
  regionalDnsPreset?: string;
  dnsFakeIpEnabled?: boolean;
  ipv6Enabled?: boolean;
  allowLanEnabled?: boolean;
  hideDeviceHwid?: boolean;
  tlsFragmentEnabled?: boolean;
  tlsFragmentPreset?: string;
  tlsFragmentLength?: string;
  tlsFragmentInterval?: string;
  echEnabled?: boolean;
  echQueryServerName?: string;
  echConfig?: string;
  smuxEnabled?: boolean;
  smuxProtocol?: string;
  smuxMaxConnections?: number;
  smuxPadding?: boolean;
  smuxOnlyTcp?: boolean;
  mixedPort?: number;
  guardEnabled: boolean;
  guardState: 'off' | 'checking' | 'locked' | 'connected' | 'error';
  autoPingEnabled: boolean;
  lastAutoPingAt?: string | null;
  lastAutoPingCount?: number;
  autoUpdateSubscriptionEnabled?: boolean;
  autoUpdateSubscriptionIntervalHours?: number;
  faceitMoscowWhitelistEnabled?: boolean;
  faceitMoscowServer?: string | null;
  faceitFarServer?: string | null;
  hasMoscowServers: boolean;
  faceitWebBlocked: boolean;
  faceitHasAutoFarUdpNodes?: boolean;
  subscription: SubscriptionMeta;
  subscriptions?: SubscriptionView[];
  countries: CountrySummary[];
  userChains?: UserChain[];
  servers: ServerNodeDto[];
  favoriteServers?: string[];
  geminiConflicts?: string[];
  canUndoRoute?: boolean;
  tunnelPriority?: string[];
  tunnels: TunnelRule[];
  tunnelStatuses: Record<string, TunnelRuntimeStatus>;
  foreignVpn: ForeignVpnWarning;
  configWarnings: string[];
  totalUploadBytes: number;
  totalDownloadBytes: number;
  uploadSpeedBps: number;
  downloadSpeedBps: number;
  appUpdate?: AppUpdateInfo;
  appMaintenance?: 'manual' | 'check' | 'prepare' | 'boot';
  offerAppMaintenance?: boolean;
  appMaintenancePaused?: 'cost' | 'game' | 'vpn' | null;
  subscriptionRequestsPaused?: boolean;
  geminiCalibration?: GeminiCalibrationStatus;
  cloudBackup?: CloudBackupStatus;
  lastError?: string | null;
  lastToast?: string | null;
}

export interface ToastMessage {
  kind: 'info' | 'success' | 'warning' | 'error';
  message: string;
}

export type Telemetry = Pick<
  AppStateSnapshot,
  | 'sequence'
  | 'systemProxyActive'
  | 'activeMainNode'
  | 'mainConfirmed'
  | 'mainBlocked'
  | 'mainDirect'
  | 'specialRoutes'
  | 'tunnelStatuses'
  | 'totalUploadBytes'
  | 'totalDownloadBytes'
  | 'uploadSpeedBps'
  | 'downloadSpeedBps'
> & { sampledAt: number | null };
export type PingProgress = {
  runId: string;
  sequence: number;
  phase: 'preparing' | 'running' | 'cancelling' | 'cancelled' | 'finished' | 'failed';
  active: string[];
  total: number;
  done: number;
  answered: number;
  reason?: string;
  targets?: string[];
  results: { name: string; pingMs: number | null }[];
};
