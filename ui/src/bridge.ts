import type { ProviderRuleRow } from './types';
import { translate, type Language } from './i18n';
import type { GameRequest, GameResult } from './game';
import type {
  AntiDpiSettingsPayload,
  VpsResult,
  RecoveryPolicy,
  BridgeError,
  SmartRuleKey, SmartRuleReview,
  AppSpeedLimit,
  AppStateSnapshot,
  CloudBackupSaveRequest,
  CloudBackupTestResult,
  ConnectionMode,
  NavTabId,
  NodeCompatibilityReport,
  ProtocolRegistrationStatus,
  SubscriptionChange, ImportPreview, BackupSummary, TrafficReport, DnsQuery,
  PingProgress,
  Telemetry,
  RadarItem,
  RunningAppInfo,
  ToastMessage,
  TunnelRouteMode,
  TunnelRule,
} from './types';

interface IpcResponse<T = unknown> {
  type: 'response';
  id: string;
  ok: boolean;
  data?: T;
  error?: string;
  code?: string;
  details?: unknown;
}

export interface TunnelDraftState {
  mode: 'create' | 'edit';
  initialRule: TunnelRule | null;
  name: string;
  icon: string;
  enabled: boolean;
  alwaysOn: boolean;
  killSwitch: boolean;
  recovery?: RecoveryPolicy;
  routeMode: TunnelRouteMode;
  targetKey: string;
  processes: string[];
  domains: string[];
  exactDomains?: boolean;
  byPath?: boolean;
  targetTab: 'apps' | 'domains';
  manualExe: string;
  domainInput: string;
  serverSearch: string;
  appSearch: string;
}

export interface UiSessionState {
  activeTab: NavTabId;
  monitorTab: 'connections' | 'statistics' | 'dns';
  settingsCategory: number;
  dashboardSearch: string;
  dashboardProvider: string;
  dashboardLimit: number;
  dashboardScrollTop: number;
  tunnelDraft: TunnelDraftState | null;
  hasActiveModalBlocker: boolean;
}

export interface Presentation {
  accent: string;
  language?: Language | string;
  systemAllowed: boolean;
  visible: boolean;
  session?: UiSessionState | null;
}

export interface SubscriptionRefreshEvent {
  phase: 'started' | 'succeeded' | 'savedServers' | 'failed' | 'idle';
  message?: string | null;
}

interface HostEvents {
  state: AppStateSnapshot;
  radar: RadarItem[];
  toast: ToastMessage;
  presentation: Presentation;
  vpsTesting: boolean;
  pingRunProgress: PingProgress;
  pingRunFinished: PingProgress;
  telemetry: Telemetry;
  deepLinkImport: ImportPreview;
  openProfiles: boolean;
  openHelp: boolean;
  subscriptionRefresh: SubscriptionRefreshEvent;
}

type IpcEvent = {
  [K in keyof HostEvents]: { type: 'event'; event: K; data: HostEvents[K] };
}[keyof HostEvents];

function subscribe<T>(listeners: Set<(data: T) => void>, listener: (data: T) => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

function notify<T>(listeners: Set<(data: T) => void>, data: T) {
  for (const listener of listeners) {
    try {
      listener(data);
    } catch {
      // A broken subscriber must not starve others or expose the IPC payload.
      window.reportError(new Error('WebView event handler failed'));
    }
  }
}

type PendingCall = {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: number;
};

declare global {
  interface Window {
    chrome?: {
      webview?: {
        postMessage: (message: string) => void;
        addEventListener: (type: 'message', listener: (ev: { data: unknown }) => void) => void;
        removeEventListener: (type: 'message', listener: (ev: { data: unknown }) => void) => void;
      };
    };
  }
}

class HostBridge {
  private pending = new Map<string, PendingCall>();
  private stateListeners = new Set<(state: AppStateSnapshot) => void>();
  private radarListeners = new Set<(items: RadarItem[]) => void>();
  private toastListeners = new Set<(toast: ToastMessage) => void>();
  private helpListeners = new Set<(open: boolean) => void>();
  private profileListeners = new Set<(open: boolean) => void>();
  private presentationListeners = new Set<(prefs: Presentation) => void>();
  private vpsTestListeners = new Set<(value: boolean) => void>();
  private pingListeners = new Set<(value: PingProgress) => void>();
  private telemetryListeners = new Set<(value: Telemetry) => void>();
  private deepLinkListeners = new Set<(value: ImportPreview) => void>();
  private subscriptionRefreshListeners = new Set<(value: SubscriptionRefreshEvent) => void>();
  onVpsTesting = (cb: () => void) => subscribe(this.vpsTestListeners, cb);
  onPing = (cb: (data: PingProgress) => void) => subscribe(this.pingListeners, cb);
  onTelemetry = (cb: (data: Telemetry) => void) => subscribe(this.telemetryListeners, cb);
  onOpenHelp = (cb: () => void) => subscribe(this.helpListeners, cb);
  onOpenProfiles = (cb: () => void) => subscribe(this.profileListeners, cb);
  onDeepLink = (cb: (data: ImportPreview) => void) => subscribe(this.deepLinkListeners, cb);
  onSubscriptionRefresh = (cb: (data: SubscriptionRefreshEvent) => void) => subscribe(this.subscriptionRefreshListeners, cb);
  onState = (cb: (data: AppStateSnapshot) => void) => subscribe(this.stateListeners, cb);
  onRadar = (cb: (data: RadarItem[]) => void) => subscribe(this.radarListeners, cb);
  onToast = (cb: (data: ToastMessage) => void) => subscribe(this.toastListeners, cb);
  onPresentation = (cb: (data: Presentation) => void) => subscribe(this.presentationListeners, cb);

  private seq = 0;

  constructor() {
    const wv = window.chrome?.webview;
    if (wv) {
      wv.addEventListener('message', this.handleMessage);
    }
  }

  public get isNativeHost(): boolean {
    return Boolean(window.chrome?.webview);
  }

  private takePending(id: string) {
    const call = this.pending.get(id);
    if (call) {
      this.pending.delete(id);
      window.clearTimeout(call.timer);
    }
    return call;
  }

  private handleMessage = (ev: { data: unknown }) => {
    let raw = ev.data;
    if (typeof raw === 'string') {
      try { raw = JSON.parse(raw); }
      catch { return; }
    }
    if (!raw || typeof raw !== 'object') return;
    const msg = raw as IpcResponse | IpcEvent;
    if (msg.type === 'response') {
      const call = this.takePending(msg.id);
      if (!call) return;
      if (msg.ok) {
        call.resolve(msg.data);
      } else {
        const err: BridgeError = new Error(msg.error || translate('bridge.unknownHostError'));
        if (msg.code) err.code = msg.code;
        if (msg.details !== undefined) err.details = msg.details;
        call.reject(err);
      }
      return;
    }
    if (msg.type !== 'event' || msg.data == null) return;
    switch (msg.event) {
      case 'vpsTesting': return notify(this.vpsTestListeners, true);
      case 'pingRunProgress':
      case 'pingRunFinished': return notify(this.pingListeners, msg.data);
      case 'telemetry': return notify(this.telemetryListeners, msg.data);
      case 'presentation': return notify(this.presentationListeners, msg.data);
      case 'state': return notify(this.stateListeners, msg.data);
      case 'radar': return notify(this.radarListeners, msg.data);
      case 'toast': return notify(this.toastListeners, msg.data);
      case 'openHelp': return notify(this.helpListeners, true);
      case 'openProfiles': return notify(this.profileListeners, true);
      case 'deepLinkImport': return notify(this.deepLinkListeners, msg.data);
      case 'subscriptionRefresh': return notify(this.subscriptionRefreshListeners, msg.data);
    }
  };

  public invoke<T>(action: string, payload?: unknown, timeoutMs = 45000): Promise<T> {
    const wv = window.chrome?.webview;
    if (!wv) {
      return Promise.reject(new Error('WebView2 host unavailable'));
    }
    const id = `req_${++this.seq}_${Date.now()}`;
    return new Promise<T>((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(translate('bridge.commandTimeout', { action })));
      }, timeoutMs);
      this.pending.set(id, { resolve: value => resolve(value as T), reject, timer });
      try {
        wv.postMessage(JSON.stringify({ id, action, payload: payload ?? {} }));
      } catch (error) {
        this.takePending(id);
        reject(error);
      }
    });
  }

  getUiPreferences = () => this.invoke<Presentation>('getUiPreferences', {}, 5000);
  syncUiSessionState = (session: Partial<UiSessionState>) =>
    this.invoke<{ ok: boolean }>('syncUiSessionState', session, 5000);
  setAccent = (accent: string) => this.invoke<Presentation>('setAccent', { accent });
  setLanguage = (language: Language) => this.invoke<AppStateSnapshot>('setLanguage', { language });
  startPingRun = (runId: string, names: string[]) =>
    this.invoke<string>('startPingRun', { runId, names });
  cancelPingRun = (runId: string) => this.invoke('cancelPingRun', { runId });
  getPingRunStatus = () => this.invoke<PingProgress | null>('getPingRunStatus');

  dismissWelcome = () => this.invoke<boolean>('dismissWelcome');
  inspectSource = (source: string) => this.invoke<ImportPreview>('inspectSource', { source });
  reviewImport = (change: SubscriptionChange) =>
    this.invoke<{ token: string; count: number; skipped: number; redirected: boolean;
      firstRoute?: 'automatic' | 'fixed' | 'metered' | 'unavailable' }>('reviewImport', change, 180000);
  acceptImport = (token: string, options?: { setup: { recovery: boolean; autoUpdate: boolean; allowMetered?: boolean } } | { autoUpdate?: boolean }) =>
    this.invoke<AppStateSnapshot>('acceptImport', { token, ...options }, 180000);
  verifyFirstConnection = (id: string) => this.invoke<boolean>('verifyFirstConnection', { id });
  previewDiagnostics = () => this.invoke<string>('previewDiagnostics');
  saveDiagnostics = () => this.invoke<boolean>('saveDiagnostics', {}, 180000);
  manageSubscription = (change: SubscriptionChange) =>
    this.invoke<AppStateSnapshot>('manageSubscription', change, 180000);
  beginCamera = () => this.invoke<boolean>('beginCamera');
  scanQr = (mode: 'file' | 'clipboard' | 'screen' | 'camera', frame?: string) =>
    this.invoke<ImportPreview | null>('scanQr', { mode, frame }, 180000);
  importConfigFile = () =>
    this.invoke<ImportPreview | null>('importConfigFile', {}, 180000);
  forgetQr = (token?: string) => this.invoke<boolean>('forgetQr', { token });
  getPendingDeepLink = () =>
    this.invoke<{ preview: ImportPreview | null; error: string | null }>('getPendingDeepLink');
  openSubscriptionUrl = (id: string, kind: 'renew' | 'support', origin: string) =>
    this.invoke<{ ok: boolean }>('openSubscriptionUrl', { id, kind, origin }, 5000);
  getProtocolRegistration = () =>
    this.invoke<ProtocolRegistrationStatus>('getProtocolRegistration');
  registerProtocolHandlers = (includeClash = true) =>
    this.invoke<ProtocolRegistrationStatus>('registerProtocolHandlers', { includeClash });
  exportBackup = () => this.invoke<boolean>('exportBackup', {}, 180000);
  canUndoBackup = () => this.invoke<boolean>('canUndoBackup');
  previewBackup = (undo: boolean) => this.invoke<BackupSummary | null>('previewBackup', { undo }, 180000);
  restoreBackup = () => this.invoke<AppStateSnapshot>('restoreBackup', {}, 60000);
  cancelRestore = () => this.invoke<boolean>('cancelRestore');
  saveCloudBackupConfig = (config: CloudBackupSaveRequest) =>
    this.invoke<AppStateSnapshot>('saveCloudBackupConfig', config, 45000);
  clearCloudBackupConfig = () =>
    this.invoke<AppStateSnapshot>('clearCloudBackupConfig', {}, 15000);
  testCloudBackup = (draft?: CloudBackupSaveRequest) =>
    this.invoke<CloudBackupTestResult>('testCloudBackup', draft ?? {}, 45000);
  uploadCloudBackup = () =>
    this.invoke<AppStateSnapshot>('uploadCloudBackup', {}, 90000);
  previewCloudBackup = () =>
    this.invoke<BackupSummary>('previewCloudBackup', {}, 90000);
  getTraffic = (year: boolean) => this.invoke<TrafficReport>('getTraffic', { year });
  clearTraffic = () => this.invoke<boolean>('clearTraffic');
  startDns = () => this.invoke<string>('startDns');
  getDns = (watch: string, after: number) => this.invoke<DnsQuery[] | null>('getDns', { watch, after });
  stopDns = (watch: string) => this.invoke<boolean>('stopDns', { watch });
  getState = () => this.invoke<AppStateSnapshot>('getState');
  startCore = (bypassForeignCheck = false) =>
    this.invoke<AppStateSnapshot>('startCore', { bypassForeignCheck });
  stopCore = () => this.invoke<AppStateSnapshot>('stopCore');
  recheckForeignVpn = () => this.invoke<AppStateSnapshot>('recheckForeignVpn');
  toggleMainVpn = (...[enabled, expectedGuard]: [true] | [false, boolean]) =>
    this.invoke<AppStateSnapshot>('toggleMainVpn', { enabled, expectedGuard });
  selectMainCountry = (countryCode: string, pinnedServer?: string | null) =>
    this.invoke<AppStateSnapshot>('selectMainCountry', {
      countryCode,
      pinnedServer: pinnedServer ?? null,
    });
  toggleHotspotLte = (enabled: boolean, interfaceName?: string | null) =>
    this.invoke<AppStateSnapshot>('toggleHotspotLte', {
      enabled,
      interfaceName: interfaceName ?? null,
    });
  createChain = (firstId: string, exitId: string) => this.invoke<AppStateSnapshot>('createChain', { firstId, exitId });
  deleteChain = (id: string) => this.invoke<AppStateSnapshot>('deleteChain', { id });
  saveTunnel = (tunnel: TunnelRule, confirmDirect = false) => this.invoke<AppStateSnapshot>('saveTunnel', { ...tunnel, confirmDirect });
  setMainRecovery = (policy: RecoveryPolicy) => this.invoke<AppStateSnapshot>('setMainRecovery', policy);
  retryRoutes = () => this.invoke<AppStateSnapshot>('retryRoutes');
  game = (action: string, options: GameRequest = {}) => this.invoke<GameResult>('game', { action, ...options });
  personalServer = (action: string, token?: string, details?: {
    address?: string; country?: string; port?: number; password?: string; fingerprint?: string;
  }) => this.invoke<VpsResult>('personalServer', { action, token, confirm: action !== 'cancel', ...details }, 210000);
  zapret = (action: string, mode = 0, catalog?: string) =>
    this.invoke<AppStateSnapshot>('zapret', { action, mode, confirmDirect: mode !== 0, catalog }, 80000);
  setExpiryReminders = (enabled: boolean) => this.invoke<AppStateSnapshot>('setExpiryReminders', { enabled });
  setSimpleMode = (settings: { enabled: boolean; express?: boolean; recovery?: RecoveryPolicy;
    autostart?: boolean; autoUpdate?: boolean; ruDirect?: boolean }) =>
    this.invoke<AppStateSnapshot>('setSimpleMode', settings);
  setTunnelFavorite = (id: string, isFavorite: boolean) =>
    this.invoke<AppStateSnapshot>('setTunnelFavorite', { id, isFavorite });
  setFavoriteServers = (serverNames: string[]) =>
    this.invoke<AppStateSnapshot>('setFavoriteServers', { serverNames });
  previewPriority = (ids: string[]) =>
    this.invoke<PriorityRow[]>('previewPriority', { ids });
  applyPriority = (ids: string[]) =>
    this.invoke<AppStateSnapshot>('applyPriority', { ids });
  reorderTunnels = (tunnelIds: string[]) =>
    this.invoke<AppStateSnapshot>('reorderTunnels', { tunnelIds });
  deleteTunnel = (id: string) => this.invoke<AppStateSnapshot>('deleteTunnel', { id });
  pingServer = (name: string) =>
    this.invoke<{ name: string; pingMs: number | null }>('pingServer', { name });
  chooseExecutable = () => this.invoke<string | null>('chooseExecutable', {}, 300000);
  getRunningApps = () => this.invoke<RunningAppInfo[]>('getRunningApps');
  getRadar = () => this.invoke<RadarItem[]>('getRadar');
  analyzeRoute = (request: RouteRequest) => this.invoke<RouteReport>('analyzeRoute', request);
  undoRoute = () => this.invoke<AppStateSnapshot>('undoRoute');
  reassignRadarItem = (params: Assignment) => this.invoke<AppStateSnapshot>('reassignRadarItem', params);
  setAutostart = (enabled: boolean, startMinimized: boolean, moveExisting?: boolean) =>
    this.invoke<AppStateSnapshot>('setAutostart', { enabled, startMinimized, moveExisting });
  setGuard = (enabled: boolean) => this.invoke<AppStateSnapshot>('setGuard', { enabled }, 120000);
  setConnectionMode = (mode: ConnectionMode, startCore = false, bypassForeignCheck = false) =>
    this.invoke<AppStateSnapshot>('setConnectionMode', { mode, startCore, bypassForeignCheck });
  setChromeCompatibility = (enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setChromeCompatibility', { enabled });

  setSpeedLimit = (rule: AppSpeedLimit) => this.invoke<AppStateSnapshot>('setSpeedLimit', rule);
  previewProviderRules = (fingerprint: string, offset: number) =>
    this.invoke<ProviderRuleRow[]>('previewProviderRules', { fingerprint, offset });
  previewRegionalList = () => this.invoke<string[]>('previewRegionalList', {});
  reviewSmartRule = (rule: SmartRuleKey) => this.invoke<SmartRuleReview>('reviewSmartRule', { rule });
  approveSmartRule = (rule: SmartRuleKey, token: string) =>
    this.invoke<AppStateSnapshot>('approveSmartRule', { rule, token });
  setSmartRule = (rule: SmartRuleKey, enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setSmartRule', { rule, enabled });

  setProviderRules = (enabled: boolean, reviewed?: string[]) =>
    this.invoke<AppStateSnapshot>('setProviderRules', { enabled, reviewed });
  setDnsSettings = (params: {
    dnsPreset?: string;
    customDnsServers?: string[];
    regionalDnsPreset?: string;
  }) => this.invoke<AppStateSnapshot>('setDnsSettings', params);
  setDnsFakeIp = (enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setDnsFakeIp', { enabled });
  setIpv6Enabled = (enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setIpv6Enabled', { enabled });
  setAllowLan = (enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setAllowLan', { enabled });
  setHideDeviceHwid = (enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setHideDeviceHwid', { enabled });
  setAntiDpiSettings = (params: AntiDpiSettingsPayload) =>
    this.invoke<AppStateSnapshot>('setAntiDpiSettings', params);
  diagnoseNodeCompatibility = (serverId: string) =>
    this.invoke<NodeCompatibilityReport>('diagnoseNodeCompatibility', { serverId }, 30000);
  autoTuneNodeCompatibility = (serverId: string) =>
    this.invoke<NodeCompatibilityReport>('autoTuneNodeCompatibility', { serverId }, 45000);
  clearNodeCompatibilityOverride = (serverId: string) =>
    this.invoke<AppStateSnapshot>('clearNodeCompatibilityOverride', { serverId }, 15000);
  setAutoPing = (enabled: boolean) => this.invoke<AppStateSnapshot>('setAutoPing', { enabled });
  setFaceitRoutingSettings = (
    enabled: boolean,
    moscowServer?: string | null,
    farServer?: string | null,
  ) =>
    this.invoke<AppStateSnapshot>('setFaceitRoutingSettings', {
      enabled,
      moscowServer: moscowServer ?? null,
      farServer: farServer ?? null,
    });
  setGeminiCalibrationSettings = (enabled: boolean) =>
    this.invoke<AppStateSnapshot>('setGeminiCalibrationSettings', { enabled });
  runGeminiCalibration = () => this.invoke<AppStateSnapshot>('runGeminiCalibration', {}, 120000);
  switchGeminiServer = () => this.invoke<AppStateSnapshot>('switchGeminiServer', {});
  scheduleUpdate = (enabled: boolean, version: string, sha256: string) =>
    this.invoke<AppStateSnapshot>('scheduleUpdate', { enabled, version, sha256 });
  setAppMaintenance = (mode: string) => this.invoke<AppStateSnapshot>('setAppMaintenance', { mode });
  resumeSubscriptionRequests = () => this.invoke<AppStateSnapshot>('resumeSubscriptionRequests', {});
  checkAppUpdate = () => this.invoke<AppStateSnapshot>('checkAppUpdate', {}, 45000);
  downloadAppUpdate = () => this.invoke<AppStateSnapshot>('downloadAppUpdate', {}, 660000);
  cancelAppUpdate = () => this.invoke<AppStateSnapshot>('cancelAppUpdate');
  installAppUpdate = (version: string, sha256: string) =>
    this.invoke<AppStateSnapshot>('installAppUpdate', { version, sha256 }, 660000);
  openReleasePage = (url: string) => this.invoke<{ ok: boolean }>('openReleasePage', { url }, 5000);
  windowAction = (action: 'minimize' | 'maximize' | 'close' | 'hideToTray' | 'drag') =>
    this.invoke<{ ok: boolean }>('windowAction', { action });
  notifyUiFailed = () => {
    if (this.isNativeHost) void this.invoke('uiFailed', {}, 5000).catch(() => {});
  };

  notifyUiReady = async (): Promise<void> => {
    if (!this.isNativeHost) return;
    try {
      await this.invoke<{ ok: boolean }>('uiReady', {}, 5000);
    } catch {
      // Safe to ignore outside WebView2 or if host does not support uiReady
    }
  };
}

export interface Assignment {
  processName: string;
  processPath?: string;
  host: string;
  targetTunnelId: string;
  routeMode?: TunnelRouteMode;
  targetKey?: string;
  newTunnelName?: string;
  profileId?: string;
  exactDomains?: boolean;
  context: RouteQuery;
  confirmDirect?: boolean;
}

export type RouteQuery = Partial<Pick<RadarItem, 'host' | 'processName' | 'processPath' |
  'destinationIp' | 'network' | 'destinationPort'>>;
export type RouteRequest = { query?: RouteQuery; tunnel?: TunnelRule; ids?: string[]; assignment?: Assignment; undo?: boolean };
type Source = 'System' | 'Faceit' | 'Gemini' | 'Tunnel' | 'Local' | 'Smart' | 'Subscription' | 'Default' | 'Game' | 'Zapret';
export interface RouteReport {
  before?: RouteReport['prediction'];
  overridden?: boolean;
  prediction?: {
    priority: number; source: Source; kind: string; value: string; tunnelId?: string;
    target: string; fallback: string; dns: string; missing?: string; reason?: 'mainOff' | 'reasonBlock' | 'reasonUnavailable' | 'udpUnsupported';
  };
  conflicts: { earlier: number; later: number; condition: string; reason: 'duplicate' | 'shadow' | 'overlap' | 'preset' | 'competing';
    source: Source; winner?: string; loser?: string }[];
  affected: { process: string; host: string; from: string; to: string }[];
  unavailable: boolean;
}

export interface PriorityRow {
  id: string;
  first?: number;
  count: number;
  target?: string;
  dns?: string;
}

export const bridge = new HostBridge();
