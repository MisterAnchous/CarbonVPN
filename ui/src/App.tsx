import { editDemoProfile } from './subscriptions';
import { serverId } from './utils/servers';
import { usePingEvents } from './ping';
import { recordTraffic, useTrafficSession } from './components/Traffic';
import { setRadarItemsStore, updateRadarItemsStore } from './radarStore';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { I18nProvider, translate } from './i18n';
import { DeepSleepBlockerContext, PresentationContext, usePresentation, usePressFeedback } from './motion';
import { usePowerFeedback } from './power';
import { bridge, type TunnelDraftState } from './bridge';
import { DashboardView } from './components/DashboardView';
import { RadarView } from './components/RadarView';
import { Statistics } from './components/Statistics';
import { DnsView } from './components/DnsView';
import { ServersSettingsView } from './components/ServersSettingsView';
import { Sidebar } from './components/Sidebar';
import { ToastStack, type ToastItem } from './components/ToastStack';
import { TopBar } from './components/TopBar';
import { GuardNotice } from './components/GuardCard';
import { FirstConnection } from './components/FirstConnection';
import { SourceDialog } from './components/SourceDialog';
import { TunnelsView } from './components/TunnelsView';
import { MOCK_APP_STATE, MOCK_RADAR_ITEMS, MOCK_RUNNING_APPS } from './mockState';
import type {
  AntiDpiSettingsPayload,
  AppStateSnapshot,
  ConnectionMode,
  ImportPreview,
  SubscriptionChange,
  NavTabId,
  RunningAppInfo,
  Telemetry,
  ToastMessage,
  TunnelRouteMode,
  TunnelRule,
} from './types';

function sameRoutingTelemetry(prev: AppStateSnapshot, packet: Partial<Telemetry>): boolean {
  if (packet.activeMainNode !== undefined && packet.activeMainNode !== prev.activeMainNode) return false;
  if (packet.mainBlocked !== undefined && packet.mainBlocked !== prev.mainBlocked) return false;
  if (packet.mainConfirmed !== undefined && packet.mainConfirmed !== prev.mainConfirmed) return false;
  if (packet.mainDirect !== undefined && packet.mainDirect !== prev.mainDirect) return false;
  if (
    packet.specialRoutes !== undefined &&
    JSON.stringify(packet.specialRoutes) !== JSON.stringify(prev.specialRoutes)
  ) {
    return false;
  }
  if (
    packet.tunnelStatuses !== undefined &&
    JSON.stringify(packet.tunnelStatuses) !== JSON.stringify(prev.tunnelStatuses)
  ) {
    return false;
  }
  return true;
}

export const App: React.FC = () => {
  const isNative = bridge.isNativeHost;
  const mainRef = useRef<HTMLElement>(null);
  const dashboardView = useRef<{ search: string; limit: number; provider?: string }>({ search: '', limit: 80, provider: '' });
  const scroll = useRef(0);
  const [category, setCategory] = useState(0);
  const [monitor, setMonitor] = useState<'connections' | 'statistics' | 'dns'>('connections');
  const [tunnelDraft, setTunnelDraft] = useState<TunnelDraftState | null>(null);
  const [modalBlockerCount, setModalBlockerCount] = useState(0);
  const adjustModalBlocker = useCallback((delta: number) => {
    setModalBlockerCount((prev) => Math.max(0, prev + delta));
  }, []);
  const sessionRestoredRef = useRef(!isNative);
  const [sessionReady, setSessionReady] = useState(!isNative);
  const [powerMessage, setPowerMessage] = useState('');
  const [loaded, setLoaded] = useState(!isNative);
  const uiReadySentRef = useRef(false);
  const radarInitializedRef = useRef(false);
  if (!radarInitializedRef.current) {
    radarInitializedRef.current = true;
    setRadarItemsStore(isNative ? [] : MOCK_RADAR_ITEMS);
  }

  const [state, setState] = useState<AppStateSnapshot>(MOCK_APP_STATE);
  const stateRef = useRef(state);
  stateRef.current = state;
  const [activeTab, setActiveTab] = useState<NavTabId>('dashboard');
  const activeTabRef = useRef(activeTab);
  activeTabRef.current = activeTab;
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastTimersRef = useRef<Map<string, number>>(new Map());
  const pageRef = useRef<HTMLDivElement>(null);
  const [direction, setDirection] = useState(1);
  const [refreshDone, setRefreshDone] = useState(0);
  const [powerError, setPowerError] = useState(0);
  const [isBusyCore, setIsBusyCore] = useState(false);
  const coreOpInFlightRef = useRef(false);
  const [welcome, setWelcome] = useState<'source' | 'connect' | null>(null);
  const [profileBusy, setProfileBusy] = useState<string | null>(null);
  const profileBusyRef = useRef(profileBusy);
  profileBusyRef.current = profileBusy;
  const [lastRefresh, setLastRefresh] = useState<string>();
  const [pendingDeepLink, setPendingDeepLink] = useState<ImportPreview | null>(null);
  const [isInitialLoading, setIsInitialLoading] = useState(isNative);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((timerId) => window.clearTimeout(timerId));
      timers.clear();
    };
  }, []);

  const pushToast = useCallback((toast: ToastMessage) => {
    const message = toast?.message?.trim();
    if (!message) return;
    const kind =
      toast.kind === 'error' || toast.kind === 'warning' || toast.kind === 'success' || toast.kind === 'info'
        ? toast.kind
        : 'info';
    const id = `toast_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => {
      const removed = prev.filter((t) => t.message === message);
      for (const item of removed) {
        const existingTimer = toastTimersRef.current.get(item.id);
        if (existingTimer !== undefined) {
          window.clearTimeout(existingTimer);
          toastTimersRef.current.delete(item.id);
        }
      }
      const next = [...prev.filter((t) => t.message !== message), { kind, message, id }];
      while (next.length > 3) {
        const evicted = next.shift();
        if (evicted) {
          const evictedTimer = toastTimersRef.current.get(evicted.id);
          if (evictedTimer !== undefined) {
            window.clearTimeout(evictedTimer);
            toastTimersRef.current.delete(evicted.id);
          }
        }
      }
      return next;
    });
    const durationMs = kind === 'error' ? 5000 : kind === 'warning' ? 4500 : 3500;
    const timerId = window.setTimeout(() => {
      toastTimersRef.current.delete(id);
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, durationMs);
    toastTimersRef.current.set(id, timerId);
  }, []);

  React.useLayoutEffect(() => {
    const page = pageRef.current;
    if (!page) return;
    page.dataset.enter = 'true';
    const timer = window.setTimeout(() => delete page.dataset.enter, 270);
    return () => window.clearTimeout(timer);
  }, [activeTab]);

  const showError = useCallback((message: string) => pushToast({ kind: 'error', message }), [pushToast]);
  const presentation = usePresentation(showError, setState);
  useEffect(() => {
    presentation.syncLanguage(state.language);
  }, [state.language, presentation.syncLanguage]);
  const t = (key: Parameters<typeof translate>[0], params?: Parameters<typeof translate>[1]) =>
    translate(key, params, presentation.language);
  usePingEvents(state.servers, state.subscription.updatedAt);
  useTrafficSession(loaded && state.coreRunning);
  usePressFeedback(presentation.enabled);
  const navigate = useCallback((tab: NavTabId) => {
    const current = activeTabRef.current;
    if (tab === current) return;
    if (current === 'dashboard') scroll.current = mainRef.current?.scrollTop ?? 0;
    const order = ['dashboard', 'tunnels', 'radar', 'settings'];
    setDirection(order.indexOf(tab) > order.indexOf(current) ? 1 : -1);
    setActiveTab(tab);
  }, []);
  React.useLayoutEffect(() => {
    mainRef.current?.scrollTo(0, activeTab === 'dashboard' ? scroll.current : 0);
  }, [activeTab]);
  useEffect(
    () =>
      bridge.onTelemetry((packet) => {
        if (!stateRef.current.coreRunning) return;
        recordTraffic(packet);
        setState((prev) => {
          if (!prev.coreRunning || sameRoutingTelemetry(prev, packet)) return prev;
          return {
            ...prev,
            ...(packet.activeMainNode !== undefined ? { activeMainNode: packet.activeMainNode } : {}),
            ...(packet.mainBlocked !== undefined ? { mainBlocked: packet.mainBlocked } : {}),
            ...(packet.mainConfirmed !== undefined ? { mainConfirmed: packet.mainConfirmed } : {}),
            ...(packet.mainDirect !== undefined ? { mainDirect: packet.mainDirect } : {}),
            ...(packet.specialRoutes !== undefined ? { specialRoutes: packet.specialRoutes } : {}),
            ...(packet.tunnelStatuses !== undefined ? { tunnelStatuses: packet.tunnelStatuses } : {}),
          };
        });
      }),
    [],
  );

  usePowerFeedback(state, presentation.enabled && !isInitialLoading, powerError);

  const dismissToast = useCallback((id: string) => {
    const timerId = toastTimersRef.current.get(id);
    if (timerId !== undefined) {
      window.clearTimeout(timerId);
      toastTimersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  useEffect(() => {
    if (!isNative) return;

    let active = true;
    const unsubState = bridge.onState((snapshot) => {
      if (active) {
        setState(snapshot);
        setLoaded(true);
      }
    });
    const unsubRadar = bridge.onRadar((items) => {
      if (active) setRadarItemsStore(items);
    });
    const unsubToast = bridge.onToast((toast) => {
      if (active) pushToast(toast);
    });
    const unsubDeepLink = bridge.onDeepLink((preview) => {
      if (active && preview) {
        setPendingDeepLink(preview);
      }
    });

    bridge
      .getState()
      .then((snapshot) => {
        if (active) {
          setState(snapshot);
          if (snapshot.firstRun) setWelcome('source');
          if (snapshot.appUpdate && snapshot.appUpdate.status !== 'idle' && !presentation.initialSession?.tunnelDraft) {
            setCategory(4);
            setActiveTab('settings');
          }
          setLoaded(true);
        }
      })
      .catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : translate('app.loadStateFailed');
        pushToast({ kind: 'error', message: msg });
      })
      .finally(() => {
        if (active) setIsInitialLoading(false);
      });

    bridge
      .getPendingDeepLink()
      .then((pending) => {
        if (!active || !pending) return;
        if (pending.preview) {
          setPendingDeepLink(pending.preview);
        } else if (pending.error) {
          pushToast({ kind: 'error', message: pending.error });
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unsubState();
      unsubRadar();
      unsubToast();
      unsubDeepLink();
    };
  }, [isNative, pushToast]);

  // Restore in-memory UI session (tab, scroll, unfinished tunnel editor draft) after deep sleep.
  useEffect(() => {
    if (!isNative || !presentation.ready || sessionRestoredRef.current) return;
    sessionRestoredRef.current = true;
    const saved = presentation.initialSession;
    if (saved) {
      if (saved.activeTab) setActiveTab(saved.activeTab);
      if (saved.monitorTab) setMonitor(saved.monitorTab);
      if (typeof saved.settingsCategory === 'number') {
        setCategory(Math.max(0, Math.min(5, saved.settingsCategory)));
      }
      dashboardView.current = {
        search: saved.dashboardSearch ?? '',
        provider: saved.dashboardProvider ?? '',
        limit: typeof saved.dashboardLimit === 'number' && saved.dashboardLimit >= 20 ? saved.dashboardLimit : 80,
      };
      if (typeof saved.dashboardScrollTop === 'number' && saved.dashboardScrollTop >= 0) {
        scroll.current = saved.dashboardScrollTop;
      }
      if (saved.tunnelDraft) {
        setTunnelDraft(saved.tunnelDraft);
      }
    }
    setSessionReady(true);
  }, [isNative, presentation.ready, presentation.initialSession]);

  const hasActiveModalBlocker = modalBlockerCount > 0 || pendingDeepLink !== null;
  const tunnelDraftSyncTimerRef = useRef<number | null>(null);
  const lastSessionSyncJsonRef = useRef('');

  const pushUiSessionState = useCallback(() => {
    if (!isNative || !presentation.supportsSessionSync || !sessionReady) return;
    const scrollTop =
      activeTabRef.current === 'dashboard'
        ? (mainRef.current?.scrollTop ?? scroll.current)
        : scroll.current;
    const payload = {
      activeTab: activeTabRef.current,
      monitorTab: monitor,
      settingsCategory: category,
      dashboardSearch: dashboardView.current.search ?? '',
      dashboardProvider: dashboardView.current.provider ?? '',
      dashboardLimit: dashboardView.current.limit ?? 80,
      dashboardScrollTop: scrollTop,
      tunnelDraft,
      hasActiveModalBlocker,
    };
    const serialized = JSON.stringify(payload);
    if (serialized === lastSessionSyncJsonRef.current) return;
    lastSessionSyncJsonRef.current = serialized;
    void bridge.syncUiSessionState(payload).catch(() => {});
  }, [isNative, presentation.supportsSessionSync, sessionReady, monitor, category, tunnelDraft, hasActiveModalBlocker]);

  useEffect(() => {
    if (!isNative || !presentation.supportsSessionSync || !sessionReady) return;
    pushUiSessionState();
  }, [isNative, presentation.supportsSessionSync, sessionReady, activeTab, monitor, category, hasActiveModalBlocker, presentation.visible, pushUiSessionState]);

  useEffect(() => {
    if (!isNative || !presentation.supportsSessionSync || !sessionReady) return;
    if (tunnelDraftSyncTimerRef.current !== null) {
      window.clearTimeout(tunnelDraftSyncTimerRef.current);
    }
    tunnelDraftSyncTimerRef.current = window.setTimeout(() => {
      tunnelDraftSyncTimerRef.current = null;
      pushUiSessionState();
    }, 120);
    return () => {
      if (tunnelDraftSyncTimerRef.current !== null) {
        window.clearTimeout(tunnelDraftSyncTimerRef.current);
        tunnelDraftSyncTimerRef.current = null;
      }
    };
  }, [isNative, presentation.supportsSessionSync, sessionReady, tunnelDraft, pushUiSessionState]);

  // Keep the native splash until the first painted frame uses the saved accent and restored session.
  useEffect(() => {
    if (!isNative || isInitialLoading || !presentation.ready || !sessionReady || uiReadySentRef.current) return;
    uiReadySentRef.current = true;
    requestAnimationFrame(() => requestAnimationFrame(() => void bridge.notifyUiReady()));
  }, [isNative, isInitialLoading, presentation.ready, sessionReady]);

  const runAction = useCallback(
    async (fn: () => Promise<AppStateSnapshot>): Promise<boolean> => {
      try {
        const next = await fn();
        setState(next);
        return true;
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : translate('app.commandFailed');
        pushToast({ kind: 'error', message: msg });
        return false;
      }
    },
    [pushToast],
  );

  const runPower = useCallback(async (command: () => Promise<AppStateSnapshot>): Promise<AppStateSnapshot | null> => {
    setPowerMessage('');
    try {
      const next = await command();
      setState(next);
      if (next.lastError) {
        setPowerError((n) => n + 1);
        return null;
      }
      return next;
    } catch (error) {
      setPowerMessage(error instanceof Error ? error.message : translate('app.toggleVpnFailed'));
      setPowerError((n) => n + 1);
      return null;
    }
  }, []);

  const handleStartCore = useCallback(async (bypassForeignCheck = false) => {
    if (coreOpInFlightRef.current) return;
    coreOpInFlightRef.current = true;
    setIsBusyCore(true);
    try {
      if (isNative) {
        const current = stateRef.current;
        if (current.guardEnabled && !current.mainVpnEnabled && !(await runPower(() => bridge.toggleMainVpn(true)))) return;
        await runPower(() => bridge.startCore(bypassForeignCheck));
      } else {
        setState((prev) => ({
          ...prev,
          coreRunning: true,
          mainVpnEnabled: prev.guardEnabled || prev.mainVpnEnabled,
          guardState: prev.guardEnabled ? 'connected' : 'off',
          connectedSinceUtc: prev.mainVpnEnabled
            ? (prev.connectedSinceUtc ?? new Date().toISOString())
            : null,
          foreignVpn: bypassForeignCheck ? { ...prev.foreignVpn, hasConflict: false } : prev.foreignVpn,
        }));
        pushToast({ kind: 'success', message: translate('app.demo.coreStarted') });
      }
    } finally {
      coreOpInFlightRef.current = false;
      setIsBusyCore(false);
    }
  }, [isNative, pushToast, runPower]);

  const handleStopCore = useCallback(async () => {
    if (coreOpInFlightRef.current) return;
    coreOpInFlightRef.current = true;
    setIsBusyCore(true);
    try {
      if (isNative) {
        await runPower(() => bridge.stopCore());
      } else {
        setState((prev) => ({
          ...prev,
          coreRunning: false,
          guardState: prev.guardEnabled ? 'locked' : 'off',
          connectedSinceUtc: null,
        }));
        pushToast({ kind: 'info', message: translate('app.demo.coreStopped') });
      }
    } finally {
      coreOpInFlightRef.current = false;
      setIsBusyCore(false);
    }
  }, [isNative, pushToast, runPower]);

  const handleRecheckForeignVpn = useCallback(async () => {
    if (isNative) {
      await runAction(() => bridge.recheckForeignVpn());
    } else {
      setState((prev) => ({
        ...prev,
        foreignVpn: {
          hasConflict: false,
          summary: '',
          activeAdapters: [],
          activeProcesses: [],
        },
      }));
      pushToast({ kind: 'info', message: translate('app.demo.envRechecked') });
    }
  }, [isNative, pushToast, runAction]);

  const handleToggleMainVpn = useCallback(async (enabled: boolean) => {
    if (isNative) {
      if (coreOpInFlightRef.current) return;
      coreOpInFlightRef.current = true;
      setIsBusyCore(true);
      try {
        await runPower(() => bridge.toggleMainVpn(enabled));
      } finally {
        coreOpInFlightRef.current = false;
        setIsBusyCore(false);
      }
    } else {
      const guardEnabled = stateRef.current.guardEnabled;
      setState((prev) => ({
        ...prev,
        mainVpnEnabled: enabled,
        guardState: prev.guardEnabled ? (enabled ? 'connected' : 'locked') : 'off',
        connectedSinceUtc:
          prev.coreRunning && enabled ? (prev.connectedSinceUtc ?? new Date().toISOString()) : null,
      }));
      pushToast({
        kind: enabled ? 'success' : 'info',
        message: enabled
          ? translate('app.demo.mainVpnOn')
          : guardEnabled
            ? translate('app.demo.mainVpnOffGuard')
            : translate('app.demo.mainVpnOffDirect'),
      });
    }
  }, [isNative, pushToast, runPower]);

  const handleSelectAndConnectServer = useCallback(async (countryCode: string, serverName: string) => {
    const normalizedCode = countryCode.toUpperCase();
    if (isNative) {
      if (coreOpInFlightRef.current) return;
      coreOpInFlightRef.current = true;
      setIsBusyCore(true);
      try {
        const next = await runPower(() => bridge.selectMainCountry(normalizedCode, serverName));
        if (next && !next.coreRunning) {
          if (next.guardEnabled && !next.mainVpnEnabled) {
            const toggled = await runPower(() => bridge.toggleMainVpn(true));
            if (!toggled) return;
          }
          await runPower(() => bridge.startCore(false));
        }
      } finally {
        coreOpInFlightRef.current = false;
        setIsBusyCore(false);
      }
    } else {
      setState((prev) => ({
        ...prev,
        coreRunning: true,
        mainVpnEnabled: true,
        mainCountryCode: normalizedCode,
        mainSelectionMode: 'PinnedServer',
        guardState: prev.guardEnabled ? 'connected' : 'off',
        mainPinnedServer: serverName,
        activeMainNode: serverName,
        connectedSinceUtc:
          prev.coreRunning && prev.mainVpnEnabled && prev.connectedSinceUtc
            ? prev.connectedSinceUtc
            : new Date().toISOString(),
      }));
      pushToast({
        kind: 'success',
        message: translate('app.demo.connectingNode', { server: serverName }),
      });
    }
  }, [isNative, pushToast, runPower]);

  const handleToggleHotspotLte = useCallback(async (enabled: boolean, interfaceName?: string | null) => {
    if (isNative) {
      await runAction(() => bridge.toggleHotspotLte(enabled, interfaceName));
    } else {
      setState((prev) => ({
        ...prev,
        hotspotLteMode: enabled,
        preferredHotspotInterface:
          interfaceName !== undefined ? interfaceName : prev.preferredHotspotInterface,
      }));
      pushToast({
        kind: enabled ? 'warning' : 'info',
        message: enabled ? translate('app.demo.lteOn') : translate('app.demo.lteOff'),
      });
    }
  }, [isNative, pushToast, runAction]);

  const editSubscription = useCallback(async (change: SubscriptionChange) => {
    if (profileBusyRef.current) throw new Error(translate('app.waitRefreshFinish'));
    const token = change.id ?? '*';
    profileBusyRef.current = token;
    setProfileBusy(token);
    try {
      const result = isNative
        ? await bridge.manageSubscription(change)
        : editDemoProfile(stateRef.current, change);
      setState(result);
      if (change.action === 'refresh') {
        const failed = result.subscriptions?.filter(p =>
          (change.id ? p.id === change.id : p.enabled) && p.meta.lastError);
        if (failed?.length) throw new Error(failed.map(p => p.title + ' — ' + p.meta.lastError).join(' · '));
        setLastRefresh(change.id ?? '*');
        setRefreshDone(n => n + 1);
      }
    } finally {
      profileBusyRef.current = null;
      setProfileBusy(null);
    }
  }, [isNative]);

  const handleRefreshSubscription = useCallback(async () => {
    try { await editSubscription({ action: 'refresh' }); }
    catch (err) { showError(err instanceof Error ? err.message : translate('app.refreshSubsFailed')); }
  }, [editSubscription, showError]);

  const handleSetSubscriptionUrl = useCallback(async (source: string) => {
    try { await editSubscription({ action: 'add', source }); return true; }
    catch (err) { showError(err instanceof Error ? err.message : translate('app.loadSubFailed')); return false; }
  }, [editSubscription, showError]);

  const handlePingServer = useCallback(async (name: string) => {
    if (isNative) {
      try {
        const res = await bridge.pingServer(name);
        setState((prev) => ({
          ...prev,
          servers: prev.servers.map((s) => (serverId(s) === res.name ? { ...s, pingMs: res.pingMs } : s)),
        }));
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : translate('app.pingError');
        pushToast({ kind: 'error', message: msg });
      }
    } else {
      const mockPing = 25 + Math.floor(Math.random() * 65);
      setState((prev) => ({
        ...prev,
        servers: prev.servers.map((s) => (serverId(s) === name ? { ...s, pingMs: mockPing } : s)),
      }));
    }
  }, [isNative, pushToast]);

  const handleSaveTunnel = useCallback(async (rule: TunnelRule) => {
    if (isNative) {
      return runAction(() => bridge.saveTunnel(rule));
    } else {
      setState((prev) => {
        const exists = prev.tunnels.some((t) => t.id === rule.id);
        const nextTunnels = exists
          ? prev.tunnels.map((t) => (t.id === rule.id ? rule : t))
          : [...prev.tunnels, rule];
        return {
          ...prev,
          tunnels: nextTunnels,
          tunnelStatuses: {
            ...prev.tunnelStatuses,
            [rule.id]: prev.tunnelStatuses[rule.id] ?? {
              tunnelId: rule.id,
              effectiveTarget:
                rule.targetKey ||
                (rule.routeMode === 'MoscowAuto' ? translate('tunnelModal.moscowAutoShort') : rule.routeMode),
              pingMs: rule.routeMode === 'Direct' ? null : 46,
              isBlockedKillSwitch: false,
              warning: null,
              activeConnectionsCount: 0,
            },
          },
        };
      });
      pushToast({ kind: 'success', message: translate('app.demo.tunnelSaved', { name: rule.name }) });
    }
    return true;
  }, [isNative, pushToast, runAction]);

  const handleDeleteTunnel = useCallback(async (id: string) => {
    if (isNative) {
      await runAction(() => bridge.deleteTunnel(id));
    } else {
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.filter((t) => t.id !== id),
      }));
      pushToast({ kind: 'info', message: translate('app.demo.tunnelDeleted') });
    }
  }, [isNative, pushToast, runAction]);

  const handleToggleTunnelFavorite = useCallback(async (rule: TunnelRule) => {
    const nextFavorite = !rule.isFavorite;
    if (isNative) {
      await runAction(() => bridge.setTunnelFavorite(rule.id, nextFavorite));
    } else {
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) => (t.id === rule.id ? { ...t, isFavorite: nextFavorite } : t)),
      }));
    }
  }, [isNative, runAction]);

  const handleSetFavoriteServers = useCallback(async (serverNames: string[]) => {
    setState((prev) => ({
      ...prev,
      favoriteServers: serverNames,
    }));
    if (isNative) {
      await runAction(() => bridge.setFavoriteServers(serverNames));
    }
  }, [isNative, runAction]);

  const handleReorderTunnels = useCallback(async (tunnelIds: string[]) => {
    if (isNative) {
      await runAction(() => bridge.reorderTunnels(tunnelIds));
      return;
    }
    setState((prev) => {
      const byId = new Map(prev.tunnels.map((t) => [t.id, t]));
      const next: TunnelRule[] = [];
      const seen = new Set<string>();
      for (const id of tunnelIds) {
        const rule = byId.get(id);
        if (rule && !seen.has(id)) {
          next.push(rule);
          seen.add(id);
        }
      }
      for (const rule of prev.tunnels) {
        if (!seen.has(rule.id)) {
          next.push(rule);
        }
      }
      return { ...prev, tunnels: next };
    });
  }, [isNative, runAction]);

  const handleToggleTunnelHidden = useCallback(async (rule: TunnelRule) => {
    const nextHidden = !rule.isHidden;
    if (isNative) {
      await runAction(() => bridge.setTunnelHidden(rule.id, nextHidden));
    } else {
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) =>
          t.id === rule.id ? { ...t, isHidden: nextHidden, enabled: nextHidden ? false : t.enabled } : t,
        ),
      }));
      pushToast({
        kind: nextHidden ? 'info' : 'success',
        message: nextHidden
          ? translate('app.demo.tunnelHidden', { name: rule.name })
          : translate('app.demo.tunnelRestored', { name: rule.name }),
      });
    }
  }, [isNative, pushToast, runAction]);

  const handleLoadRunningApps = useCallback(async (): Promise<RunningAppInfo[]> => {
    if (isNative) {
      try {
        return await bridge.getRunningApps();
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : translate('app.loadRunningAppsFailed');
        pushToast({ kind: 'error', message: msg });
        return [];
      }
    }
    return MOCK_RUNNING_APPS;
  }, [isNative, pushToast]);

  const handleRefreshRadar = useCallback(async () => {
    if (isNative) {
      try {
        const list = await bridge.getRadar();
        setRadarItemsStore(list);
      } catch {
        // Silent during background poll to avoid toast spam
      }
    }
  }, [isNative]);

  const handleReassignRadarItem = useCallback(async (params: {
    processName: string;
    host: string;
    targetTunnelId: string;
    routeMode?: TunnelRouteMode;
    targetKey?: string;
    newTunnelName?: string;
  }) => {
    if (isNative) {
      return runAction(() => bridge.reassignRadarItem(params));
    } else {
      if (params.targetTunnelId === '__new__') {
        const id = `custom_${Date.now().toString(36)}`;
        const newRule: TunnelRule = {
          id,
          name: params.newTunnelName || params.processName || params.host,
          icon: 'globe',
          enabled: true,
          alwaysOn: true,
          killSwitch: false,
          routeMode: params.routeMode ?? 'MoscowAuto',
          targetKey: params.targetKey ?? '',
          processes: params.processName ? [params.processName] : [],
          domains: params.host && !/^\d+\.\d+\.\d+\.\d+$/.test(params.host) ? [params.host] : [],
          ipCidrs: [],
          isBuiltInPreset: false,
          isFavorite: false,
        };
        await handleSaveTunnel(newRule);
      } else {
        const target = stateRef.current.tunnels.find((t) => t.id === params.targetTunnelId);
        if (target) {
          const nextProcs =
            params.processName && !target.processes.includes(params.processName)
              ? [...target.processes, params.processName]
              : target.processes;
          await handleSaveTunnel({ ...target, processes: nextProcs });
        }
      }
      updateRadarItemsStore((prev) =>
        prev.map((it) =>
          it.processName === params.processName &&
          (it.host === params.host || it.destinationIp === params.host)
            ? {
                ...it,
                currentChain:
                  params.routeMode === 'Direct'
                    ? 'DIRECT'
                    : params.routeMode === 'CountryAuto'
                      ? 'TUNNEL_DE'
                      : 'TUNNEL_moscow',
              }
            : it,
        ),
      );
    }
    return true;
  }, [handleSaveTunnel, isNative, runAction]);

  const handleSetAutostart = useCallback((enabled: boolean, startMinimized: boolean) => {
    if (isNative) {
      void runAction(() => bridge.setAutostart(enabled, startMinimized));
    } else {
      setState((prev) => ({
        ...prev,
        autostartEnabled: enabled,
        startMinimizedToTray: startMinimized,
      }));
      pushToast({ kind: 'success', message: translate('app.demo.autostartUpdated') });
    }
  }, [isNative, pushToast, runAction]);

  const handleSetConnectionMode = useCallback(async (
    mode: ConnectionMode,
    startCore = false,
    bypassForeignCheck = false,
  ) => {
    const current = stateRef.current;
    const needsBusy = startCore || current.coreRunning;
    if (needsBusy) {
      if (coreOpInFlightRef.current) return;
      coreOpInFlightRef.current = true;
      setIsBusyCore(true);
    }
    try {
      if (isNative) {
        if (needsBusy) {
          await runPower(() => bridge.setConnectionMode(mode, startCore, bypassForeignCheck));
        } else {
          setPowerMessage('');
          await runAction(() => bridge.setConnectionMode(mode, false, bypassForeignCheck));
        }
      } else {
        if (mode === 'SystemProxy' && current.guardEnabled) {
          pushToast({
            kind: 'error',
            message: translate('app.demo.disableGuardForProxy'),
          });
          return;
        }
        setPowerMessage('');
        setState((prev) => {
          const running = prev.coreRunning || startCore;
          return {
            ...prev,
            connectionMode: mode,
            activeConnectionMode: running ? mode : null,
            coreRunning: running,
            systemProxyActive: running && mode === 'SystemProxy',
            systemProxyPort: running && mode === 'SystemProxy' ? 28757 : null,
            suggestSystemProxyFallback: false,
            lastError: null,
            connectedSinceUtc:
              running && prev.mainVpnEnabled
                ? (prev.connectedSinceUtc ?? new Date().toISOString())
                : null,
          };
        });
      }
    } finally {
      if (needsBusy) {
        coreOpInFlightRef.current = false;
        setIsBusyCore(false);
      }
    }
  }, [isNative, pushToast, runAction, runPower]);

  const handleSetAutoPing = useCallback((enabled: boolean) => {
    if (isNative) {
      void runAction(() => bridge.setAutoPing(enabled));
    } else {
      setState((prev) => ({
        ...prev,
        autoPingEnabled: enabled,
      }));
    }
  }, [isNative, runAction]);

  const handleSetFaceitRoutingSettings = useCallback(async (
    enabled: boolean,
    moscowServer: string | null,
    farServer: string | null,
  ) => {
    if (isNative) {
      await runAction(() => bridge.setFaceitRoutingSettings(enabled, moscowServer, farServer));
    } else {
      const normalizedMoscow = moscowServer?.trim()
        ? moscowServer.trim().toUpperCase() === 'DIRECT'
          ? 'DIRECT'
          : moscowServer.trim()
        : null;
      const normalizedFar = farServer?.trim() ? farServer.trim() : null;
      const prevEnabled = Boolean(stateRef.current.faceitMoscowWhitelistEnabled);
      setState((prev) => ({
        ...prev,
        faceitMoscowWhitelistEnabled: enabled,
        faceitMoscowServer: normalizedMoscow,
        faceitFarServer: normalizedFar,
      }));
      pushToast({
        kind: 'info',
        message:
          prevEnabled !== enabled
            ? enabled
              ? translate('app.demo.faceitOn')
              : translate('app.demo.faceitOff')
            : translate('app.demo.faceitUpdated'),
      });
    }
  }, [isNative, pushToast, runAction]);

  const runDemoGeminiCalibration = useCallback(async () => {
    const eligible = stateRef.current.servers.filter(
      (s) =>
        s.countryCode.toUpperCase() !== 'RU' &&
        !s.isBridge &&
        !s.isAuto &&
        !/мост|bridge|авто|auto|balancer|балансир/i.test(s.name),
    );

    setState((prev) => ({
      ...prev,
      geminiCalibration: {
        ...(prev.geminiCalibration ?? {
          enabled: true,
          reserveCount: 0,
          reserveNodes: [],
        }),
        status: 'calibrating',
        probedCount: 0,
        totalCandidates: eligible.length,
        lastError: null,
      },
    }));

    await new Promise((resolve) => window.setTimeout(resolve, 120));

    const nowIso = new Date().toISOString();
    if (eligible.length === 0) {
      setState((prev) => ({
        ...prev,
        geminiCalibration: {
          ...(prev.geminiCalibration ?? {
            enabled: true,
          }),
          status: 'error',
          activeNode: null,
          activeNodePingMs: null,
          reserveNodes: [],
          reserveCount: 0,
          probedCount: 0,
          totalCandidates: 0,
          lastCheckedAt: nowIso,
          lastError: translate('app.demo.geminiNoNodes'),
        },
      }));
      return;
    }

    const ordered = [...eligible].sort((a, b) => {
      const rank = (cc: string) =>
        ['DE', 'NL', 'FI', 'SE', 'PL', 'GB', 'CH', 'AT', 'FR', 'IE', 'NO'].includes(cc)
          ? 0
          : ['US', 'CA', 'TR', 'KZ'].includes(cc)
            ? 1
            : 2;
      const rDiff = rank(a.countryCode) - rank(b.countryCode);
      if (rDiff !== 0) return rDiff;
      return (a.pingMs ?? 9999) - (b.pingMs ?? 9999);
    });
    const primary = serverId(ordered[0]);
    const primaryPingMs = ordered[0].pingMs ?? null;
    const reserve = ordered.slice(1, 5).map(serverId);

    setState((prev) => ({
      ...prev,
      geminiCalibration: {
        ...(prev.geminiCalibration ?? {
          enabled: true,
        }),
        status: 'ready',
        activeNode: primary,
        activeNodePingMs: primaryPingMs,
        reserveNodes: reserve,
        reserveCount: reserve.length,
        probedCount: Math.min(ordered.length, 5),
        totalCandidates: ordered.length,
        lastCheckedAt: nowIso,
        lastSwitchedAt: nowIso,
        lastError: null,
      },
    }));
  }, []);

  const handleSetGeminiCalibrationSettings = useCallback(async (enabled: boolean) => {
    if (isNative) {
      await runAction(() => bridge.setGeminiCalibrationSettings(enabled));
    } else {
      let shouldCalibrate = false;
      setState((prev) => {
        const current = prev.geminiCalibration ?? {
          enabled: false,
          status: 'idle',
          activeNode: null,
          activeNodePingMs: null,
          reserveCount: 0,
          reserveNodes: [],
          probedCount: 0,
          totalCandidates: 0,
          lastCheckedAt: null,
          lastSwitchedAt: null,
          lastError: null,
        };

        if (enabled && !current.activeNode) {
          shouldCalibrate = true;
        }

        return {
          ...prev,
          geminiCalibration: {
            ...current,
            enabled,
          },
        };
      });

      if (shouldCalibrate) {
        await runDemoGeminiCalibration();
      }
    }
  }, [isNative, runAction, runDemoGeminiCalibration]);

  const handleRunGeminiCalibration = useCallback(async () => {
    if (isNative) {
      await runAction(() => bridge.runGeminiCalibration());
    } else {
      if (!stateRef.current.geminiCalibration?.enabled) return;
      await runDemoGeminiCalibration();
    }
  }, [isNative, runAction, runDemoGeminiCalibration]);

  const handleCheckAppUpdate = useCallback(async () => {
    if (isNative) {
      await runAction(() => bridge.checkAppUpdate());
    } else {
      setState((prev) => ({
        ...prev,
        appUpdate: {
          ...(prev.appUpdate ?? {
            currentVersion: '2.1.0',
            updateAvailable: false,
            downloadedBytes: 0,
            totalBytes: 0,
            status: 'idle',
          }),
          status: 'checking',
          error: null,
        },
      }));
      await new Promise((resolve) => window.setTimeout(resolve, 120));
      setState((prev) => ({
        ...prev,
        appUpdate: {
          currentVersion: prev.appUpdate?.currentVersion ?? '2.1.0',
          latestVersion: '2.1.0',
          updateAvailable: false,
          status: 'idle',
          downloadProgress: null,
          downloadedBytes: 0,
          totalBytes: 0,
          checkedAt: new Date().toISOString(),
          error: null,
        },
      }));
    }
  }, [isNative, runAction]);

  const handleInstallAppUpdate = useCallback(async () => {
    if (isNative) {
      await runAction(() => bridge.installAppUpdate());
    } else {
      const total = stateRef.current.appUpdate?.totalBytes || 38_200_000;
      for (const pct of [35, 75, 100]) {
        setState((prev) => ({
          ...prev,
          appUpdate: prev.appUpdate
            ? {
                ...prev.appUpdate,
                status: 'downloading',
                downloadProgress: pct,
                downloadedBytes: Math.round((total * pct) / 100),
                error: null,
              }
            : prev.appUpdate,
        }));
        await new Promise((resolve) => window.setTimeout(resolve, 80));
      }
      setState((prev) => ({
        ...prev,
        appUpdate: prev.appUpdate
          ? {
              ...prev.appUpdate,
              status: 'installing',
              downloadProgress: 100,
              downloadedBytes: total,
            }
          : prev.appUpdate,
      }));
    }
  }, [isNative, runAction]);

  const handleOpenReleasePage = useCallback((url: string) => {
    if (!url) return;
    if (isNative) {
      void bridge.openReleasePage(url).catch((err: unknown) => {
        pushToast({
          kind: 'error',
          message: err instanceof Error ? err.message : translate('app.commandFailed'),
        });
      });
    } else {
      window.open(url, '_blank', 'noopener,noreferrer');
    }
  }, [isNative, pushToast]);

  const handleOpenSubscriptionUrl = useCallback(async (id: string, kind: 'renew' | 'support') => {
    if (isNative) {
      try {
        await bridge.openSubscriptionUrl(id, kind);
      } catch (err: unknown) {
        pushToast({
          kind: 'error',
          message: err instanceof Error ? err.message : translate('app.openProviderLinkFailed'),
        });
      }
      return;
    }

    const profile = stateRef.current.subscriptions?.find((p) => p.id === id);
    const url = kind === 'renew' ? profile?.meta.providerWebPageUrl : profile?.meta.supportUrl;
    if (url) {
      window.open(url, '_blank', 'noopener,noreferrer');
    }
  }, [isNative, pushToast]);

  const handleSetAntiDpiSettings = useCallback(async (params: AntiDpiSettingsPayload) => {
    if (isNative) {
      const next = await bridge.setAntiDpiSettings(params);
      setState(next);
    } else {
      setState((prev) => ({
        ...prev,
        ...(params.tlsFragmentEnabled !== undefined ? { tlsFragmentEnabled: params.tlsFragmentEnabled } : {}),
        ...(params.tlsFragmentPreset !== undefined ? { tlsFragmentPreset: params.tlsFragmentPreset } : {}),
        ...(params.tlsFragmentLength !== undefined ? { tlsFragmentLength: params.tlsFragmentLength } : {}),
        ...(params.tlsFragmentInterval !== undefined ? { tlsFragmentInterval: params.tlsFragmentInterval } : {}),
        ...(params.echEnabled !== undefined ? { echEnabled: params.echEnabled } : {}),
        ...(params.echQueryServerName !== undefined ? { echQueryServerName: params.echQueryServerName } : {}),
        ...(params.echConfig !== undefined ? { echConfig: params.echConfig } : {}),
        ...(params.smuxEnabled !== undefined ? { smuxEnabled: params.smuxEnabled } : {}),
        ...(params.smuxProtocol !== undefined ? { smuxProtocol: params.smuxProtocol } : {}),
        ...(params.smuxMaxConnections !== undefined ? { smuxMaxConnections: params.smuxMaxConnections } : {}),
        ...(params.smuxPadding !== undefined ? { smuxPadding: params.smuxPadding } : {}),
        ...(params.smuxOnlyTcp !== undefined ? { smuxOnlyTcp: params.smuxOnlyTcp } : {}),
      }));
    }
  }, [isNative]);

  const handlePingTunnelTarget = useCallback(async (rule: TunnelRule) => {
    const mainCc = stateRef.current.mainCountryCode.toUpperCase();
    const target =
      rule.routeMode === 'PinnedServer'
        ? rule.targetKey
        : rule.routeMode === 'MoscowAuto'
          ? 'MOSCOW-AUTO'
          : rule.routeMode === 'CountryAuto'
            ? `COUNTRY_${(rule.targetKey || mainCc).toUpperCase()}`
            : rule.routeMode === 'MainVpn'
              ? `COUNTRY_${mainCc}`
              : '';
    if (!target) return;
    await handlePingServer(target);
  }, [handlePingServer]);

  const handleWindowAction = useCallback((action: 'minimize' | 'maximize' | 'close' | 'hideToTray' | 'drag') => {
    if (isNative) {
      void bridge.windowAction(action);
    } else if (action !== 'drag') {
      pushToast({
        kind: 'info',
        message: translate('app.windowActionDesktopOnly', { action }),
      });
    }
  }, [isNative, pushToast]);

  const handleRefreshSubClick = useCallback(() => {
    void handleRefreshSubscription();
  }, [handleRefreshSubscription]);

  const handleOpenSubscriptionTab = useCallback(() => {
    setCategory(2);
    navigate('settings');
    mainRef.current?.scrollTo(0, 0);
  }, [navigate]);

  const handleShowPing = useCallback(() => {
    navigate('dashboard');
    requestAnimationFrame(() =>
      document.querySelector('.server-tools')?.scrollIntoView({ block: 'start' }),
    );
  }, [navigate]);

  const handleGoRadar = useCallback(() => {
    setMonitor('connections');
    navigate('radar');
  }, [navigate]);

  const handleGoStatistics = useCallback(() => {
    setMonitor('statistics');
    navigate('radar');
  }, [navigate]);

  const handleGoTunnels = useCallback(() => navigate('tunnels'), [navigate]);

  const handleGoFaceit = useCallback(() => {
    setCategory(3);
    navigate('settings');
  }, [navigate]);

  const handleOpenProfiles = useCallback(() => {
    setCategory(2);
    navigate('settings');
  }, [navigate]);

  const handleSetChromeCompatibility = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setChromeCompatibility(enabled));
    else setState((prev) => ({ ...prev, chromeCompatibilityEnabled: enabled }));
  }, [isNative, runAction]);

  const handleSetProviderRules = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setProviderRules(enabled));
    else setState((prev) => ({ ...prev, providerRulesEnabled: enabled }));
  }, [isNative, runAction]);

  const handleSetDnsSettings = useCallback(async (params: {
    dnsPreset?: string;
    customDnsServers?: string[];
    regionalDnsPreset?: string;
  }) => {
    if (isNative) {
      const next = await bridge.setDnsSettings(params);
      setState(next);
    } else {
      setState((prev) => ({
        ...prev,
        ...(params.dnsPreset !== undefined ? { dnsPreset: params.dnsPreset } : {}),
        ...(params.customDnsServers !== undefined
          ? { customDnsServers: params.customDnsServers }
          : {}),
        ...(params.regionalDnsPreset !== undefined
          ? { regionalDnsPreset: params.regionalDnsPreset }
          : {}),
      }));
    }
  }, [isNative]);

  const handleSetDnsFakeIp = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setDnsFakeIp(enabled));
    else setState((prev) => ({ ...prev, dnsFakeIpEnabled: enabled }));
  }, [isNative, runAction]);

  const handleSetIpv6Enabled = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setIpv6Enabled(enabled));
    else setState((prev) => ({ ...prev, ipv6Enabled: enabled }));
  }, [isNative, runAction]);

  const handleSetAllowLan = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setAllowLan(enabled));
    else setState((prev) => ({ ...prev, allowLanEnabled: enabled }));
  }, [isNative, runAction]);

  const handleSetHideDeviceHwid = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setHideDeviceHwid(enabled));
    else setState((prev) => ({ ...prev, hideDeviceHwid: enabled }));
  }, [isNative, runAction]);

  const visibleToasts = useMemo(
    () =>
      toasts.filter(
        (toast) =>
          !(state.lastError && toast.message.includes(state.lastError)) && toast.message !== powerMessage,
      ),
    [toasts, state.lastError, powerMessage],
  );

  if (!loaded)
    return (
      <div className="loading">
        <div className="flex items-center justify-between">
          <strong>CarbonVPN</strong>
          <button className="icon-btn" onClick={() => handleWindowAction('close')} aria-label={t('common.close')}>
            ×
          </button>
        </div>
        {isInitialLoading ? (
          <>
            <div />
            <div />
            <div />
          </>
        ) : (
          <div role="alert">
            {t('app.loadStateFailedSentence')}{' '}
            <button className="soft" onClick={() => location.reload()}>
              {t('common.retry')}
            </button>
          </div>
        )}
      </div>
    );
  return (
    <I18nProvider
      language={presentation.language}
      savingLanguage={presentation.savingLanguage}
      setLanguage={presentation.setLanguage}
    >
      <PresentationContext.Provider value={presentation}>
      <DeepSleepBlockerContext.Provider value={adjustModalBlocker}>
      <div className="h-screen w-screen flex flex-col shell text-zinc-100 overflow-hidden">
        <TopBar
          state={state}
          showMode={activeTab !== 'dashboard'}
          isNativeHost={isNative}
          refreshDone={refreshDone}
          isRefreshingSub={profileBusy === "*"}
          busy={!!profileBusy}
          onRefreshSubscription={handleRefreshSubClick}
          onWindowAction={handleWindowAction}
        />

        <div className="flex-1 flex min-h-0">
          <Sidebar
            activeTab={activeTab}
            onSelectTab={navigate}
            openSubscription={handleOpenSubscriptionTab}
            showPing={handleShowPing}
            state={state}
          />

          <main ref={mainRef} className="flex-1 overflow-y-auto px-5 py-5 sm:px-7 sm:py-6">
            <div
              className="max-w-5xl mx-auto space-y-4 page-content"
              data-direction={direction}
              ref={pageRef}
            >
              {activeTab === 'dashboard' && <GuardNotice state={state} open={() => {
                setCategory(0); navigate('settings');
                requestAnimationFrame(() => document.getElementById('guard-card')?.scrollIntoView({ block: 'center' }));
              }} />}
              {state.lastError &&
                activeTab !== 'dashboard' &&
                state.lastError !== state.subscription.lastError && (
                  <p className="error-box" role="alert">
                    {state.lastError}
                  </p>
                )}
              {activeTab === 'dashboard' && (
                <DashboardView
                  state={state}
                  isBusyCore={isBusyCore}
                  onStartCore={handleStartCore}
                  onStopCore={handleStopCore}
                  onSetConnectionMode={handleSetConnectionMode}
                  onRecheckForeignVpn={handleRecheckForeignVpn}
                  onToggleMainVpn={handleToggleMainVpn}
                  onSelectAndConnectServer={handleSelectAndConnectServer}
                  onToggleHotspotLte={handleToggleHotspotLte}
                  onPingServer={handlePingServer}
                  view={dashboardView.current}
                  goRadar={handleGoRadar}
                  goStatistics={handleGoStatistics}
                  goTunnels={handleGoTunnels}
                  goFaceit={handleGoFaceit}
                  error={powerMessage || (!state.foreignVpn.hasConflict && state.lastError) || ''}
                  onSetFavoriteServers={handleSetFavoriteServers}
                  editSubscription={editSubscription}
                  openProfiles={handleOpenProfiles}
                  onSetSubscriptionUrl={handleSetSubscriptionUrl}
                  onRefreshSubscription={handleRefreshSubscription}
                  onSyncState={setState}
                />
              )}

              {activeTab === 'tunnels' && (
                <TunnelsView
                  state={state}
                  initialDraft={tunnelDraft}
                  onDraftChange={setTunnelDraft}
                  onSaveTunnel={handleSaveTunnel}
                  onToggleFavorite={handleToggleTunnelFavorite}
                  onToggleHidden={handleToggleTunnelHidden}
                  onReorderTunnels={handleReorderTunnels}
                  onCreateChain={(first, exit) => runAction(() => bridge.createChain(first, exit))}
                  onDeleteChain={(id) => runAction(() => bridge.deleteChain(id))}
                  onApplyPriority={(ids) => runAction(() => bridge.applyPriority(ids))}
                  onDeleteTunnel={handleDeleteTunnel}
                  onLoadRunningApps={handleLoadRunningApps}
                  onPingTunnelTarget={handlePingTunnelTarget}
                />
              )}

              {activeTab === 'radar' && (
                <div className="space-y-4 pb-8">
                  <h1>{t('monitor.title')}</h1>
                  <nav className="categories" aria-label={t('monitor.sectionsAria')}>
                    {(
                      [
                        ['connections', t('monitor.tabConnections')],
                        ['statistics', t('monitor.tabStatistics')],
                        ['dns', t('monitor.tabDns')],
                      ] as const
                    ).map(([id, title]) => (
                      <button
                        key={id}
                        data-monitor-tab={id}
                        aria-current={monitor === id ? 'page' : undefined}
                        onClick={() => setMonitor(id)}
                      >
                        {title}
                      </button>
                    ))}
                  </nav>
                  <section key={monitor} className="monitor-content">
                    {monitor === 'connections' && <RadarView
                      state={state}
                      onRefreshRadar={handleRefreshRadar}
                      onUndo={() => runAction(() => bridge.undoRoute())}
                      onLoadRunningApps={handleLoadRunningApps}
                      onReassignRadarItem={handleReassignRadarItem}
                    />}
                    {monitor === 'statistics' && <Statistics state={state} />}
                    {monitor === 'dns' && <DnsView running={state.coreRunning} />}
                  </section>
                </div>
              )}

              {activeTab === 'settings' && (
                <ServersSettingsView
                  category={category}
                  onCategory={setCategory}
                  refreshDone={refreshDone}
                  profileBusy={profileBusy}
                  lastRefresh={lastRefresh}
                  editSubscription={editSubscription}
                  onSnapshot={setState}
                  state={state}
                  onToggleHidden={handleToggleTunnelHidden}
                  isBusyCore={isBusyCore}
                  onSetConnectionMode={handleSetConnectionMode}
                  onSetAutostart={handleSetAutostart}
                  onSetChromeCompatibility={handleSetChromeCompatibility}
                  onSetAutoPing={handleSetAutoPing}
                  onSetProviderRules={handleSetProviderRules}
                  onSetDnsSettings={handleSetDnsSettings}
                  onSetDnsFakeIp={handleSetDnsFakeIp}
                  onSetIpv6Enabled={handleSetIpv6Enabled}
                  onSetAllowLan={handleSetAllowLan}
                  onSetHideDeviceHwid={handleSetHideDeviceHwid}
                  onSetAntiDpiSettings={handleSetAntiDpiSettings}
                  onOpenSubscriptionUrl={handleOpenSubscriptionUrl}
                  onSetFaceitRoutingSettings={handleSetFaceitRoutingSettings}
                  onSetGeminiCalibrationSettings={handleSetGeminiCalibrationSettings}
                  onRunGeminiCalibration={handleRunGeminiCalibration}
                  onCheckAppUpdate={handleCheckAppUpdate}
                  onInstallAppUpdate={handleInstallAppUpdate}
                  onOpenReleasePage={handleOpenReleasePage}
                />
              )}
            </div>
          </main>
        </div>

        {welcome === 'source' ? (
          <SourceDialog initialPreview={pendingDeepLink}
            edit={editSubscription}
            welcome={async token => {
              setState(await bridge.acceptImport(token));
              setPendingDeepLink(null);
              setWelcome('connect');
            }}
            close={() => {
              setWelcome(null);
              setPendingDeepLink(null);
              void bridge.dismissWelcome().catch(() => showError(translate('app.commandFailed')));
            }} />
        ) : welcome === 'connect' ? (
          <FirstConnection state={state} update={setState} close={() => setWelcome(null)} />
        ) : pendingDeepLink && (
          <SourceDialog
            initialPreview={pendingDeepLink}
            edit={editSubscription}
            close={() => setPendingDeepLink(null)}
          />
        )}

        <ToastStack
          toasts={visibleToasts}
          onDismiss={dismissToast}
        />
      </div>
      </DeepSleepBlockerContext.Provider>
      </PresentationContext.Provider>
    </I18nProvider>
  );
};

export default App;
