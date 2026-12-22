import { Dialog } from './components/Controls';
import { Reports } from './components/Reports';
import { checkDemoUpdate, installDemoUpdate, runDemoGeminiCalibration } from './demoActions';
import { editDemoProfile, hasSavedList } from './subscriptions';
import { serverId } from './utils/servers';
import { usePingEvents } from './ping';
import { recordTraffic, useTrafficSession } from './components/Traffic';
import { setRadarItemsStore, updateRadarItemsStore } from './radarStore';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { I18nProvider, translate } from './i18n';
import { DeepSleepBlockerContext, PresentationContext, usePresentation, usePressFeedback } from './motion';
import { usePowerFeedback } from './power';
import { bridge, type Assignment } from './bridge';
import { useConnection } from './useConnection';
import { useToasts } from './useToasts';
import { useUiSession } from './useUiSession';
import { DashboardView } from './components/DashboardView';
import { RadarView } from './components/RadarView';
import { Statistics } from './components/Statistics';
import { DnsView } from './components/DnsView';
import { ServersSettingsView } from './components/ServersSettingsView';
import { VpsWizard } from './components/VpsWizard';
import './studio.css';
import { GameView } from './components/GameView';
import { Sidebar } from './components/Sidebar';
import { ToastStack } from './components/ToastStack';
import { TopBar } from './components/TopBar';
import { GuardNotice } from './components/GuardCard';
import { ConnectionHelp } from './components/ConnectionHelp';
import { HelpContext } from './components/Diagnostics';
import { SimpleHome } from './components/SimpleMode';
import { ImportConfirmation, importPrompt, type ImportPrompt } from './components/ImportConfirmation';
import { SourceDialog } from './components/SourceDialog';
import { TunnelsView } from './components/TunnelsView';
import { MOCK_APP_STATE, MOCK_RADAR_ITEMS, MOCK_RUNNING_APPS } from './mockState';
import type {
  AntiDpiSettingsPayload,
  AppStateSnapshot,
  ImportPreview,
  SubscriptionChange,
  RunningAppInfo,
  Telemetry,
  TunnelRule,
} from './types';

function sameRoutingTelemetry(prev: AppStateSnapshot, packet: Partial<Telemetry>): boolean {
  if (packet.systemProxyActive !== undefined && packet.systemProxyActive !== prev.systemProxyActive) return false;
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
  const [loaded, setLoaded] = useState(!isNative);
  const radarInitializedRef = useRef(false);
  if (!radarInitializedRef.current) {
    radarInitializedRef.current = true;
    setRadarItemsStore(isNative ? [] : MOCK_RADAR_ITEMS);
  }

  const [state, setState] = React.useReducer((current: AppStateSnapshot, update: React.SetStateAction<AppStateSnapshot>) => {
    const next = typeof update === 'function' ? update(current) : update;
    return (next.sequence ?? 0) < (current.sequence ?? 0) ? current : next;
  }, MOCK_APP_STATE);
  const stateRef = useRef(state);
  stateRef.current = state;
  const { toasts, pushToast, dismissToast, showError } = useToasts();
  const pageRef = useRef<HTMLDivElement>(null);
  const [refreshDone, setRefreshDone] = useState(0);
  const [welcome, setWelcome] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const showHelp = useCallback(() => setHelpOpen(true), []);
  useEffect(() => bridge.onOpenHelp(showHelp), [showHelp]);
  const [profileRequest, setProfileRequest] = useState<Pick<SubscriptionChange, 'id' | 'action'> | null>(null);
  const [trayRefreshing, setTrayRefreshing] = useState(false);
  const profileBusy = profileRequest ? profileRequest.id ?? '*' : null;
  const profileBusyRef = useRef(false);
  const [refreshPrompt, setRefreshPrompt] = useState<ImportPrompt | null>(null);
  const [lastRefresh, setLastRefresh] = useState<string>();
  const [pendingDeepLink, setPendingDeepLink] = useState<ImportPreview | null>(null);
  const [isInitialLoading, setIsInitialLoading] = useState(isNative);

  const presentation = usePresentation(showError, setState);
  const {
    activeTab, setActiveTab, navigate, direction, mainRef, dashboardView,
    category, setCategory, monitor, setMonitor, tunnelDraft, setTunnelDraft,
    adjustModalBlocker, flushSession,
  } = useUiSession(presentation, pendingDeepLink !== null, isInitialLoading || !loaded);
  React.useLayoutEffect(() => {
    const page = pageRef.current;
    if (!page) return;
    page.dataset.enter = 'true';
    const timer = window.setTimeout(() => delete page.dataset.enter, 270);
    return () => window.clearTimeout(timer);
  }, [activeTab]);
  useEffect(() => {
    presentation.syncLanguage(state.language);
  }, [state.language, presentation.syncLanguage]);
  const t = (key: Parameters<typeof translate>[0], params?: Parameters<typeof translate>[1]) =>
    translate(key, params, presentation.language);
  usePingEvents(state.servers, state.subscription.updatedAt);
  useTrafficSession(loaded && state.coreRunning);
  usePressFeedback(presentation.enabled);
  useEffect(
    () =>
      bridge.onTelemetry((packet) => {
        if (!stateRef.current.coreRunning || (packet.sequence ?? 0) < (stateRef.current.sequence ?? 0)) return;
        recordTraffic(packet);
        setState((prev) => {
          if (!prev.coreRunning || (packet.sequence ?? 0) < (prev.sequence ?? 0) || sameRoutingTelemetry(prev, packet)) return prev;
          return {
            ...prev,
            ...(packet.systemProxyActive !== undefined ? { systemProxyActive: packet.systemProxyActive } : {}),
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

  const {
    powerMessage, powerError, isBusyCore, handleStartCore, handleStopCore, handleRecheckForeignVpn,
    handleToggleMainVpn, handleSelectAndConnectServer, handleToggleHotspotLte, handleSetConnectionMode,
  } = useConnection(stateRef, setState, pushToast, runAction);
  usePowerFeedback(state, presentation.enabled && !isInitialLoading, powerError);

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
    const unsubSubRefresh = bridge.onSubscriptionRefresh((ev) => {
      if (!active) return;
      if (ev.phase === 'started') {
        setTrayRefreshing(true);
        return;
      }
      setTrayRefreshing(false);
      if (ev.phase === 'succeeded') {
        setLastRefresh('*');
        setRefreshDone(n => n + 1);
      } else if (ev.phase === 'savedServers') {
        pushToast({ kind: 'info', message: ev.message || translate('profiles.savedServers') });
      } else if (ev.phase === 'failed' && ev.message) {
        pushToast({ kind: 'error', message: ev.message });
      }
    });

    bridge
      .getState()
      .then((snapshot) => {
        if (active) {
          if (!snapshot?.subscription || !Array.isArray(snapshot.servers) || !Array.isArray(snapshot.tunnels)
            || typeof snapshot.coreRunning !== 'boolean') throw new Error(translate('app.loadStateFailed'));
          setState(snapshot);
          const current = (snapshot.sequence ?? 0) >= (stateRef.current.sequence ?? 0);
          if (current && snapshot.firstRun) setWelcome(true);
          if (current && snapshot.appUpdate && snapshot.appUpdate.status !== 'idle' &&
              !snapshot.appUpdate.checkUnavailable && !presentation.initialSession?.tunnelDraft) {
            setCategory(4);
            setActiveTab('settings');
          }
          setLoaded(true);
        }
      })
      .catch(() => {
        if (active) bridge.notifyUiFailed();
      })
      .finally(() => {
        if (active) setIsInitialLoading(false);
      });

    bridge
      .getPendingDeepLink()
      .then((pending) => {
        if (!active || !pending) return;
        if (pending.preview) {
          setPendingDeepLink(current => current ?? pending.preview);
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
      unsubSubRefresh();
    };
  }, [isNative, pushToast]);


  const editSubscription = useCallback(async (change: SubscriptionChange, reviewToken?: string) => {
    if (profileBusyRef.current) throw new Error(translate('app.waitRefreshFinish'));
    profileBusyRef.current = true;
    setProfileRequest({ id: change.id, action: change.action });
    try {
      const result = isNative
        ? reviewToken ? await bridge.acceptImport(reviewToken, { autoUpdate: change.autoUpdate }) : await bridge.manageSubscription(change)
        : editDemoProfile(stateRef.current, change);
      setState(result);
      if (change.action === 'retryLocal' && result.subscriptions?.some(p =>
        (!change.id || p.id === change.id) && p.storageStatus && p.storageStatus !== 'recovered')) {
        throw new Error(translate('profiles.retryStillUnavailable'));
      }
      if (change.action === 'refresh' && change.hwidConsent !== false) {
        const failed = result.subscriptions?.filter(p =>
          (change.id ? p.id === change.id : p.enabled) && p.meta.lastError);
        if (failed?.length && failed.every(hasSavedList)) {
          pushToast({ kind: 'info', message: translate('profiles.savedServers') });
          return;
        }
        if (failed?.length) throw new Error(failed.filter(p => !hasSavedList(p)).map(p => p.title + ' — ' + p.meta.lastError).join(' · '));
        setLastRefresh(change.id ?? '*');
        setRefreshDone(n => n + 1);
      }
    } finally {
      profileBusyRef.current = false;
      setProfileRequest(null);
    }
  }, [isNative, pushToast]);

  const refreshProfiles = useCallback(async (change: SubscriptionChange) => {
    try {
      await editSubscription(change);
      setRefreshPrompt(null);
    } catch (err) {
      const next = importPrompt(change, err);
      setRefreshPrompt(next);
      if (!next) showError(err instanceof Error ? err.message : translate('app.refreshSubsFailed'));
    }
  }, [editSubscription, showError]);

  const handleRefreshSubscription = useCallback(() => {
    const active = stateRef.current.subscriptions?.filter(p => p.enabled && !p.isLocal && !p.needsSource);
    return refreshProfiles({ action: 'refresh', id: active?.length === 1 ? active[0].id : undefined });
  }, [refreshProfiles]);

  const handlePingServer = useCallback(async (name: string) => {
    if (isNative) {
      try {
        const res = await bridge.pingServer(name);
        setState((prev) => ({
          ...prev,
          servers: prev.servers.map((s) => (serverId(s) === res.name ? { ...s, pingMs: res.pingMs } : s)),
        }));
        return res.pingMs;
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : translate('app.pingError');
        pushToast({ kind: 'error', message: msg });
        return null;
      }
    } else {
      const mockPing = 25 + Math.floor(Math.random() * 65);
      setState((prev) => ({
        ...prev,
        servers: prev.servers.map((s) => (serverId(s) === name ? { ...s, pingMs: mockPing } : s)),
      }));
      return mockPing;
    }
  }, [isNative, pushToast]);

  const handleSaveTunnel = useCallback(async (rule: TunnelRule, confirmDirect = false) => {
    if (isNative) {
      return runAction(() => bridge.saveTunnel(rule, confirmDirect));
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

  // Keep the preview separate from confirmed snapshots, including state events
  // emitted while a save is pending. Each request replaces the complete list.
  const [pendingFavorites, setPendingFavorites] = useState<string[] | null>(null);
  const favoriteWrites = useRef(Promise.resolve());
  const handleSetFavoriteServers = useCallback((serverNames: string[]) => {
    if (!isNative) {
      setState(prev => ({ ...prev, favoriteServers: serverNames }));
      return;
    }
    setPendingFavorites(serverNames);
    const write = favoriteWrites.current.then(async () => {
      try {
        const { favoriteServers } = await bridge.setFavoriteServers(serverNames);
        setState(prev => ({ ...prev, favoriteServers }));
      } catch (error) {
        showError(error instanceof Error ? error.message : translate('app.commandFailed'));
      } finally {
        if (favoriteWrites.current === write) setPendingFavorites(null);
      }
    });
    favoriteWrites.current = write;
    return write;
  }, [isNative, showError]);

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

  const handleReassignRadarItem = useCallback(async (params: Assignment) => {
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
          routeMode: params.routeMode ?? 'MainVpn',
          processPaths: params.processPath ? [params.processPath] : [],
          exactDomains: params.exactDomains,
          recovery: params.profileId ? { enabled: false, restricted: false, countries: [], profileIds: [params.profileId] } : undefined,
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

  const handleSetAutostart = useCallback((enabled: boolean, startMinimized: boolean, moveExisting?: boolean) => {
    if (isNative) {
      void runAction(() => bridge.setAutostart(enabled, startMinimized, moveExisting));
    } else {
      setState((prev) => ({
        ...prev,
        autostartEnabled: enabled,
        startMinimizedToTray: startMinimized,
      }));
      pushToast({ kind: 'success', message: translate('app.demo.autostartUpdated') });
    }
  }, [isNative, pushToast, runAction]);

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
        await runDemoGeminiCalibration(stateRef.current, setState);
      }
    }
  }, [isNative, runAction]);

  const handleRunGeminiCalibration = useCallback(async (switchServer: boolean) => {
    if (isNative) {
      await runAction(() => switchServer ? bridge.switchGeminiServer() : bridge.runGeminiCalibration());
    } else {
      if (!stateRef.current.geminiCalibration?.enabled) return;
      await runDemoGeminiCalibration(stateRef.current, setState);
    }
  }, [isNative, runAction]);

  const handleCheckAppUpdate = useCallback(async () => {
    if (isNative) {
      await runAction(() => bridge.checkAppUpdate());
    } else {
      await checkDemoUpdate(setState);
    }
  }, [isNative, runAction]);

  const handleInstallAppUpdate = useCallback(async (version: string, sha256: string) => {
    if (isNative) {
      await runAction(() => bridge.installAppUpdate(version, sha256));
    } else {
      await installDemoUpdate(stateRef.current, setState);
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

  const handleOpenSubscriptionUrl = useCallback(async (id: string, kind: 'renew' | 'support', origin: string) => {
    if (isNative) {
      try {
        await bridge.openSubscriptionUrl(id, kind, origin);
      } catch (err: unknown) {
        pushToast({
          kind: 'error',
          message: err instanceof Error ? err.message : translate('app.openProviderLinkFailed'),
        });
      }
      return;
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

  const handleWindowAction = useCallback((action: 'minimize' | 'maximize' | 'close' | 'hideToTray' | 'drag') => {
    if (isNative) {
      if (action === 'minimize' || action === 'close' || action === 'hideToTray') flushSession();
      void bridge.windowAction(action);
    } else if (action !== 'drag') {
      pushToast({
        kind: 'info',
        message: translate('app.windowActionDesktopOnly', { action }),
      });
    }
  }, [isNative, pushToast, flushSession]);

  const handleRefreshSubClick = useCallback(() => {
    void handleRefreshSubscription();
  }, [handleRefreshSubscription]);

  const handleOpenSubscriptionTab = useCallback(() => {
    setCategory(2);
    navigate('settings');
    mainRef.current?.scrollTo(0, 0);
  }, [navigate]);

  const openGuard = useCallback(() => {
    setCategory(0);
    navigate('settings');
    requestAnimationFrame(() => {
      const card = document.getElementById('guard-card');
      card?.focus({ preventScroll: true });
      card?.scrollIntoView({ block: 'center' });
    });
  }, [navigate, setCategory]);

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

  useEffect(() => bridge.onOpenProfiles(handleOpenProfiles), [handleOpenProfiles]);

  const handleSetChromeCompatibility = useCallback((enabled: boolean) => {
    if (isNative) void runAction(() => bridge.setChromeCompatibility(enabled));
    else setState((prev) => ({ ...prev, chromeCompatibilityEnabled: enabled }));
  }, [isNative, runAction]);

  const handleSetProviderRules = useCallback((enabled: boolean, reviewed?: string[]) => {
    if (isNative) void runAction(() => bridge.setProviderRules(enabled, reviewed));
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
      <HelpContext.Provider value={showHelp}>
      <div className="h-screen w-screen flex flex-col shell text-zinc-100 overflow-hidden">
        <TopBar
          state={state}
          showMode={!state.simpleMode && activeTab !== 'dashboard'}
          isNativeHost={isNative}
          refreshDone={refreshDone}
          isRefreshingSub={profileRequest?.action === 'refresh' || trayRefreshing}
          busy={!!profileBusy || trayRefreshing}
          onHelp={showHelp}
          onRefreshSubscription={handleRefreshSubClick}
          onWindowAction={handleWindowAction}
        />

        {activeTab === 'dashboard' && !welcome && !pendingDeepLink && !isBusyCore &&
          state.offerAppMaintenance && state.appMaintenance === 'manual' && !!state.subscriptions?.length &&
          !state.lastError && !state.recentIssue?.active && !state.starting && !state.waitingForNetwork &&
          !state.mainBlocked && (!state.guardEnabled || state.guardState === 'connected') &&
          (!state.coreRunning || state.mainConfirmed) && (
          <section aria-label={t('updates.background')} data-maintenance-offer=""
            className="flex shrink-0 items-center flex-wrap gap-3 px-5 py-3 bg-zinc-900 text-sm">
            <p className="flex-1 min-w-48">{t('updates.offer')}</p>
            <button type="button" className="soft" onClick={() => { setCategory(4); navigate('settings'); }}>
              {t('updates.configure')}
            </button>
            <button type="button" className="soft" onClick={() => {
              if (isNative) void runAction(() => bridge.setAppMaintenance('manual'));
              else setState(prev => ({ ...prev, offerAppMaintenance: false }));
            }}>{t('updates.keepManual')}</button>
          </section>
        )}

        {state.simpleMode && activeTab !== 'settings' ?
          <SimpleHome mainRef={mainRef} state={state} assign={handleReassignRadarItem}
            undo={() => runAction(() => bridge.undoRoute())} openProfiles={handleOpenProfiles}
            openGuard={openGuard} openSettings={() => { setCategory(0); navigate('settings'); }}
            add={() => setWelcome(true)}
            start={() => state.coreRunning ? void handleToggleMainVpn(true) : void handleStartCore()}
            stop={() => void handleStopCore()} busy={isBusyCore} error={powerMessage} />
          : <div className="flex-1 flex min-h-0">
          {!state.simpleMode && <Sidebar
            activeTab={activeTab}
            onSelectTab={navigate}
            openSubscription={handleOpenSubscriptionTab}
            showPing={handleShowPing}
            state={state}
          />}

          <main ref={mainRef} className="flex-1 overflow-y-auto px-5 py-5 sm:px-7 sm:py-6">
            <div
              className="max-w-5xl mx-auto space-y-4 page-content"
              data-direction={direction}
              ref={pageRef}
            >
              {activeTab === 'dashboard' && <GuardNotice state={state} open={openGuard} />}
              {state.lastError &&
                activeTab !== 'dashboard' &&
                state.lastError !== state.subscription.lastError && (
                  <p className="error-box" role="alert">
                    {state.lastError}
                  </p>
                )}
              {activeTab === 'dashboard' && (
                (!state.servers.length || !!state.zapret?.preference) &&
                <button className="soft" onClick={() => { setCategory(6); navigate('settings'); }}>
                  {state.zapret?.running ? t('zap.active') : t('zap.entry')}
                </button>
              )}
              {activeTab === 'dashboard' && (
                <DashboardView
                  state={pendingFavorites ? { ...state, favoriteServers: pendingFavorites } : state}
                  isBusyCore={isBusyCore}
                  onStartCore={handleStartCore}
                  onStopCore={handleStopCore}
                  onSetConnectionMode={handleSetConnectionMode}
                  onRecheckForeignVpn={handleRecheckForeignVpn}
                  onToggleMainVpn={handleToggleMainVpn}
                  onSelectAndConnectServer={handleSelectAndConnectServer}
                  onPingServer={handlePingServer}
                  view={dashboardView.current}
                  goRadar={handleGoRadar}
                  goStatistics={handleGoStatistics}
                  goTunnels={handleGoTunnels}
                  goFaceit={handleGoFaceit}
                  error={powerMessage || (state.lastError !== state.foreignVpn.summary && state.lastError) || ''}
                  onSetFavoriteServers={handleSetFavoriteServers}
                  editSubscription={editSubscription}
                  openProfiles={handleOpenProfiles}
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
                  onUndo={() => runAction(() => bridge.undoRoute())}
                  onToggleFavorite={handleToggleTunnelFavorite}
                  onReorderTunnels={handleReorderTunnels}
                  onCreateChain={(first, exit) => runAction(() => bridge.createChain(first, exit))}
                  onDeleteChain={(id) => runAction(() => bridge.deleteChain(id))}
                  onApplyPriority={(ids) => runAction(() => bridge.applyPriority(ids))}
                  onDeleteTunnel={handleDeleteTunnel}
                  onLoadRunningApps={handleLoadRunningApps}
                  onPingServer={handlePingServer}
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

              {activeTab === 'vps' && <VpsWizard state={state} connect={handleSelectAndConnectServer} disconnect={(guard) => void handleToggleMainVpn(false, guard)} sync={setState} />}
              {activeTab === 'game' && <GameView state={state} openProfiles={handleOpenProfiles} />}
              {activeTab === 'settings' && state.simpleMode &&
                <button type="button" className="soft" data-testid="simple-back" onClick={() => navigate('dashboard')}>{t('simple.home')}</button>}
              {activeTab === 'settings' && (
                <ServersSettingsView
                  category={state.simpleMode && category === 3 ? 0 : category}
                  onCategory={setCategory}
                  onOpenTunnels={handleGoTunnels}
                  refreshDone={refreshDone}
                  profileBusy={profileBusy}
                  lastRefresh={lastRefresh}
                  editSubscription={editSubscription}
                  onSnapshot={setState}
                  state={state}
                  isBusyCore={isBusyCore}
                  onSetConnectionMode={handleSetConnectionMode}
                  onToggleHotspotLte={handleToggleHotspotLte}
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
                  onDownloadAppUpdate={() => { void runAction(() => bridge.downloadAppUpdate()); }}
                  onCancelAppUpdate={() => { void runAction(() => bridge.cancelAppUpdate()); }}
                  onInstallAppUpdate={handleInstallAppUpdate}
                  onOpenReleasePage={handleOpenReleasePage}
                />
              )}
            </div>
          </main>
        </div>}

        {loaded && (welcome || (pendingDeepLink && state.initialSetupPending)) ? (
          <SourceDialog state={state} initialPreview={pendingDeepLink}
            settings={() => { setCategory(0); navigate('settings'); }} customDataFolder={state.customDataFolder && !state.isPreviewMode}
            withoutSubscription={() => { setCategory(6); navigate('settings'); }}
            edit={editSubscription}
            welcome={async (token, options) => {
              let next = await bridge.acceptImport(token, { setup: {
                autoUpdate: options.autoUpdate, recovery: options.recovery, allowMetered: options.allowMetered,
              } });
              setState(next);
              setPendingDeepLink(current => current?.token === pendingDeepLink?.token ? null : current);
              setWelcome(false);
              navigate('dashboard');
              try {
                if (options.mode !== next.connectionMode) {
                  next = await bridge.setConnectionMode(options.mode);
                  setState(next);
                  if (next.connectionMode !== options.mode || next.lastError) throw Error(next.lastError || t('start.failed'));
                }
                if (next.autostartEnabled !== options.autostart &&
                    (next.autostartStatus === 'off' || next.autostartStatus === 'current')) {
                  try { setState(await bridge.setAutostart(options.autostart, true)); }
                  catch { showError(t('start.autostartFailed')); }
                }
                await handleStartCore();
              } catch (ex) { showError(ex instanceof Error ? ex.message : t('start.failed')); }
            }}
            close={() => {
              setWelcome(false);
              setPendingDeepLink(null);
              void bridge.dismissWelcome().catch(() => showError(translate('app.commandFailed')));
            }} />
        ) : loaded && pendingDeepLink && (
          <SourceDialog state={state}
            initialPreview={pendingDeepLink}
            edit={editSubscription}
            close={() => setPendingDeepLink(null)}
          />
        )}

        {loaded && !isInitialLoading && !welcome && !pendingDeepLink && <Reports prompt defer={state.simpleMode || state.initialSetupPending} />}
        {refreshPrompt && (
          <Dialog title={t('profiles.title')} close={() => { if (!profileBusy) setRefreshPrompt(null); }}>
            <ImportConfirmation prompt={refreshPrompt} busy={!!profileBusy} submit={refreshProfiles}
              cancel={() => void refreshProfiles({ ...refreshPrompt.change, hwidConsent: false })} />
          </Dialog>
        )}
        <ToastStack
          toasts={visibleToasts}
          onDismiss={dismissToast}
        />
      </div>
      {helpOpen && <ConnectionHelp state={state} close={() => setHelpOpen(false)} profiles={handleOpenProfiles} />}
      </HelpContext.Provider>
      </DeepSleepBlockerContext.Provider>
      </PresentationContext.Provider>
    </I18nProvider>
  );
};

export default App;
