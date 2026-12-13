import { editDemoProfile } from './subscriptions';
import { serverId } from './utils/servers';
import { usePingEvents } from './ping';
import { recordTraffic, useTrafficSession } from './components/Traffic';
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { PresentationContext, usePresentation, usePressFeedback } from './motion';
import { usePowerFeedback } from './power';
import { bridge } from './bridge';
import { DashboardView } from './components/DashboardView';
import { RadarView } from './components/RadarView';
import { Statistics } from './components/Statistics';
import { DnsView } from './components/DnsView';
import { ServersSettingsView } from './components/ServersSettingsView';
import { Sidebar } from './components/Sidebar';
import { ToastStack, type ToastItem } from './components/ToastStack';
import { TopBar } from './components/TopBar';
import { GuardNotice } from './components/GuardCard';
import { TunnelsView } from './components/TunnelsView';
import { MOCK_APP_STATE, MOCK_RADAR_ITEMS, MOCK_RUNNING_APPS } from './mockState';
import type {
  AppStateSnapshot,
  SubscriptionChange,
  NavTabId,
  RadarItem,
  RunningAppInfo,
  ToastMessage,
  TunnelRouteMode,
  TunnelRule,
} from './types';

export const App: React.FC = () => {
  const isNative = bridge.isNativeHost;
  const mainRef = useRef<HTMLElement>(null);
  const dashboardView = useRef({ search: '', limit: 80 });
  const scroll = useRef(0);
  const [category, setCategory] = useState(0);
  const [monitor, setMonitor] = useState<'connections' | 'statistics' | 'dns'>('connections');
  const [powerMessage, setPowerMessage] = useState('');
  const [loaded, setLoaded] = useState(!isNative);
  const uiReadySentRef = useRef(false);

  const [state, setState] = useState<AppStateSnapshot>(MOCK_APP_STATE);
  const [radarItems, setRadarItems] = useState<RadarItem[]>(isNative ? [] : MOCK_RADAR_ITEMS);
  const [activeTab, setActiveTab] = useState<NavTabId>('dashboard');
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const pageRef = useRef<HTMLDivElement>(null);
  const [direction, setDirection] = useState(1);
  const [refreshDone, setRefreshDone] = useState(0);
  const [powerError, setPowerError] = useState(0);
  const [isBusyCore, setIsBusyCore] = useState(false);
  const [profileBusy, setProfileBusy] = useState<string | null>(null);
  const [lastRefresh, setLastRefresh] = useState<string>();
  const [isInitialLoading, setIsInitialLoading] = useState(isNative);

  const pushToast = useCallback((toast: ToastMessage) => {
    if (toast.kind !== 'error') return;
    const id = `toast_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.filter((t) => t.message !== toast.message).slice(-2),
      { ...toast, id },
    ]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 4500);
  }, []);

  React.useLayoutEffect(() => {
    const page = pageRef.current;
    if (!page) return;
    page.dataset.enter = 'true';
    const timer = window.setTimeout(() => delete page.dataset.enter, 270);
    return () => window.clearTimeout(timer);
  }, [activeTab]);

  const showError = useCallback((message: string) => pushToast({ kind: 'error', message }), [pushToast]);
  const presentation = usePresentation(showError);
  usePingEvents(state.servers, state.subscription.updatedAt);
  useTrafficSession(loaded && state.coreRunning);
  usePressFeedback(presentation.enabled);
  const navigate = (tab: NavTabId) => {
    if (tab === activeTab) return;
    if (activeTab === 'dashboard') scroll.current = mainRef.current?.scrollTop ?? 0;
    const order = ['dashboard', 'tunnels', 'radar', 'settings'];
    setDirection(order.indexOf(tab) > order.indexOf(activeTab) ? 1 : -1);
    setActiveTab(tab);
  };
  React.useLayoutEffect(() => {
    mainRef.current?.scrollTo(0, activeTab === 'dashboard' ? scroll.current : 0);
  }, [activeTab]);
  useEffect(
    () =>
      bridge.onTelemetry((packet) => {
        recordTraffic(packet);
        setState((prev) => (prev.coreRunning ? { ...prev, ...packet } : prev));
      }),
    [],
  );

  usePowerFeedback(state, presentation.enabled && !isInitialLoading, powerError);

  const dismissToast = useCallback((id: string) => {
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
      if (active) setRadarItems(items);
    });
    const unsubToast = bridge.onToast((toast) => {
      if (active) pushToast(toast);
    });

    bridge
      .getState()
      .then((snapshot) => {
        if (active) {
          setState(snapshot);
          if (snapshot.appUpdate && snapshot.appUpdate.status !== 'idle') {
            setCategory(4);
            setActiveTab('settings');
          }
          setLoaded(true);
        }
      })
      .catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : 'Не удалось загрузить состояние';
        pushToast({ kind: 'error', message: msg });
      })
      .finally(() => {
        if (active) setIsInitialLoading(false);
      });

    return () => {
      active = false;
      unsubState();
      unsubRadar();
      unsubToast();
    };
  }, [isNative, pushToast]);

  // Keep the native splash until the first painted frame uses the saved accent.
  useEffect(() => {
    if (!isNative || isInitialLoading || !presentation.ready || uiReadySentRef.current) return;
    uiReadySentRef.current = true;
    requestAnimationFrame(() => requestAnimationFrame(() => void bridge.notifyUiReady()));
  }, [isNative, isInitialLoading, presentation.ready]);

  const runAction = useCallback(
    async (fn: () => Promise<AppStateSnapshot>): Promise<boolean> => {
      try {
        const next = await fn();
        setState(next);
        return true;
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Ошибка выполнения команды';
        pushToast({ kind: 'error', message: msg });
        return false;
      }
    },
    [pushToast],
  );

  const runPower = async (command: () => Promise<AppStateSnapshot>) => {
    setPowerMessage('');
    try {
      const next = await command();
      setState(next);
      if (next.lastError) {
        setPowerError((n) => n + 1);
        return false;
      }
      return true;
    } catch (error) {
      setPowerMessage(error instanceof Error ? error.message : 'Не удалось переключить VPN');
      setPowerError((n) => n + 1);
      return false;
    }
  };

  const handleStartCore = async (bypassForeignCheck = false) => {
    setIsBusyCore(true);
    try {
      if (isNative) {
        if (state.guardEnabled && !state.mainVpnEnabled && !(await runPower(() => bridge.toggleMainVpn(true)))) return;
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
        pushToast({ kind: 'success', message: 'Ядро CarbonVPN запущено (демо)' });
      }
    } finally {
      setIsBusyCore(false);
    }
  };

  const handleStopCore = async () => {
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
        pushToast({ kind: 'info', message: 'Ядро CarbonVPN остановлено (демо)' });
      }
    } finally {
      setIsBusyCore(false);
    }
  };

  const handleRecheckForeignVpn = async () => {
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
      pushToast({ kind: 'info', message: 'Среда перепроверена (демо)' });
    }
  };

  const handleToggleMainVpn = async (enabled: boolean) => {
    if (isNative) {
      setIsBusyCore(true);
      try {
        await runPower(() => bridge.toggleMainVpn(enabled));
      } finally {
        setIsBusyCore(false);
      }
    } else {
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
          ? 'Общий VPN включён'
          : state.guardEnabled ? 'Усиленная защита блокирует интернет' : 'Общий VPN выключен — закреплённые туннели продолжают работу',
      });
    }
  };

  const handleSelectAndConnectServer = async (countryCode: string, serverName: string) => {
    const normalizedCode = countryCode.toUpperCase();
    if (isNative) {
      setIsBusyCore(true);
      let ok;
      try {
        ok = await runPower(() => bridge.selectMainCountry(normalizedCode, serverName));
      } finally {
        setIsBusyCore(false);
      }
      if (ok && !state.coreRunning && !isBusyCore) {
        await handleStartCore(false);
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
        message: `Подключение к узлу: ${serverName}`,
      });
    }
  };

  const handleToggleHotspotLte = async (enabled: boolean, interfaceName?: string | null) => {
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
        message: enabled ? 'Режим LTE-обхода включён' : 'Режим LTE-обхода выключен',
      });
    }
  };

  const editSubscription = async (change: SubscriptionChange) => {
    if (profileBusy) throw new Error('Дождитесь завершения обновления.');
    setProfileBusy(change.id ?? '*');
    try {
      const result = isNative
        ? await bridge.manageSubscription(change)
        : editDemoProfile(state, change);
      setState(result);
      if (change.action === 'refresh') {
        const failed = result.subscriptions?.filter(p =>
          (change.id ? p.id === change.id : p.enabled) && p.meta.lastError);
        if (failed?.length) throw new Error(failed.map(p => p.title + ' — ' + p.meta.lastError).join(' · '));
        setLastRefresh(change.id ?? '*');
        setRefreshDone(n => n + 1);
      }
    } finally { setProfileBusy(null); }
  };

  const handleRefreshSubscription = async () => {
    try { await editSubscription({ action: 'refresh' }); }
    catch (err) { showError(err instanceof Error ? err.message : 'Не удалось обновить подписки'); }
  };

  const handleSetSubscriptionUrl = async (source: string) => {
    try { await editSubscription({ action: 'add', source }); return true; }
    catch (err) { showError(err instanceof Error ? err.message : 'Не удалось загрузить подписку'); return false; }
  };

  const handlePingServer = async (name: string) => {
    if (isNative) {
      try {
        const res = await bridge.pingServer(name);
        setState((prev) => ({
          ...prev,
          servers: prev.servers.map((s) => (serverId(s) === res.name ? { ...s, pingMs: res.pingMs } : s)),
        }));
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Ошибка замера пинга';
        pushToast({ kind: 'error', message: msg });
      }
    } else {
      const mockPing = 25 + Math.floor(Math.random() * 65);
      setState((prev) => ({
        ...prev,
        servers: prev.servers.map((s) => (serverId(s) === name ? { ...s, pingMs: mockPing } : s)),
      }));
    }
  };

  const handleSaveTunnel = async (rule: TunnelRule) => {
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
                (rule.routeMode === 'MoscowAuto' ? 'Москва | Hysteria2' : rule.routeMode),
              pingMs: rule.routeMode === 'Direct' ? null : 46,
              isBlockedKillSwitch: false,
              warning: null,
              activeConnectionsCount: 0,
            },
          },
        };
      });
      pushToast({ kind: 'success', message: `Туннель «${rule.name}» сохранён` });
    }
    return true;
  };

  const handleDeleteTunnel = async (id: string) => {
    if (isNative) {
      await runAction(() => bridge.deleteTunnel(id));
    } else {
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.filter((t) => t.id !== id),
      }));
      pushToast({ kind: 'info', message: 'Туннель удалён' });
    }
  };

  const handleToggleTunnelFavorite = async (rule: TunnelRule) => {
    const nextFavorite = !rule.isFavorite;
    if (isNative) {
      await runAction(() => bridge.setTunnelFavorite(rule.id, nextFavorite));
    } else {
      setState((prev) => ({
        ...prev,
        tunnels: prev.tunnels.map((t) => (t.id === rule.id ? { ...t, isFavorite: nextFavorite } : t)),
      }));
    }
  };

  const handleSetFavoriteServers = async (serverNames: string[]) => {
    setState((prev) => ({
      ...prev,
      favoriteServers: serverNames,
    }));
    if (isNative) {
      await runAction(() => bridge.setFavoriteServers(serverNames));
    }
  };

  const handleReorderTunnels = async (tunnelIds: string[]) => {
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
    if (isNative) {
      await runAction(() => bridge.reorderTunnels(tunnelIds));
    }
  };

  const handleToggleTunnelHidden = async (rule: TunnelRule) => {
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
          ? `Туннель «${rule.name}» скрыт в архив`
          : `Туннель «${rule.name}» возвращён из архива`,
      });
    }
  };

  const handleLoadRunningApps = useCallback(async (): Promise<RunningAppInfo[]> => {
    if (isNative) {
      try {
        return await bridge.getRunningApps();
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Не удалось получить список программ';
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
        setRadarItems(list);
      } catch {
        // Silent during background poll to avoid toast spam
      }
    }
  }, [isNative]);

  const handleReassignRadarItem = async (params: {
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
        const target = state.tunnels.find((t) => t.id === params.targetTunnelId);
        if (target) {
          const nextProcs =
            params.processName && !target.processes.includes(params.processName)
              ? [...target.processes, params.processName]
              : target.processes;
          await handleSaveTunnel({ ...target, processes: nextProcs });
        }
      }
      setRadarItems((prev) =>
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
  };

  const handleSetAutostart = (enabled: boolean, startMinimized: boolean) => {
    if (isNative) {
      void runAction(() => bridge.setAutostart(enabled, startMinimized));
    } else {
      setState((prev) => ({
        ...prev,
        autostartEnabled: enabled,
        startMinimizedToTray: startMinimized,
      }));
      pushToast({ kind: 'success', message: 'Параметры автозапуска обновлены' });
    }
  };

  const handleSetAutoPing = (enabled: boolean) => {
    if (isNative) {
      void runAction(() => bridge.setAutoPing(enabled));
    } else {
      setState((prev) => ({
        ...prev,
        autoPingEnabled: enabled,
      }));
    }
  };

  const handleSetFaceitRoutingSettings = async (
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
      const prevEnabled = Boolean(state.faceitMoscowWhitelistEnabled);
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
              ? 'Игровой роутинг FACEIT включён'
              : 'Игровой роутинг FACEIT выключен'
            : 'Настройки игрового роутинга FACEIT обновлены',
      });
    }
  };

  const runDemoGeminiCalibration = async () => {
    const eligible = state.servers.filter(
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
          lastError: 'Чистые серверы для Google Gemini не найдены. Попробуйте обновить подписку.',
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
  };

  const handleSetGeminiCalibrationSettings = async (enabled: boolean) => {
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
  };

  const handleRunGeminiCalibration = async () => {
    if (isNative) {
      await runAction(() => bridge.runGeminiCalibration());
    } else {
      if (!state.geminiCalibration?.enabled) return;
      await runDemoGeminiCalibration();
    }
  };

  const handleCheckAppUpdate = async () => {
    if (isNative) {
      await runAction(() => bridge.checkAppUpdate());
    } else {
      setState((prev) => ({
        ...prev,
        appUpdate: {
          ...(prev.appUpdate ?? {
            currentVersion: '1.2.0',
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
          currentVersion: prev.appUpdate?.currentVersion ?? '1.2.0',
          latestVersion: '1.2.0',
          updateAvailable: true,
          status: 'available',
          downloadProgress: null,
          downloadedBytes: 0,
          totalBytes: 38_200_000,
          assetName: 'CarbonVPN-v1.1.1-win-x64.zip',
          assetKind: 'portable',
          downloadUrl: 'https://github.com/MisterAnchous/CarbonVPN/releases/tag/v1.1.1',
          releaseUrl: 'https://github.com/MisterAnchous/CarbonVPN/releases/tag/v1.1.1',
          releaseNotes: 'Улучшения стабильности и производительности (демо-режим).',
          publishedAt: new Date().toISOString(),
          checkedAt: new Date().toISOString(),
          error: null,
        },
      }));
    }
  };

  const handleInstallAppUpdate = async () => {
    if (isNative) {
      await runAction(() => bridge.installAppUpdate());
    } else {
      const total = state.appUpdate?.totalBytes || 38_200_000;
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
  };

  const handleOpenReleasePage = (url: string) => {
    if (!url) return;
    if (isNative) {
      void bridge.openReleasePage(url);
    } else {
      window.open(url, '_blank', 'noopener,noreferrer');
    }
  };

  const handlePingTunnelTarget = async (rule: TunnelRule) => {
    const target =
      rule.routeMode === 'PinnedServer'
        ? rule.targetKey
        : rule.routeMode === 'MoscowAuto'
          ? 'MOSCOW-AUTO'
          : rule.routeMode === 'CountryAuto'
            ? `COUNTRY_${(rule.targetKey || state.mainCountryCode).toUpperCase()}`
            : rule.routeMode === 'MainVpn'
              ? `COUNTRY_${state.mainCountryCode.toUpperCase()}`
              : '';
    if (!target) return;
    await handlePingServer(target);
  };

  const handleWindowAction = (action: 'minimize' | 'maximize' | 'close' | 'hideToTray' | 'drag') => {
    if (isNative) {
      void bridge.windowAction(action);
    } else if (action !== 'drag') {
      pushToast({
        kind: 'info',
        message: `Действие окна «${action}» доступно в desktop-приложении`,
      });
    }
  };

  if (!loaded)
    return (
      <div className="loading">
        <div className="flex items-center justify-between">
          <strong>CarbonVPN</strong>
          <button className="icon-btn" onClick={() => handleWindowAction('close')} aria-label="Закрыть">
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
            Не удалось загрузить состояние.{' '}
            <button className="soft" onClick={() => location.reload()}>
              Повторить
            </button>
          </div>
        )}
      </div>
    );
  const activeRadarCount = radarItems.reduce((acc, it) => acc + Math.max(1, it.connectionCount || 1), 0);

  return (
    <PresentationContext.Provider value={presentation}>
      <div className="h-screen w-screen flex flex-col shell text-zinc-100 overflow-hidden">
        <TopBar
          state={state}
          showMode={activeTab !== 'dashboard'}
          isNativeHost={isNative}
          refreshDone={refreshDone}
          isRefreshingSub={profileBusy === "*"}
          busy={!!profileBusy}
          onRefreshSubscription={() => void handleRefreshSubscription()}
          onWindowAction={handleWindowAction}
        />

        <div className="flex-1 flex min-h-0">
          <Sidebar
            activeTab={activeTab}
            onSelectTab={navigate}
            openSubscription={() => {
              setCategory(2);
              navigate('settings');
              mainRef.current?.scrollTo(0, 0);
            }}
            showPing={() => {
              navigate('dashboard');
              requestAnimationFrame(() =>
                document.querySelector('.server-tools')?.scrollIntoView({ block: 'start' }),
              );
            }}
            state={state}
            activeRadarCount={activeRadarCount}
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
                  onRecheckForeignVpn={handleRecheckForeignVpn}
                  onToggleMainVpn={handleToggleMainVpn}
                  onSelectAndConnectServer={handleSelectAndConnectServer}
                  onToggleHotspotLte={handleToggleHotspotLte}
                  onPingServer={handlePingServer}
                  view={dashboardView.current}
                  goRadar={() => { setMonitor('connections'); navigate('radar'); }}
                  goStatistics={() => { setMonitor('statistics'); navigate('radar'); }}
                  goTunnels={() => navigate('tunnels')}
                  goFaceit={() => {
                    setCategory(3);
                    navigate('settings');
                  }}
                  error={powerMessage || (!state.foreignVpn.hasConflict && state.lastError) || ''}
                  onSetFavoriteServers={handleSetFavoriteServers}
                  editSubscription={editSubscription}
                  openProfiles={() => { setCategory(2); navigate('settings'); }}
                  onSetSubscriptionUrl={handleSetSubscriptionUrl}
                  onRefreshSubscription={() => handleRefreshSubscription()}
                />
              )}

              {activeTab === 'tunnels' && (
                <TunnelsView
                  state={state}
                  onSaveTunnel={handleSaveTunnel}
                  onToggleFavorite={handleToggleTunnelFavorite}
                  onToggleHidden={handleToggleTunnelHidden}
                  onReorderTunnels={handleReorderTunnels}
                  onDeleteTunnel={handleDeleteTunnel}
                  onLoadRunningApps={handleLoadRunningApps}
                  onPingTunnelTarget={handlePingTunnelTarget}
                />
              )}

              {activeTab === 'radar' && (
                <div className="space-y-4 pb-8">
                  <h1>Диспетчер</h1>
                  <nav className="categories" aria-label="Разделы диспетчера">
                    {([['connections', 'Соединения'], ['statistics', 'Статистика'], ['dns', 'DNS-запросы']] as const)
                      .map(([id, title]) => <button key={id} aria-current={monitor === id ? 'page' : undefined}
                        onClick={() => setMonitor(id)}>{title}</button>)}
                  </nav>
                  <section key={monitor} className="monitor-content">
                    {monitor === 'connections' && <RadarView
                      state={state}
                      items={radarItems}
                      onRefreshRadar={handleRefreshRadar}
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
                  onSetAutostart={handleSetAutostart}
                  onSetChromeCompatibility={(enabled) => {
                    if (isNative) void runAction(() => bridge.setChromeCompatibility(enabled));
                    else setState((prev) => ({ ...prev, chromeCompatibilityEnabled: enabled }));
                  }}
                  onSetAutoPing={handleSetAutoPing}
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

        <ToastStack
          toasts={toasts.filter(
            (t) =>
              !(state.lastError && t.message.includes(state.lastError)) && t.message !== powerMessage,
          )}
          onDismiss={dismissToast}
        />
      </div>
    </PresentationContext.Provider>
  );
};

export default App;
