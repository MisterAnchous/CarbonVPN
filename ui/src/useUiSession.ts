import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { bridge, type TunnelDraftState } from './bridge';
import type { NavTabId } from './types';
import type { usePresentation } from './motion';

export function useUiSession(
  presentation: ReturnType<typeof usePresentation>,
  hasDeepLink: boolean,
  isInitialLoading: boolean,
) {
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
  const uiReadySentRef = useRef(false);
  const [activeTab, setActiveTab] = useState<NavTabId>('dashboard');
  const activeTabRef = useRef(activeTab);
  activeTabRef.current = activeTab;
  const [direction, setDirection] = useState(1);
  const navigate = useCallback((tab: NavTabId) => {
    const current = activeTabRef.current;
    if (tab === current) return;
    if (current === 'dashboard') scroll.current = mainRef.current?.scrollTop ?? 0;
    const order = ['dashboard', 'tunnels', 'radar', 'game', 'vps', 'settings'];
    setDirection(order.indexOf(tab) > order.indexOf(current) ? 1 : -1);
    setActiveTab(tab);
  }, []);
  useLayoutEffect(() => {
    mainRef.current?.scrollTo(0, activeTab === 'dashboard' ? scroll.current : 0);
  }, [activeTab]);

  // Restore in-memory UI session (tab, scroll, unfinished tunnel editor draft) after deep sleep.
  useEffect(() => {
    if (!isNative || !presentation.ready || sessionRestoredRef.current) return;
    sessionRestoredRef.current = true;
    const saved = presentation.initialSession;
    if (saved) {
      if (saved.activeTab) setActiveTab(saved.activeTab);
      if (saved.monitorTab) setMonitor(saved.monitorTab);
      if (typeof saved.settingsCategory === 'number') {
        setCategory(Math.max(0, Math.min(6, saved.settingsCategory)));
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

  const hasActiveModalBlocker = modalBlockerCount > 0 || hasDeepLink;

  const draft = useRef(tunnelDraft);
  const lastSync = useRef<{ payload: string } | null>(null);
  const retryTimer = useRef<number | undefined>(undefined);
  useEffect(() => () => {
    lastSync.current = null;
    window.clearTimeout(retryTimer.current);
  }, []);

  const canSync = isNative && presentation.supportsSessionSync && sessionReady;

  useLayoutEffect(() => {
    draft.current = tunnelDraft;
  }, [tunnelDraft]);

  const flushSession = useCallback(() => {
    if (!canSync) return;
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
      tunnelDraft: draft.current,
      hasActiveModalBlocker,
    };
    const request = { payload: JSON.stringify(payload) };
    if (lastSync.current?.payload === request.payload) return;
    window.clearTimeout(retryTimer.current);
    const send = async (retry: boolean) => {
      lastSync.current = request;
      try {
        await bridge.syncUiSessionState(payload);
      } catch {
        if (lastSync.current !== request) return;
        lastSync.current = null;
        // Allow one unattended retry. A newer edit or an explicit flush takes precedence.
        if (retry) {
          retryTimer.current = window.setTimeout(() => {
            if (draft.current === payload.tunnelDraft) void send(false);
          }, 350);
        }
      }
    };
    void send(true);
  }, [canSync, monitor, category, hasActiveModalBlocker]);

  useEffect(() => {
    flushSession();
    window.addEventListener('pagehide', flushSession);
    return () => window.removeEventListener('pagehide', flushSession);
  }, [activeTab, presentation.visible, flushSession]);

  useEffect(() => {
    if (!canSync) return;
    if (!tunnelDraft) {
      flushSession();
      return;
    }
    const timer = window.setTimeout(flushSession, 120);
    return () => window.clearTimeout(timer);
  }, [canSync, tunnelDraft, flushSession]);

  // Prefer the first painted frame. WebView2 can pause frames even when restored and laid out.
  useEffect(() => {
    if (!isNative || isInitialLoading || !presentation.ready || !sessionReady || uiReadySentRef.current) return;
    let frame = 0, timer = 0;
    function cancel() {
      cancelAnimationFrame(frame);
      window.clearTimeout(timer);
    }
    function checkLayout(final = false) {
      if (uiReadySentRef.current) return;
      const view = mainRef.current;
      const hasSize = view?.isConnected && view.clientWidth && view.clientHeight;
      if (hasSize && getComputedStyle(document.body).getPropertyValue('--carbon-ui').trim()) {
        cancel();
        uiReadySentRef.current = true;
        void bridge.notifyUiReady();
        return;
      }
      // A minimized WebView can report a zero viewport and pause frame callbacks.
      // Retry on restoration, retaining the deadline for a genuinely broken layout.
      if (final && presentation.visible && !document.hidden && window.innerWidth && window.innerHeight)
        bridge.notifyUiFailed();
    }
    function schedule() {
      cancel();
      if (uiReadySentRef.current) return;
      frame = requestAnimationFrame(() => { frame = requestAnimationFrame(() => checkLayout()); });
      timer = window.setTimeout(() => checkLayout(true), 750);
    }
    schedule();
    window.addEventListener('resize', schedule);
    document.addEventListener('visibilitychange', schedule);
    return () => {
      cancel();
      window.removeEventListener('resize', schedule);
      document.removeEventListener('visibilitychange', schedule);
    };
  }, [isNative, isInitialLoading, presentation.ready, presentation.visible, sessionReady]);

  return {
    activeTab, setActiveTab, navigate, direction, mainRef, dashboardView,
    category, setCategory, monitor, setMonitor, tunnelDraft, setTunnelDraft,
    adjustModalBlocker, flushSession,
  };
}
