import { useCallback, useRef, useState, type Dispatch, type RefObject, type SetStateAction } from 'react';
import { bridge } from './bridge';
import { translate } from './i18n';
import type { AppStateSnapshot, ConnectionMode, ToastMessage } from './types';

export function useConnection(
  stateRef: RefObject<AppStateSnapshot>,
  setState: Dispatch<SetStateAction<AppStateSnapshot>>,
  pushToast: (toast: ToastMessage) => void,
  runAction: (command: () => Promise<AppStateSnapshot>) => Promise<boolean>,
) {
  const isNative = bridge.isNativeHost;
  const [powerMessage, setPowerMessage] = useState('');
  const [powerError, setPowerError] = useState(0);
  const [isBusyCore, setIsBusyCore] = useState(false);
  const coreOpInFlightRef = useRef(false);
  const cancelInFlight = useRef(false);

  const runExclusive = useCallback(async (operation: () => Promise<void>) => {
    if (coreOpInFlightRef.current || cancelInFlight.current) return;
    coreOpInFlightRef.current = true;
    setIsBusyCore(true);
    try {
      await operation();
    } finally {
      coreOpInFlightRef.current = false;
      setIsBusyCore(false);
    }
  }, []);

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
    await runExclusive(async () => {
      if (isNative) {
        const current = stateRef.current;
        if ((current.guardEnabled || current.simpleMode) && !current.mainVpnEnabled && !(await runPower(() => bridge.toggleMainVpn(true)))) return;
        await runPower(() => bridge.startCore(bypassForeignCheck));
      } else {
        setState((prev) => ({
          ...prev,
          coreRunning: true,
          mainVpnEnabled: prev.guardEnabled || !!prev.simpleMode || prev.mainVpnEnabled,
          guardState: prev.guardEnabled ? 'connected' : 'off',
          connectedSinceUtc: prev.mainVpnEnabled
            ? (prev.connectedSinceUtc ?? new Date().toISOString())
            : null,
          foreignVpn: bypassForeignCheck ? { ...prev.foreignVpn, hasConflict: false } : prev.foreignVpn,
        }));
        pushToast({ kind: 'success', message: translate('app.demo.coreStarted') });
      }
    });
  }, [isNative, pushToast, runExclusive, runPower, stateRef]);

  const handleStopCore = useCallback(async () => {
    const current = stateRef.current;
    // A native start can still be waiting for Windows or a provider. Stopping
    // must reach the controller while that command is in flight.
    if (isNative && !current.coreRunning && (current.starting || current.waitingForNetwork)) {
      if (cancelInFlight.current) return;
      cancelInFlight.current = true;
      try { await runPower(() => bridge.stopCore()); }
      finally { cancelInFlight.current = false; }
      return;
    }
    await runExclusive(async () => {
      if (isNative) {
        await runPower(() => bridge.stopCore());
      } else {
        setState((prev) => ({
          ...prev,
          coreRunning: false,
          waitingForNetwork: false,
          starting: false,
          guardState: prev.guardEnabled ? 'locked' : 'off',
          connectedSinceUtc: null,
        }));
        pushToast({ kind: 'info', message: translate('app.demo.coreStopped') });
      }
    });
  }, [isNative, pushToast, runExclusive, runPower, stateRef]);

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

  const handleToggleMainVpn = useCallback(async (...args: [true] | [false, boolean]) => {
    const [enabled] = args;
    if (isNative) {
      await runExclusive(async () => {
        await runPower(() => bridge.toggleMainVpn(...args));
      });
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
  }, [isNative, pushToast, runExclusive, runPower, stateRef]);

  const handleSelectAndConnectServer = useCallback(async (countryCode: string, serverName: string) => {
    const normalizedCode = countryCode.toUpperCase();
    if (isNative) {
      await runExclusive(async () => {
        const next = await runPower(() => bridge.selectMainCountry(normalizedCode, serverName));
        if (next && !next.coreRunning) {
          if (next.guardEnabled && !next.mainVpnEnabled) {
            const toggled = await runPower(() => bridge.toggleMainVpn(true));
            if (!toggled) return;
          }
          await runPower(() => bridge.startCore(false));
        }
      });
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
  }, [isNative, pushToast, runExclusive, runPower, stateRef]);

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

  const handleSetConnectionMode = useCallback(async (
    mode: ConnectionMode,
    startCore = false,
    bypassForeignCheck = false,
  ) => {
    const current = stateRef.current;
    const needsBusy = startCore || current.coreRunning;
    const applyMode = async () => {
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
    };
    await runExclusive(applyMode);
  }, [isNative, pushToast, runAction, runExclusive, runPower, stateRef]);

  return {
    powerMessage, powerError, isBusyCore, handleStartCore, handleStopCore, handleRecheckForeignVpn,
    handleToggleMainVpn, handleSelectAndConnectServer, handleToggleHotspotLte, handleSetConnectionMode,
  };
}
