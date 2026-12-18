import { useLayoutEffect, useRef } from 'react';
import { translate } from './i18n';
import type { AppStateSnapshot } from './types';

export function connection(state: AppStateSnapshot) {
  if (state.waitingForNetwork && !state.coreRunning)
    return {
      mode: 'pending',
      label: translate('recovery.offline'),
      action: translate('recovery.cancelStart'),
    };
  if (state.guardEnabled && state.guardState !== 'connected') {
    if (state.guardState === 'checking' && state.coreRunning)
      return {
        mode: 'pending',
        label: translate('power.checkingVpn'),
        action: translate('power.checkingConnection'),
      };
    return {
      mode: 'blocked',
      label:
        state.guardState === 'error'
          ? translate('power.checkGuard')
          : translate('power.internetBlocked'),
      action:
        !state.coreRunning || !state.mainVpnEnabled
          ? translate('power.enableVpn')
          : translate('power.chooseServer'),
    };
  }
  if (!state.coreRunning)
    return {
      mode: 'stopped',
      label: translate('power.vpnOff'),
      action: state.mainVpnEnabled
        ? translate('power.enableVpn')
        : translate('power.startTunnelsOnly'),
    };
  if (state.mainBlocked)
    return {
      mode: 'blocked',
      label: translate('power.trafficBlocked'),
      action: translate('power.chooseServer'),
    };
  if (state.mainDirect && state.mainVpnEnabled)
    return {
      mode: 'direct',
      label: translate('power.trafficDirect'),
      action: translate('power.chooseServer'),
    };
  if (!state.mainVpnEnabled)
    return {
      mode: 'tunnelsOnly',
      label: translate('power.tunnelsOnly'),
      action: translate('power.enableMainVpn'),
    };
  const health = state.routeHealth?.find(h => h.group === 'MAIN-VPN');
  if (health && health.state !== 'verified')
    return {
      mode: 'pending', label: translate(health.state === 'empty' ? 'recovery.blocked' : `recovery.${health.state}`),
      action: translate('simple.stop'),
    };
  if (state.mainConfirmed === false)
    return {
      mode: 'pending',
      label: translate('power.verifyingExit'),
      action: translate('power.switchToTunnelsOnly'),
    };
  return {
    mode: 'mainOn',
    label: translate('power.vpnOn'),
    action: state.guardEnabled
      ? translate('power.disableVpnBlockInternet')
      : translate('power.switchToTunnelsOnly'),
  };
}

// Compare confirmed snapshots, never pointer events. Mounting the dashboard,
// resuming from the tray and repeated telemetry must not replay a connection.
export function usePowerFeedback(state: AppStateSnapshot, enabled: boolean, failure: number) {
  const { mode } = connection(state);
  const node = state.activeMainNode;
  const error = state.lastError;
  const previous = useRef({ mode, node, failure, error, enabled });
  useLayoutEffect(() => {
    const old = previous.current;
    previous.current = { mode, node, failure, error, enabled };
    if (!enabled || !old.enabled) return;
    if (mode === 'pending') return;
    const failed = (mode === 'blocked' && old.mode !== mode) || old.failure !== failure || (error && old.error !== error);
    if (!failed && mode === old.mode && (mode !== 'mainOn' || node === old.node)) return;

    document
      .getAnimations()
      .filter((a) => a.id === 'power')
      .forEach((a) => a.cancel());
    const play = (selector: string, frames: Keyframe[], duration: number) => {
      const el = document.querySelector(selector);
      if (!el) return;
      el.animate(frames, { duration, easing: 'cubic-bezier(.22,.75,.3,1)', id: 'power' });
    };
    if (failed || mode === 'stopped') {
      play(
        '.power-wave',
        [
          { opacity: 0.8, scale: failed ? 0.97 : 1.06, borderColor: failed ? '#f87171' : '#a1a1aa' },
          { opacity: 0, scale: failed ? 1.08 : 0.46, borderColor: failed ? '#f87171' : '#71717a' },
        ],
        350,
      );
      return;
    }
    play(
      '.carbon-dial > .lucide-power',
      [
        { scale: 0.93, opacity: 0.65 },
        { scale: 1, opacity: 1 },
      ],
      220,
    );
    if (mode === 'mainOn') {
      play(
        '[data-shield-check]',
        [
          { strokeDasharray: '1', strokeDashoffset: 1 },
          { strokeDasharray: '1', strokeDashoffset: 0 },
        ],
        480,
      );
      play(
        '[data-testid="active-server-indicator"] svg path',
        [
          { strokeDasharray: '22', strokeDashoffset: 22 },
          { strokeDasharray: '22', strokeDashoffset: 0 },
        ],
        410,
      );
    }
  }, [mode, node, failure, error, enabled]);
}
