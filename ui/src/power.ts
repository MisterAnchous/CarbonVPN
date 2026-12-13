import { useLayoutEffect, useRef } from 'react';
import type { AppStateSnapshot } from './types';

export function connection(state: AppStateSnapshot) {
  if (state.guardEnabled && state.guardState !== 'connected') {
    if (state.guardState === 'checking' && state.coreRunning)
      return { mode: 'pending', label: 'Проверяем VPN', action: 'Проверяем соединение' };
    return {
      mode: 'blocked',
      label: state.guardState === 'error' ? 'Проверьте защиту' : 'Интернет заблокирован',
      action: !state.coreRunning || !state.mainVpnEnabled ? 'Включить VPN' : 'Выбрать сервер',
    };
  }
  if (!state.coreRunning)
    return {
      mode: 'stopped',
      label: 'VPN выключен',
      action: state.mainVpnEnabled ? 'Включить VPN' : 'Запустить только туннели',
    };
  if (state.mainBlocked)
    return { mode: 'blocked', label: 'Трафик заблокирован', action: 'Выбрать сервер' };
  if (state.mainDirect && state.mainVpnEnabled)
    return { mode: 'direct', label: 'Трафик идёт напрямую', action: 'Выбрать сервер' };
  if (!state.mainVpnEnabled)
    return { mode: 'tunnelsOnly', label: 'Только туннели', action: 'Включить основной VPN' };
  if (state.mainConfirmed === false)
    return { mode: 'pending', label: 'Проверяем выход', action: 'Перейти в «Только туннели»' };
  return { mode: 'mainOn', label: 'VPN включён',
    action: state.guardEnabled ? 'Отключить VPN и заблокировать интернет' : 'Перейти в «Только туннели»' };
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
