import { useCallback, useEffect, useRef, useState } from 'react';
import type { ToastItem } from './components/ToastStack';
import type { ToastMessage } from './types';

export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastTimersRef = useRef<Map<string, number>>(new Map());
  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      timers.forEach((timerId) => window.clearTimeout(timerId));
      timers.clear();
    };
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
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
      const next = prev.filter((item) => item.message !== message);
      next.push({ kind, message, id });
      return next.slice(-3);
    });
  }, []);

  useEffect(() => {
    const timers = toastTimersRef.current;
    for (const [id, timer] of timers) {
      if (!toasts.some((item) => item.id === id)) {
        window.clearTimeout(timer);
        timers.delete(id);
      }
    }
    for (const { id, kind } of toasts) {
      if (timers.has(id)) continue;
      const duration = kind === 'error' ? 5000 : kind === 'warning' ? 4500 : 3500;
      timers.set(id, window.setTimeout(() => dismissToast(id), duration));
    }
  }, [toasts, dismissToast]);

  const showError = useCallback((message: string) => pushToast({ kind: 'error', message }), [pushToast]);
  return { toasts, pushToast, dismissToast, showError };
}
