import { serverId } from './utils/servers';
import { useEffect, useSyncExternalStore } from 'react';
import { Radar, X, LoaderCircle, RotateCcw } from 'lucide-react';
import { bridge } from './bridge';
import { translate, useI18n } from './i18n';
import type { PingProgress, ServerNodeDto } from './types';
type Row = 'queued' | 'active' | number | null;
const CATALOG_RELOAD_REASONS = new Set([
  'Список серверов обновлён',
  'Server list updated',
  '节点列表已更新',
]);
const isCatalogReloadReason = (reason?: string | null) =>
  !!reason && CATALOG_RELOAD_REASONS.has(reason);
const listeners = new Map<string, Set<() => void>>();
const rows = new Map<string, Row>();
const measuredAt = new Map<string, string>();
export const pingTime = (id: string) => measuredAt.get(id);
const subscribers = new Set<() => void>();
let current: PingProgress | null = null;
let targets: string[] = [];
let demoTimer = 0;
let dismissed = '';
const busy = (run: PingProgress | null) =>
  !!run && ['preparing', 'running', 'cancelling'].includes(run.phase);
function notify(...keys: string[]) {
  for (const k of keys) listeners.get(k)?.forEach((fn) => fn());
  subscribers.forEach((fn) => fn());
}
function clear() {
  const old = [...rows.keys()];
  rows.clear();
  measuredAt.clear();
  current = null;
  targets = [];
  notify(...old);
}
function accept(p: PingProgress, restore = false) {
  if (!p || p.runId === dismissed || (!restore && current?.runId !== p.runId)) return;
  if (current?.runId === p.runId && current.sequence >= p.sequence) return;
  if (restore && current && p.runId !== current.runId) return;
  const changed = new Set<string>();
  if (p.targets) {
    targets = p.targets;
    for (const name of targets) {
      rows.set(name, 'queued');
      changed.add(name);
    }
  }
  for (const name of p.active) {
    if (rows.get(name) !== 'active') {
      rows.set(name, 'active');
      changed.add(name);
    }
  }
  const received = restore ? '' : new Date().toISOString();
  for (const result of p.results) {
    if (received && result.pingMs) measuredAt.set(result.name, received);
    else measuredAt.delete(result.name);
    rows.set(result.name, result.pingMs ?? null);
    changed.add(result.name);
  }
  if (!busy(p)) {
    for (const name of targets)
      if (typeof rows.get(name) === 'string' || isCatalogReloadReason(p.reason)) {
        rows.delete(name);
        changed.add(name);
      }
  }
  current = { ...p, phase: current?.phase === 'cancelling' && busy(p) ? 'cancelling' : p.phase };
  notify(...changed);
}
export function usePingEvents(servers: ServerNodeDto[], updatedAt?: string | null) {
  // Only deltas absent from a newer catalog snapshot should override the host.
  useEffect(() => {
    if (!bridge.isNativeHost || busy(current)) return;
    for (const node of servers) {
      const result = rows.get(serverId(node));
      if (typeof result === 'number' || (result === null && node.pingMs)) {
        rows.delete(serverId(node));
        notify(serverId(node));
      }
    }
  }, [servers]);
  useEffect(() => {
    if (current && !busy(current) && !isCatalogReloadReason(current.reason)) {
      dismissed = current.runId;
      clear();
    }
  }, [updatedAt]);
  useEffect(() => {
    if (!bridge.isNativeHost) return;
    const unsubscribe = bridge.onPing(accept);
    const restore = () => {
      void bridge
        .getPingRunStatus()
        .then((p) => {
          if (p) accept(p, true);
        })
        .catch(() => {});
    };
    restore();
    const visible = bridge.onPresentation((p) => {
      if (p.visible) restore();
    });
    return () => {
      unsubscribe();
      visible();
    };
  }, []);
}
export function clearPing(name: string) {
  if (!busy(current)) {
    rows.delete(name);
    measuredAt.delete(name);
    notify(name);
  }
}
export function usePingRow(name: string) {
  return useSyncExternalStore(
    (fn) => {
      const set = listeners.get(name) ?? new Set();
      set.add(fn);
      listeners.set(name, set);
      return () => {
        set.delete(fn);
        if (!set.size) listeners.delete(name);
      };
    },
    () => rows.get(name),
  );
}
function useRun() {
  return useSyncExternalStore(
    (fn) => {
      subscribers.add(fn);
      return () => {
        subscribers.delete(fn);
      };
    },
    () => current,
  );
}
// Open the game list immediately. If another list is in progress, share its
// results and queue only the missing servers while the picker remains open.
export function pingGameList(names: string[]) {
  if (!busy(current)) {
    void startPing(names);
    return;
  }
  const inFlight = new Set(targets);
  const missing = names.filter(name => !inFlight.has(name));
  if (!missing.length) return;
  let cancelled = false;
  const resume = () => {
    if (busy(current)) return;
    subscribers.delete(resume);
    const completed = current;
    if (completed?.phase === 'finished') queueMicrotask(() => {
      if (!cancelled && current === completed) void startPing(missing, true);
    });
  };
  subscribers.add(resume);
  return () => { cancelled = true; subscribers.delete(resume); };
}

export async function startPing(names: string[], append = false) {
  if (!names.length || busy(current)) return;
  const id = crypto.randomUUID();
  const initial: PingProgress = {
    runId: id,
    sequence: -1,
    phase: 'preparing',
    total: names.length,
    done: 0,
    answered: 0,
    active: [],
    results: [],
    targets: names,
  };
  if (append) current = null;
  else clear();
  for (const name of names) measuredAt.delete(name);
  accept(initial, true);
  try {
    if (bridge.isNativeHost) {
      await bridge.startPingRun(id, names);
      return;
    }
    // Local demonstration only. Native timing and results always come from the host.
    let index = 0,
      answered = 0,
      sequence = 0;
    function tick() {
      if (current?.runId !== id || !busy(current)) return;
      const results = names.slice(index, index + 3).map((name, i) => ({
        name,
        pingMs: (index + i) % 17 === 9 ? null : 24 + (((index + i) * 13) % 84),
      }));
      index += results.length;
      answered += results.filter((x) => x.pingMs).length;
      accept({
        runId: id,
        sequence: ++sequence,
        total: names.length,
        done: index,
        answered,
        results,
        active: names.slice(index, index + 10),
        phase: index === names.length ? 'finished' : 'running',
      });
      if (index < names.length) demoTimer = window.setTimeout(tick, 230);
    }
    demoTimer = window.setTimeout(tick, 180);
  } catch (e) {
    if (current?.runId === id)
      accept({
        ...current,
        sequence: current.sequence + 1,
        phase: 'failed',
        reason: (e as Error).message,
      });
  }
}
async function cancel() {
  const run = current;
  if (!run || !busy(run)) return;
  current = { ...run, phase: 'cancelling' };
  notify();
  if (!bridge.isNativeHost) {
    window.clearTimeout(demoTimer);
    accept({
      ...run,
      targets: undefined,
      sequence: run.sequence + 1,
      phase: 'cancelled',
      reason: translate('ping.cancelled'),
    });
    return;
  }
  try {
    await bridge.cancelPingRun(run.runId);
  } catch {
    if (current?.runId === run.runId && busy(current)) {
      current = { ...current, phase: 'running', reason: translate('ping.retryCancel') };
      notify();
    }
  }
}
export function PingBadge({ go }: { go: () => void }) {
  const { t } = useI18n();
  const p = useRun();
  return p && busy(p) ? (
    <button
      className="ping-badge"
      onClick={go}
      aria-label={t('ping.badgeAria', { done: p.done, total: p.total })}
    >
      <span>{t('ping.badgeTitle')}</span>
      <b>{Math.floor((100 * p.done) / p.total)}%</b>
      <span className="run-track">
        <i style={{ transform: `scaleX(${p.done / p.total})` }} />
      </span>
    </button>
  ) : null;
}
export function PingButton({ names, filtered }: { names: string[]; filtered: boolean }) {
  const { t } = useI18n();
  const p = useRun();
  if (busy(p))
    return (
      <button className="soft" disabled={p?.phase === 'cancelling'} onClick={cancel}>
        <X size={15} />
        {p?.phase === 'cancelling' ? t('ping.cancelling') : t('ping.cancel')}
      </button>
    );
  const retry =
    p?.phase === 'finished' && p.answered < p.done ? names.filter((n) => rows.get(n) === null) : [];
  return (
    <div className="ping-actions">
      <button className="soft" onClick={() => startPing(names)} disabled={!names.length}>
        <Radar size={17} />
        {filtered ? t('ping.pingFiltered') : t('ping.pingAll')} · {names.length}
      </button>
      {retry.length > 0 && (
        <button
          className="soft"
          aria-label={t('ping.retryNoReplyAria')}
          title={t('ping.retryNoReplyTitle', { count: retry.length })}
          onClick={() => startPing(retry)}
        >
          <RotateCcw size={15} />
        </button>
      )}
    </div>
  );
}
export function PingPanel() {
  const { t } = useI18n();
  const p = useRun();
  if (!p) return null;
  if (!busy(p)) {
    if (p.phase !== 'failed') return null;
    return (
      <div role="alert" className="run-panel flex items-center">
        {p.reason || t('ping.failedDefault')}
        <button
          className="ml-auto"
          aria-label={t('common.close')}
          onClick={() => {
            dismissed = p.runId;
            current = null;
            notify();
          }}
        >
          <X size={16} />
        </button>
      </div>
    );
  }
  return (
    <div className="run-panel">
      <div className="flex items-center gap-2 flex-wrap">
        <LoaderCircle size={14} className="animate-spin" />
        <strong>
          {p.phase === 'preparing'
            ? t('ping.preparing')
            : p.reason || t('ping.checkedProgress', { done: p.done, total: p.total })}
        </strong>
        {p.phase !== 'preparing' && (
          <span>
            {t('ping.statsLine', {
              answered: p.answered,
              failed: p.done - p.answered,
              active: p.active.length,
            })}
          </span>
        )}
        <b className="ml-auto">{Math.floor((100 * p.done) / p.total)}%</b>
      </div>
      <div
        className="run-track"
        role="progressbar"
        aria-label={t('ping.progressAria')}
        aria-valuenow={p.done}
        aria-valuemax={p.total}
      >
        <i style={{ transform: `scaleX(${p.done / p.total})` }} />
      </div>
    </div>
  );
}
