import { ArrowDown, ArrowUp } from 'lucide-react';
import React, { useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react';
import { useI18n } from '../i18n';
import { formatSpeed, formatBytes } from '../utils/formatters';
import { usePresentationState } from '../motion';
import { bridge } from '../bridge';
import type { Telemetry, AppStateSnapshot } from '../types';

type Sample = { time: number; down: number; up: number };
type TrafficRates = Pick<
  Telemetry,
  'sampledAt' | 'uploadSpeedBps' | 'downloadSpeedBps' | 'totalUploadBytes' | 'totalDownloadBytes'
>;
type TrafficStoreSnapshot = {
  history: Sample[];
  latest: TrafficRates | null;
};

const listeners = new Set<() => void>();
let storeSnapshot: TrafficStoreSnapshot = { history: [], latest: null };

function publish(nextHistory: Sample[], nextLatest: TrafficRates | null) {
  storeSnapshot = { history: nextHistory, latest: nextLatest };
  listeners.forEach((fn) => fn());
}

export function recordTraffic(value: Partial<TrafficRates>) {
  const prev = storeSnapshot.latest;
  const merged: TrafficRates = {
    sampledAt: value.sampledAt ?? prev?.sampledAt ?? null,
    uploadSpeedBps: value.uploadSpeedBps ?? prev?.uploadSpeedBps ?? 0,
    downloadSpeedBps: value.downloadSpeedBps ?? prev?.downloadSpeedBps ?? 0,
    totalUploadBytes: value.totalUploadBytes ?? prev?.totalUploadBytes ?? 0,
    totalDownloadBytes: value.totalDownloadBytes ?? prev?.totalDownloadBytes ?? 0,
  };
  const time = value.sampledAt;
  const history = storeSnapshot.history;
  const nextHistory =
    time && time > (history.at(-1)?.time ?? 0)
      ? [
          ...history.filter((p) => time - p.time <= 60000),
          { time, down: merged.downloadSpeedBps, up: merged.uploadSpeedBps },
        ]
      : history;
  publish(nextHistory, merged);
}

export function useTrafficSession(running: boolean) {
  useEffect(() => {
    if (!running) {
      publish([], null);
      return;
    }
    if (!bridge.isNativeHost) {
      // Fixed example only in the labelled browser demo.
      const now = Date.now();
      publish(
        [
          2, 4, 4, 8, 7, 5, 4, 6, 9, 15, 12, 10, 6, 4, 3, 5, 9, 8, 8, 11, 6, 5, 4, 6, 12, 11, 6, 4, 5, 7,
          10,
        ].map((v, i, a) => ({
          time: now - (30 - i) * 2000,
          down: v * 175000,
          up: a[(i + 7) % 31] * 40000,
        })),
        null,
      );
    }
  }, [running]);
}

export const Traffic = React.memo(function Traffic({
  state,
  open,
  upload = false,
}: {
  state: AppStateSnapshot;
  open: () => void;
  upload?: boolean;
}) {
  const { t, language, locale } = useI18n();
  const { history: points, latest: liveTelemetry } = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => {
        listeners.delete(cb);
      };
    },
    () => storeSnapshot,
  );
  const id = useId(),
    path = useRef<SVGGElement>(null);
  const { enabled, visible } = usePresentationState();
  const key = upload ? 'up' : 'down';
  const [cursor, setCursor] = useState<number | null>(null);
  const [stale, setStale] = useState(false);
  const latest = points.at(-1)?.time ?? 0;
  const prev = useRef({ time: 0, max: 0 });
  const peak = Math.max(1, ...points.map((p) => p[key]));
  const max = Math.max(peak, latest === prev.current.time ? prev.current.max : prev.current.max * 0.85);
  useLayoutEffect(() => {
    const dt = latest - prev.current.time;
    if (enabled && dt > 0 && dt < 5500 && peak > 1)
      path.current?.animate([{ translate: dt / 600 + '% 0' }, { translate: '0 0' }], {
        duration: 380,
        easing: 'ease-out',
      });
    prev.current = { time: latest, max };
  }, [latest, enabled, max, peak]);
  useEffect(() => {
    if (!visible || !latest || !bridge.isNativeHost) return;
    const remaining = 6000 - (Date.now() - latest);
    setStale(remaining <= 0);
    const t = setTimeout(() => setStale(true), Math.max(0, remaining));
    return () => clearTimeout(t);
  }, [latest, visible]);
  const coords = points.map((p) => ({ x: 300 - (latest - p.time) / 200, y: 44 - (39 * p[key]) / max }));
  let line = '',
    area = '';
  coords.forEach(({ x, y }, i) => {
    const a = coords[i - 1];
    if (!a || x - a.x > 26) {
      if (a) area += 'L' + a.x + ' 47Z';
      area += 'M' + x + ' 47L' + x + ' ' + y;
      line += 'M' + x + ' ' + y;
    } else {
      const segment =
        ' C' + (a.x + x) / 2 + ' ' + a.y + ' ' + (a.x + x) / 2 + ' ' + y + ' ' + x + ' ' + y;
      line += segment;
      area += segment;
    }
  });
  if (coords.length) area += 'L300 47Z';
  const index =
    cursor === null
      ? -1
      : points.reduce(
          (best, p, i) => (Math.abs(p.time - cursor) < Math.abs(points[best].time - cursor) ? i : best),
          0,
        );
  const point = points[index],
    pos = coords[index];
  const label = upload ? t('traffic.upload') : t('traffic.download');
  const speedBps = liveTelemetry
    ? upload
      ? liveTelemetry.uploadSpeedBps
      : liveTelemetry.downloadSpeedBps
    : state[upload ? 'uploadSpeedBps' : 'downloadSpeedBps'];
  const totalBytes =
    (liveTelemetry
      ? upload
        ? liveTelemetry.totalUploadBytes
        : liveTelemetry.totalDownloadBytes
      : undefined) || state[upload ? 'totalUploadBytes' : 'totalDownloadBytes'];
  const speed =
    state.coreRunning && !stale && points.length
      ? formatSpeed(speedBps, language)
      : '—';
  const Icon = upload ? ArrowUp : ArrowDown;
  return (
    <div
      className={'material traffic ' + key}
      tabIndex={0}
      role="button"
      title={t('traffic.openStatsTitle')}
      onClick={open}
      aria-label={t('traffic.ariaLabel', { label, speed })}
      onMouseMove={(e) => {
        const box = e.currentTarget.getBoundingClientRect();
        setCursor(latest - 60000 * (1 - (e.clientX - box.left) / box.width));
      }}
      onMouseLeave={() => setCursor(null)}
      onFocus={() => setCursor(latest)}
      onBlur={() => setCursor(null)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); return; }
        if (e.key === 'Escape') setCursor(null);
        if (points.length && ['ArrowLeft', 'ArrowRight'].includes(e.key)) {
          e.preventDefault();
          setCursor(
            points[
              Math.min(
                points.length - 1,
                Math.max(0, (index < 0 ? points.length - 1 : index) + (e.key === 'ArrowLeft' ? -1 : 1)),
              )
            ].time,
          );
        }
      }}
    >
      <div className="traffic-label">
        <Icon size={15} />
        {label}
        <span>
          {state.coreRunning
            ? formatBytes(totalBytes, language)
            : '—'}
        </span>
      </div>
      <strong>{speed}</strong>
      {state.coreRunning && (
        <svg viewBox="0 0 300 48" preserveAspectRatio="none" aria-hidden>
          <defs>
            <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
              <stop stopColor="currentColor" stopOpacity=".33" />
              <stop offset="1" stopColor="currentColor" stopOpacity=".018" />
            </linearGradient>
          </defs>
          <g ref={path}>
            <path d={area} fill={'url(#' + id + ')'} />
            <path
              d={line}
              fill="none"
              stroke="currentColor"
              strokeWidth="1.7"
              vectorEffect="non-scaling-stroke"
            />
          </g>
          {pos && <path d={'M' + pos.x + ' 0V47'} stroke="currentColor" opacity=".8" />}
        </svg>
      )}
      {state.coreRunning && point && (
        <output style={{ left: 'clamp(74px,' + pos.x / 3 + '%,100% - 74px)' }}>
          {formatSpeed(point[key], language)} · {new Date(point.time).toLocaleTimeString(locale)}
        </output>
      )}
    </div>
  );
});
