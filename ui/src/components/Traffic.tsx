import { ArrowDown, ArrowUp } from 'lucide-react';
import { useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from 'react';
import { formatSpeed, formatBytes } from '../utils/formatters';
import { usePresentationState } from '../motion';
import { bridge } from '../bridge';
import type { Telemetry, AppStateSnapshot } from '../types';

type Sample = { time: number; down: number; up: number };
const listeners = new Set<() => void>();
let history: Sample[] = [];
function update(next: Sample[]) {
  history = next;
  listeners.forEach((fn) => fn());
}
export function recordTraffic(value: Telemetry) {
  const time = value.sampledAt;
  if (!time || time <= (history.at(-1)?.time ?? 0)) return;
  update([
    ...history.filter((p) => time - p.time <= 60000),
    { time, down: value.downloadSpeedBps, up: value.uploadSpeedBps },
  ]);
}
export function useTrafficSession(running: boolean) {
  useEffect(() => {
    if (!running) {
      update([]);
      return;
    }
    if (!bridge.isNativeHost) {
      // Fixed example only in the labelled browser demo.
      const now = Date.now();
      update(
        [
          2, 4, 4, 8, 7, 5, 4, 6, 9, 15, 12, 10, 6, 4, 3, 5, 9, 8, 8, 11, 6, 5, 4, 6, 12, 11, 6, 4, 5, 7,
          10,
        ].map((v, i, a) => ({
          time: now - (30 - i) * 2000,
          down: v * 175000,
          up: a[(i + 7) % 31] * 40000,
        })),
      );
    }
  }, [running]);
}

export function Traffic({ state, open, upload = false }: { state: AppStateSnapshot; open: () => void; upload?: boolean }) {
  const points = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => {
        listeners.delete(cb);
      };
    },
    () => history,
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
  const label = upload ? 'Отдача' : 'Скачивание';
  const speed =
    state.coreRunning && !stale && points.length
      ? formatSpeed(state[upload ? 'uploadSpeedBps' : 'downloadSpeedBps'])
      : '—';
  const Icon = upload ? ArrowUp : ArrowDown;
  return (
    <div
      className={'material traffic ' + key}
      tabIndex={0}
      role="button"
      title="Открыть статистику VPN"
      onClick={open}
      aria-label={label + ' ' + speed + '. Стрелки для просмотра замеров, Enter для статистики VPN'}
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
            ? formatBytes(state[upload ? 'totalUploadBytes' : 'totalDownloadBytes'])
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
          {formatSpeed(point[key])} · {new Date(point.time).toLocaleTimeString('ru-RU')}
        </output>
      )}
    </div>
  );
}
