import { useSyncExternalStore } from 'react';
import type { RadarItem } from './types';

let currentItems: RadarItem[] = [];
let currentCount = 0;

const itemListeners = new Set<() => void>();
const countListeners = new Set<() => void>();

function computeCount(items: RadarItem[]): number {
  let total = 0;
  for (let i = 0; i < items.length; i++) {
    total += Math.max(1, items[i].connectionCount || 1);
  }
  return total;
}

export function setRadarItemsStore(items: RadarItem[]): void {
  currentItems = items;
  const nextCount = computeCount(items);
  itemListeners.forEach((fn) => fn());
  if (nextCount !== currentCount) {
    currentCount = nextCount;
    countListeners.forEach((fn) => fn());
  }
}

export function updateRadarItemsStore(updater: (prev: RadarItem[]) => RadarItem[]): void {
  setRadarItemsStore(updater(currentItems));
}

export function useRadarItems(): RadarItem[] {
  return useSyncExternalStore(
    (cb) => {
      itemListeners.add(cb);
      return () => {
        itemListeners.delete(cb);
      };
    },
    () => currentItems,
  );
}

export function useActiveRadarCount(): number {
  return useSyncExternalStore(
    (cb) => {
      countListeners.add(cb);
      return () => {
        countListeners.delete(cb);
      };
    },
    () => currentCount,
  );
}
