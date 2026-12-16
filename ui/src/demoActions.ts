import type { Dispatch, SetStateAction } from 'react';
import { translate } from './i18n';
import type { AppStateSnapshot } from './types';
import { serverId } from './utils/servers';

type SetSnapshot = Dispatch<SetStateAction<AppStateSnapshot>>;

export async function runDemoGeminiCalibration(state: AppStateSnapshot, setState: SetSnapshot) {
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
        lastError: translate('app.demo.geminiNoNodes'),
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
}

export async function checkDemoUpdate(setState: SetSnapshot) {
  setState((prev) => ({
    ...prev,
    appUpdate: {
      ...(prev.appUpdate ?? {
        currentVersion: '2.1.1',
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
      currentVersion: prev.appUpdate?.currentVersion ?? '2.1.1',
      latestVersion: '2.1.1',
      updateAvailable: false,
      status: 'idle',
      downloadProgress: null,
      downloadedBytes: 0,
      totalBytes: 0,
      checkedAt: new Date().toISOString(),
      error: null,
    },
  }));
}

export async function installDemoUpdate(state: AppStateSnapshot, setState: SetSnapshot) {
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
