import type { TunnelRule } from '../types';
import { cleanDomainInput } from './formatters';

export const SMART_GOOGLE_AI_PROCESSES: readonly string[] = [
  'antigravity.exe',
  'language_server.exe',
  'language_server_windows_x64.exe',
  'gemini.exe',
  'geminiapplauncher.exe',
  'geminiconnector.exe',
];

export const SMART_GOOGLE_AI_DOMAINS: readonly string[] = [
  'gemini.google.com',
  'aistudio.google.com',
  'notebooklm.google.com',
  'labs.google',
  'google.com',
  'google.ru',
  'ogs.google.com',
  'accounts.google.com',
  'generativelanguage.googleapis.com',
  'proactivebackend-pa.googleapis.com',
  'alkalimining-pa.googleapis.com',
  'robinfrontend-pa.googleapis.com',
  'aisandbox-pa.googleapis.com',
  'geller-pa.googleapis.com',
  'gemini.gstatic.com',
  'antigravity.google',
  'antigravity-pa.googleapis.com',
  'cloudcode-pa.googleapis.com',
  'daily-cloudcode-pa.googleapis.com',
  'autopush-cloudcode-pa.googleapis.com',
  'oauth2.googleapis.com',
  'gstatic.com',
  'googleapis.com',
];

function normalizeProcessName(raw: string): string {
  const trimmed = raw.trim().replace(/\//g, '\\');
  const idx = trimmed.lastIndexOf('\\');
  return (idx >= 0 ? trimmed.slice(idx + 1) : trimmed).toLowerCase();
}

function domainsOverlap(a: string, b: string): boolean {
  if (!a || !b) return false;
  return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
}

export function hasGoogleAiConflict(
  processes: readonly string[],
  domains: readonly string[]
): boolean {
  for (const proc of processes) {
    const norm = normalizeProcessName(proc);
    if (norm && SMART_GOOGLE_AI_PROCESSES.includes(norm)) {
      return true;
    }
  }

  for (const dom of domains) {
    const norm = cleanDomainInput(dom);
    if (!norm) continue;
    for (const smartDom of SMART_GOOGLE_AI_DOMAINS) {
      if (domainsOverlap(norm, smartDom)) {
        return true;
      }
    }
  }

  return false;
}

export function tunnelHasGoogleAiConflict(
  rule: Pick<TunnelRule, 'processes' | 'domains'>
): boolean {
  return hasGoogleAiConflict(rule.processes, rule.domains);
}

export function findConflictingActiveTunnels(tunnels: readonly TunnelRule[]): TunnelRule[] {
  return tunnels.filter(
    (t) => !t.isHidden && t.enabled && tunnelHasGoogleAiConflict(t)
  );
}
