import type { AppSpeedLimit } from './types';

export const regions = ['eu-central-1', 'eu-west-1', 'eu-west-2', 'eu-west-3', 'us-east-1', 'us-west-2',
  'ap-northeast-1', 'ap-southeast-1', 'ap-southeast-2', 'sa-east-1'] as const;
export const journalRegions = [...regions, 'moscow', 'stockholm', 'warsaw'] as const;

export interface GameStatus {
  areas?: Record<string, string>; cs2: boolean; discord: boolean; playing: boolean; voice: boolean; stalled: boolean;
  route?: string; issue?: string; eligible: string[]; primary?: string;
  priority: boolean; priorityFault: boolean; gameBytes: number; voiceBytes: number;
}
export interface GameScore {
  server: string; replies: number; typicalMs: number; worstMs: number; jitterMs: number; spikes: number;
  suggested: boolean;
}
export interface GameMatch {
  region: string; route: string; loaded: boolean; typicalMs: number; p95Ms: number; loss: number;
  spikes: number; minutes: number; disconnects: number; voice: number; savedAt?: string;
}
interface Comparison {
  route: string; matches: number; typicalMs: number; p95Ms: number; loss: number; spikesPerTen: number;
  disconnects: number; voiceIssues: number; voiceMatches: number; outcome: string;
}
export interface Journal {
  matches: GameMatch[]; comparisons: Comparison[];
}
export interface GameResult {
  state: string; status?: GameStatus; token?: string; scores?: GameScore[]; history?: Journal;
}
export interface GameRequest {
  region?: string; servers?: string[]; token?: string; server?: string; priority?: AppSpeedLimit;
  match?: GameMatch; loaded?: boolean;
}

// Console logs may also contain chat and identifying data. Keep parsing in the
// renderer. Only the player-confirmed numerical summary crosses IPC.
export function readCs2Log(data: string) {
  const lines = data.slice(-1048576).split(/\r?\n/).filter(s => s.length < 400 && s.includes('[Networking]'))
    .map(s => s.slice(s.indexOf('[Networking]') + 12).trim());
  for (let i = lines.length - 3; i >= 0; i--) {
    if (!/^Ping distribution:$/i.test(lines[i])) continue;
    const percentiles = lines[i + 1].split(/\s+/);
    const values = lines[i + 2].split(/\s+/);
    if (values.length !== percentiles.length || !values.every(x => /^\d{1,5}ms$/i.test(x))) continue;
    const p50 = parseInt(values[percentiles.indexOf('50th')], 10);
    const p95 = parseInt(values[percentiles.indexOf('95th')], 10);
    if (!(p50 > 0 && p50 <= p95 && p95 <= 30000)) continue;
    const dropped = lines.slice(Math.max(0, i - 18), i).reverse()
      .find(x => /^Dropped\s*:\s*[\d,]+\s+pkts\s+[\d.]+%$/i.test(x));
    const loss = dropped?.match(/([\d.]+)%$/)?.[1];
    return { typicalMs: String(p50), p95Ms: String(p95), loss: loss || '' };
  }
  return null;
}

export function gameCost(route: number, extra: number, reference: number, referenceExtra: number, paid: boolean) {
  if ([route, extra, reference, referenceExtra].some(v => !Number.isFinite(v) || v < 0 || v > 1000000))
    return null;
  const cents = (value: number) => Math.round(value * 100);
  const total = cents(route) + cents(extra);
  const compared = cents(reference) + cents(referenceExtra);
  return { total: total / 100, reference: compared / 100, additional: (paid ? cents(extra) : total) / 100,
    difference: (compared - total) / 100 };
}
