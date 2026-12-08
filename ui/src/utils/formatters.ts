import type { TunnelRouteMode } from '../types';

/**
 * Strips Windows-broken Unicode regional indicator flags (e.g. "🇩🇪", "🇷🇺", "🇪🇺")
 * and stray variation selectors so server names render cleanly alongside <CountryFlag />.
 */
export function stripFlagEmojis(text?: string | null): string {
  if (!text) return '';
  return text
    .replace(/[\u{1F1E6}-\u{1F1FF}]/gu, '')
    .replace(/[\uFE0E\uFE0F\u200D]/g, '')
    .replace(/\s{2,}/g, ' ')
    .trim();
}

export function formatBytes(bytes?: number | null): string {
  const b = Math.max(0, bytes ?? 0);
  if (b < 1024) return `${b.toFixed(0)} Б`;
  const kb = b / 1024;
  if (kb < 1024) return `${kb.toFixed(kb >= 100 ? 0 : 1)} КБ`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(mb >= 100 ? 0 : 1)} МБ`;
  const gb = mb / 1024;
  if (gb < 1024) return `${gb.toFixed(gb >= 100 ? 1 : 2)} ГБ`;
  const tb = gb / 1024;
  return `${tb.toFixed(2)} ТБ`;
}

export function formatSpeed(bps?: number | null): string {
  const v = Math.max(0, bps ?? 0);
  if (v < 1024) return `${v.toFixed(0)} Б/с`;
  const kbps = v / 1024;
  if (kbps < 1024) return `${kbps.toFixed(kbps >= 100 ? 0 : 1)} КБ/с`;
  const mbps = kbps / 1024;
  return `${mbps.toFixed(mbps >= 100 ? 0 : 1)} МБ/с`;
}

export function formatDuration(totalSeconds: number): string {
  const safe = Math.max(0, Math.floor(totalSeconds));
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const seconds = safe % 60;
  return [hours, minutes, seconds]
    .map((part) => String(part).padStart(2, '0'))
    .join(':');
}

export function formatPing(pingMs?: number | null): string {
  if (pingMs === null || pingMs === undefined || pingMs <= 0) return '—';
  return `${Math.round(pingMs)} мс`;
}

export function getPingTone(pingMs?: number | null): string {
  if (pingMs === null || pingMs === undefined || pingMs <= 0) {
    return 'text-zinc-500 bg-[#17171b] border-[#27272d]';
  }
  if (pingMs <= 80) {
    return 'text-zinc-100 bg-[#1a1a1f] border-[#32323a]';
  }
  if (pingMs <= 155) {
    return 'text-zinc-300 bg-[#17171b] border-[#2c2c33]';
  }
  return 'text-amber-400/90 bg-[#1a1814] border-[#383022]';
}

export function formatExpireDate(unixSeconds?: number | null): string {
  if (!unixSeconds || unixSeconds <= 0) return 'Бессрочно';
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) return '—';
  return `До ${date.toLocaleDateString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  })}`;
}

export function formatUpdatedTime(iso?: string | null): string {
  if (!iso) return 'Не обновлялась';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Недавно';
  return date.toLocaleTimeString('ru-RU', {
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Extracts a clean domain host from arbitrary user paste such as
 * "https://www.youtube.com/watch?v=123" -> "youtube.com".
 */
export function cleanDomainInput(raw: string): string {
  let s = raw.trim().toLowerCase();
  if (!s) return '';
  s = s.replace(/^https?:\/\//, '');
  s = s.replace(/^wss?:\/\//, '');
  s = s.split('/')[0] ?? s;
  s = s.split('?')[0] ?? s;
  s = s.split('#')[0] ?? s;
  s = s.split(':')[0] ?? s;
  s = s.replace(/^www\./, '');
  s = s.replace(/^\.+|\.+$/g, '');
  return s;
}

export const ROUTE_MODE_LABELS: Record<TunnelRouteMode, string> = {
  PinnedServer: 'Конкретный сервер...',
  MoscowAuto: 'Авто-Москва (лучший пинг)',
  CountryAuto: 'Авто-страна...',
  MainVpn: 'Как общий VPN',
  Direct: 'Напрямую мимо VPN',
  Block: 'Заблокировать',
};

export const ROUTE_MODE_SHORT_LABELS: Record<TunnelRouteMode, string> = {
  PinnedServer: 'Сервер',
  MoscowAuto: 'Авто-Москва',
  CountryAuto: 'Авто-страна',
  MainVpn: 'Общий VPN',
  Direct: 'Напрямую',
  Block: 'Блок',
};

export function inferCountryCodeFromName(name?: string | null): string {
  if (!name) return 'OTHER';
  const lower = name.toLowerCase();
  if (lower.includes('москва') || lower.includes('россия') || lower.includes('moscow')) return 'RU';
  if (lower.includes('герман') || lower.includes('франкфурт') || lower.includes('germany')) return 'DE';
  if (lower.includes('нидерланд') || lower.includes('амстердам') || lower.includes('netherlands')) return 'NL';
  if (lower.includes('финлянд') || lower.includes('хельсинки') || lower.includes('finland')) return 'FI';
  if (lower.includes('швец') || lower.includes('стокгольм') || lower.includes('sweden')) return 'SE';
  if (lower.includes('польш') || lower.includes('варшав') || lower.includes('poland')) return 'PL';
  if (lower.includes('великобрит') || lower.includes('лондон') || lower.includes('uk')) return 'GB';
  if (lower.includes('франц') || lower.includes('париж') || lower.includes('france')) return 'FR';
  if (lower.includes('сша') || lower.includes('usa') || lower.includes('нью-йорк')) return 'US';
  if (lower.includes('турц') || lower.includes('стамбул') || lower.includes('turkey')) return 'TR';
  if (lower.includes('казахстан') || lower.includes('алмат')) return 'KZ';
  return 'OTHER';
}
