import { getIntlLocale, translate, type Language, type TranslationKey } from '../i18n';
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

const decimals = new Map<string, Intl.NumberFormat>();
function decimal(value: number, digits: number, lang?: Language): string {
  const locale = getIntlLocale(lang);
  const key = locale + digits;
  let format = decimals.get(key);
  if (!format) {
    format = new Intl.NumberFormat(locale, {
      minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false,
    });
    decimals.set(key, format);
  }
  return format.format(value);
}

export function formatBytes(bytes?: number | null, lang?: Language): string {
  const b = Math.max(0, bytes ?? 0);
  if (b < 1024) return `${decimal(b, 0, lang)} ${translate('unit.b', undefined, lang)}`;
  const kb = b / 1024;
  if (kb < 1024) return `${decimal(kb, kb >= 100 ? 0 : 1, lang)} ${translate('unit.kb', undefined, lang)}`;
  const mb = kb / 1024;
  if (mb < 1024) return `${decimal(mb, mb >= 100 ? 0 : 1, lang)} ${translate('unit.mb', undefined, lang)}`;
  const gb = mb / 1024;
  if (gb < 1024) return `${decimal(gb, gb >= 100 ? 1 : 2, lang)} ${translate('unit.gb', undefined, lang)}`;
  const tb = gb / 1024;
  return `${decimal(tb, 2, lang)} ${translate('unit.tb', undefined, lang)}`;
}

export function formatSpeed(bps?: number | null, lang?: Language): string {
  const v = Math.max(0, bps ?? 0);
  if (v < 1024) return `${decimal(v, 0, lang)} ${translate('unit.bps', undefined, lang)}`;
  const kbps = v / 1024;
  if (kbps < 1024) return `${decimal(kbps, kbps >= 100 ? 0 : 1, lang)} ${translate('unit.kbps', undefined, lang)}`;
  const mbps = kbps / 1024;
  return `${decimal(mbps, mbps >= 100 ? 0 : 1, lang)} ${translate('unit.mbps', undefined, lang)}`;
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

export function formatPing(pingMs?: number | null, lang?: Language): string {
  if (pingMs === null || pingMs === undefined || pingMs <= 0) return '—';
  return translate('common.ms', { value: Math.round(pingMs) }, lang);
}

export function getPingTone(pingMs?: number | null): string {
  if (!pingMs || pingMs <= 0) return 'ping-neutral';
  if (pingMs <= 80) return 'ping-good';
  if (pingMs <= 155) return 'ping-medium';
  return 'ping-slow';
}

export function formatExpireDate(unixSeconds?: number | null, lang?: Language): string {
  if (!unixSeconds || unixSeconds <= 0) return translate('date.unlimited', undefined, lang);
  const date = new Date(unixSeconds * 1000);
  if (Number.isNaN(date.getTime())) return '—';
  const formatted = date.toLocaleDateString(getIntlLocale(lang), {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  });
  return translate('date.until', { date: formatted }, lang);
}

export function formatUpdatedTime(iso?: string | null, lang?: Language, withDate = false): string {
  if (!iso) return translate('date.neverUpdated', undefined, lang);
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return translate('date.recently', undefined, lang);
  if (withDate) return date.toLocaleString(getIntlLocale(lang), { dateStyle: 'short', timeStyle: 'short' });
  return date.toLocaleTimeString(getIntlLocale(lang), {
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Extracts a clean domain host from arbitrary user paste such as
 * "https://www.youtube.com/watch?v=123" -> "youtube.com".
 */
// A one-site exception must keep the actual host, including www and IDN labels.
// Discard credentials, port, path and query before crossing the UI bridge.
export function siteHost(raw: string): string {
  const value = raw.trim();
  if (!value || /[\s\\]/.test(value)) return '';
  try {
    const input = /^[a-z]+:\/\//i.test(value) ? value : 'https://' + (value.includes('::') && !value.startsWith('[') ? '[' + value + ']' : value);
    const url = new URL(input);
    if (!/^(https?|wss?):$/.test(url.protocol) || url.username || url.password) return '';
    const name = url.hostname.replace(/^\[|\]$|\.$/g, '');
    if (name.includes(':')) return name;
    return name.includes('.') && name.length <= 253 && name.split('.').every(part =>
      /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(part)) ? name : '';
  } catch { return ''; }
}

export function cleanDomainInput(raw: string): string {
  const name = siteHost(raw);
  return /^[0-9.]+$|:/.test(name) ? '' : name;
}

const ROUTE_MODE_KEYS: Record<TunnelRouteMode, TranslationKey> = {
  PinnedServer: 'routeMode.PinnedServer',
  MoscowAuto: 'routeMode.MoscowAuto',
  CountryAuto: 'routeMode.CountryAuto',
  MainVpn: 'routeMode.MainVpn',
  Direct: 'routeMode.Direct',
  Block: 'routeMode.Block',
};

export function getRouteModeLabel(mode: TunnelRouteMode, lang?: Language): string {
  return translate(ROUTE_MODE_KEYS[mode], undefined, lang);
}

const PROTOCOL_LABELS: Record<string, string> = {
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  hysteria2: 'Hysteria2',
  hy2: 'Hysteria2',
  hysteria: 'Hysteria',
  tuic: 'TUIC',
  ss: 'SS',
  shadowsocks: 'SS',
  ssr: 'SSR',
  wireguard: 'WireGuard',
  anytls: 'AnyTLS',
  mieru: 'Mieru',
  masque: 'MASQUE',
  ssh: 'SSH',
  snell: 'Snell',
  shadowquic: 'ShadowQUIC',
  sudoku: 'Sudoku',
  trusttunnel: 'TrustTunnel',
  'gost-relay': 'GOST',
  openvpn: 'OpenVPN',
  socks5: 'SOCKS5',
  http: 'HTTP',
};

export function formatProtocolLabel(protocol?: string | null): string {
  const key = protocol?.trim().toLowerCase();
  if (!key) return '';
  return PROTOCOL_LABELS[key] ?? key.toUpperCase();
}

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
