import React, { useMemo } from 'react';
import { matchesCountryQuery, useI18n } from '../i18n';
import type { ServerNodeDto, TunnelRouteMode } from '../types';
import { formatPing, stripFlagEmojis } from '../utils/formatters';
import { serverId, serverLabel } from '../utils/servers';
import { CountryFlag } from './CountryFlag';

export const ROUTE_MODES: TunnelRouteMode[] = [
  'PinnedServer',
  'MoscowAuto',
  'CountryAuto',
  'MainVpn',
  'Direct',
  'Block',
];

interface Props {
  servers: ServerNodeDto[];
  search: string;
  value: string;
  inline?: boolean;
  onChange: (id: string) => void;
}

export function TunnelServerList({ servers, search, value, inline, onChange }: Props) {
  const { t, language } = useI18n();
  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return servers;
    return servers.filter((server) =>
      stripFlagEmojis(serverLabel(server)).toLowerCase().includes(query) ||
      matchesCountryQuery(server.countryCode, server.countryNameRu, query, language) ||
      server.section?.toLowerCase().includes(query)
    );
  }, [servers, search, language]);

  if (!filtered.length) {
    return inline
      ? <div className="py-4 text-center text-xs text-zinc-500">{t('common.nothingFound')}</div>
      : <div className="p-3 text-xs text-zinc-500 text-center">{t('tunnelModal.serversEmpty')}</div>;
  }

  return filtered.map((srv, idx) => {
    const prevSection = idx > 0 ? filtered[idx - 1].section : null;
    const showSection = Boolean(srv.section && srv.section !== prevSection);
    const selected = value === serverId(srv);
    return (
      <React.Fragment key={serverId(srv)}>
        {showSection && (
          <div className="px-2 pt-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-zinc-500 border-b border-[#222228] mb-0.5">
            {srv.section}
          </div>
        )}
        <button
          type="button"
          onClick={() => onChange(serverId(srv))}
          className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-left text-xs transition-colors cursor-pointer ${
            selected
              ? 'bg-zinc-200 text-zinc-950 font-semibold'
              : inline ? 'text-zinc-300 hover:bg-[#1c1c22]' : 'text-zinc-300 hover:bg-[#1a1a20]'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            <CountryFlag code={srv.countryCode} serverName={srv.name} size="xs" />
            <span className="truncate">{stripFlagEmojis(serverLabel(srv))}</span>
          </div>
          <span
            className={`text-[11px] shrink-0 tabular-nums ${
              selected ? 'text-zinc-800' : 'text-zinc-500'
            }`}
          >
            {formatPing(srv.pingMs, language)}
          </span>
        </button>
      </React.Fragment>
    );
  });
}
