/// <reference types="vite/client" />
import React from 'react';
import { Globe } from 'lucide-react';
import { getCountryName } from '../i18n/countries';
import { useI18n } from '../i18n';

export type FlagSize = 'xs' | 'sm' | 'md' | 'lg' | 'xl';

interface CountryFlagProps {
  code?: string | null;
  serverName?: string;
  size?: FlagSize;
  className?: string;
  title?: string;
}

const HEIGHT = { xs: 12, sm: 14, md: 16, lg: 24, xl: 32 };

const flags = import.meta.glob<string>('/node_modules/flag-icons/flags/4x3/*.svg', {
  eager: true,
  query: '?url&no-inline',
  import: 'default',
});

const sources = new Map(Object.entries(flags).map(([path, url]) =>
  [path.split('/').pop()!.slice(0, -4).toUpperCase(), url] as const));

// Display only. Never change the country used for routing.
let names: Map<string, string> | undefined;
function fromName(name?: string) {
  if (!name) return 'OTHER';
  names ??= new Map();
  if (!names.size) {
    for (const iso of sources.keys()) {
      if (!/^[A-Z]{2}$/.test(iso) || iso === 'XX') continue;
      for (const lang of ['ru', 'en', 'zh-CN'] as const) {
        const label = getCountryName(iso, null, lang);
        if (label !== iso) names.set(label.toLowerCase(), iso);
      }
    }
  }
  const words = name.replace(/^[^\p{L}]+/u, '').split(/[\s#|,()[\]·]+/, 9);
  while (words.length) {
    const iso = names.get(words.join(' ').toLowerCase());
    if (iso) return iso;
    words.pop();
  }
  return 'OTHER';
}

export const CountryFlag: React.FC<CountryFlagProps> = ({
  code,
  serverName,
  size = 'md',
  className = '',
  title,
}) => {
  const { getCountryName } = useI18n();
  const normalized = code?.trim().toUpperCase() || 'OTHER';
  const iso = normalized === 'UK' ? 'GB' : normalized === 'OTHER' ? fromName(serverName) : normalized;
  const label = title || getCountryName(iso) || iso;
  const src = sources.get(iso);
  const height = HEIGHT[size];
  if (!src || iso === 'XX') {
    return <Globe aria-label={label} size={height} className={'shrink-0 text-zinc-400 ' + className} />;
  }

  return (
    <img
      src={src}
      alt={label}
      title={label}
      draggable={false}
      style={{ height, aspectRatio: '4 / 3', borderRadius: height / 6 }}
      className={'inline-block shrink-0 shadow-sm ring-1 ring-white/15 ' + className}
    />
  );
};
