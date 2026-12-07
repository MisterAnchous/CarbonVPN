import React from 'react';

export type FlagSize = 'xs' | 'sm' | 'md' | 'lg' | 'xl';

interface CountryFlagProps {
  code?: string | null;
  size?: FlagSize;
  className?: string;
  title?: string;
}

const SIZE_CLASS: Record<FlagSize, string> = {
  xs: 'w-4 h-3 rounded-[2px]',
  sm: 'w-5 h-3.5 rounded-[3px]',
  md: 'w-6 h-4 rounded-[3px]',
  lg: 'w-9 h-6 rounded-[5px]',
  xl: 'w-12 h-8 rounded-[6px]',
};

const COUNTRY_NAMES_RU: Record<string, string> = {
  DE: 'Германия',
  NL: 'Нидерланды',
  RU: 'Россия',
  FI: 'Финляндия',
  SE: 'Швеция',
  PL: 'Польша',
  GB: 'Великобритания',
  FR: 'Франция',
  IT: 'Италия',
  CH: 'Швейцария',
  NO: 'Норвегия',
  LV: 'Латвия',
  EE: 'Эстония',
  AT: 'Австрия',
  ES: 'Испания',
  US: 'США',
  CA: 'Канада',
  TR: 'Турция',
  KZ: 'Казахстан',
  JP: 'Япония',
  KR: 'Южная Корея',
  EU: 'Европа',
  OTHER: 'Другая страна',
};

function renderFlagGraphics(code: string): React.ReactNode {
  switch (code) {
    case 'DE':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#111827" />
          <rect width="24" height="6" y="6" fill="#DC2626" />
          <rect width="24" height="6" y="12" fill="#FACC15" />
        </>
      );
    case 'NL':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#AE1C28" />
          <rect width="24" height="6" y="6" fill="#FFFFFF" />
          <rect width="24" height="6" y="12" fill="#21468B" />
        </>
      );
    case 'RU':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#FFFFFF" />
          <rect width="24" height="6" y="6" fill="#0039A6" />
          <rect width="24" height="6" y="12" fill="#D52B1E" />
        </>
      );
    case 'FI':
      return (
        <>
          <rect width="24" height="18" fill="#FFFFFF" />
          <rect width="24" height="4.5" y="6.75" fill="#003580" />
          <rect width="4.5" height="18" x="6.5" fill="#003580" />
        </>
      );
    case 'SE':
      return (
        <>
          <rect width="24" height="18" fill="#006AA7" />
          <rect width="24" height="3.6" y="7.2" fill="#FECC02" />
          <rect width="3.6" height="18" x="7" fill="#FECC02" />
        </>
      );
    case 'PL':
      return (
        <>
          <rect width="24" height="9" y="0" fill="#FFFFFF" />
          <rect width="24" height="9" y="9" fill="#DC143C" />
        </>
      );
    case 'GB':
      return (
        <>
          <rect width="24" height="18" fill="#012169" />
          <path d="M0,0 L24,18 M24,0 L0,18" stroke="#FFFFFF" strokeWidth="3.6" />
          <path d="M0,0 L24,18 M24,0 L0,18" stroke="#C8102E" strokeWidth="1.8" />
          <rect width="24" height="5" y="6.5" fill="#FFFFFF" />
          <rect width="5" height="18" x="9.5" fill="#FFFFFF" />
          <rect width="24" height="3" y="7.5" fill="#C8102E" />
          <rect width="3" height="18" x="10.5" fill="#C8102E" />
        </>
      );
    case 'FR':
      return (
        <>
          <rect width="8" height="18" x="0" fill="#0055A4" />
          <rect width="8" height="18" x="8" fill="#FFFFFF" />
          <rect width="8" height="18" x="16" fill="#EF4135" />
        </>
      );
    case 'IT':
      return (
        <>
          <rect width="8" height="18" x="0" fill="#009246" />
          <rect width="8" height="18" x="8" fill="#FFFFFF" />
          <rect width="8" height="18" x="16" fill="#CE2B37" />
        </>
      );
    case 'CH':
      return (
        <>
          <rect width="24" height="18" fill="#D52B1E" />
          <rect width="10" height="3.2" x="7" y="7.4" fill="#FFFFFF" />
          <rect width="3.2" height="10" x="10.4" y="4" fill="#FFFFFF" />
        </>
      );
    case 'NO':
      return (
        <>
          <rect width="24" height="18" fill="#BA0C2F" />
          <rect width="24" height="4.8" y="6.6" fill="#FFFFFF" />
          <rect width="4.8" height="18" x="6.6" fill="#FFFFFF" />
          <rect width="24" height="2.4" y="7.8" fill="#00205B" />
          <rect width="2.4" height="18" x="7.8" fill="#00205B" />
        </>
      );
    case 'LV':
      return (
        <>
          <rect width="24" height="7.2" y="0" fill="#9E3039" />
          <rect width="24" height="3.6" y="7.2" fill="#FFFFFF" />
          <rect width="24" height="7.2" y="10.8" fill="#9E3039" />
        </>
      );
    case 'EE':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#0072CE" />
          <rect width="24" height="6" y="6" fill="#111827" />
          <rect width="24" height="6" y="12" fill="#FFFFFF" />
        </>
      );
    case 'AT':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#ED2939" />
          <rect width="24" height="6" y="6" fill="#FFFFFF" />
          <rect width="24" height="6" y="12" fill="#ED2939" />
        </>
      );
    case 'ES':
      return (
        <>
          <rect width="24" height="4.5" y="0" fill="#AA151B" />
          <rect width="24" height="9" y="4.5" fill="#F1BF00" />
          <rect width="24" height="4.5" y="13.5" fill="#AA151B" />
          <rect width="2.6" height="4.2" x="5.2" y="6.9" rx="0.7" fill="#AA151B" />
        </>
      );
    case 'US':
      return (
        <>
          <rect width="24" height="18" fill="#FFFFFF" />
          <rect width="24" height="2.57" y="0" fill="#B22234" />
          <rect width="24" height="2.57" y="5.14" fill="#B22234" />
          <rect width="24" height="2.57" y="10.28" fill="#B22234" />
          <rect width="24" height="2.57" y="15.43" fill="#B22234" />
          <rect width="11" height="10.3" x="0" y="0" fill="#3C3B6E" />
          <circle cx="2.7" cy="2.6" r="0.7" fill="#FFFFFF" />
          <circle cx="5.5" cy="2.6" r="0.7" fill="#FFFFFF" />
          <circle cx="8.3" cy="2.6" r="0.7" fill="#FFFFFF" />
          <circle cx="4.1" cy="5.1" r="0.7" fill="#FFFFFF" />
          <circle cx="6.9" cy="5.1" r="0.7" fill="#FFFFFF" />
          <circle cx="2.7" cy="7.6" r="0.7" fill="#FFFFFF" />
          <circle cx="5.5" cy="7.6" r="0.7" fill="#FFFFFF" />
          <circle cx="8.3" cy="7.6" r="0.7" fill="#FFFFFF" />
        </>
      );
    case 'CA':
      return (
        <>
          <rect width="6" height="18" x="0" fill="#D80621" />
          <rect width="12" height="18" x="6" fill="#FFFFFF" />
          <rect width="6" height="18" x="18" fill="#D80621" />
          <path
            d="M12 4.3 L13 6.9 L15 6.4 L14 8.5 L15.5 9.2 L12.7 10.6 L13 12 L12 11.7 L12 13.7 L11.5 13.7 L11.5 11.7 L10.5 12 L10.8 10.6 L8.5 9.2 L10 8.5 L9 6.4 L11 6.9 Z"
            fill="#D80621"
          />
        </>
      );
    case 'TR':
      return (
        <>
          <rect width="24" height="18" fill="#E30A17" />
          <circle cx="9.8" cy="9" r="4.3" fill="#FFFFFF" />
          <circle cx="10.9" cy="9" r="3.45" fill="#E30A17" />
          <polygon
            points="14.9,9 16.5,9.5 15.5,8.1 15.5,9.9 16.5,8.5"
            fill="#FFFFFF"
          />
        </>
      );
    case 'KZ':
      return (
        <>
          <rect width="24" height="18" fill="#00AFCA" />
          <circle cx="12.5" cy="8.5" r="3.4" fill="#FEC50C" />
          <path d="M7.5 12.8 Q12.5 10.7 17.5 12.8 Q12.5 14.3 7.5 12.8 Z" fill="#FEC50C" />
          <rect width="1.8" height="15" x="1.8" y="1.5" fill="#FEC50C" opacity="0.9" />
        </>
      );
    case 'JP':
      return (
        <>
          <rect width="24" height="18" fill="#FFFFFF" />
          <circle cx="12" cy="9" r="4.8" fill="#BC002D" />
        </>
      );
    case 'KR':
      return (
        <>
          <rect width="24" height="18" fill="#FFFFFF" />
          <circle cx="12" cy="9" r="4.2" fill="#0047A0" />
          <path d="M7.8,9 A4.2,4.2 0 0,1 16.2,9 A2.1,2.1 0 0,1 12,9 A2.1,2.1 0 0,0 7.8,9 Z" fill="#CD2E3A" />
          <rect x="4.5" y="3.5" width="3" height="0.9" transform="rotate(-35 6 4)" fill="#111827" />
          <rect x="16.5" y="3.5" width="3" height="0.9" transform="rotate(35 18 4)" fill="#111827" />
          <rect x="4.5" y="13.6" width="3" height="0.9" transform="rotate(35 6 14)" fill="#111827" />
          <rect x="16.5" y="13.6" width="3" height="0.9" transform="rotate(-35 18 14)" fill="#111827" />
        </>
      );
    case 'BE':
      return (
        <>
          <rect width="8" height="18" x="0" fill="#111827" />
          <rect width="8" height="18" x="8" fill="#FAE042" />
          <rect width="8" height="18" x="16" fill="#ED2939" />
        </>
      );
    case 'IE':
      return (
        <>
          <rect width="8" height="18" x="0" fill="#169B62" />
          <rect width="8" height="18" x="8" fill="#FFFFFF" />
          <rect width="8" height="18" x="16" fill="#FF883E" />
        </>
      );
    case 'UA':
      return (
        <>
          <rect width="24" height="9" y="0" fill="#005BBB" />
          <rect width="24" height="9" y="9" fill="#FFD500" />
        </>
      );
    case 'BY':
      return (
        <>
          <rect width="24" height="12" y="0" fill="#C8313E" />
          <rect width="24" height="6" y="12" fill="#4AA657" />
          <rect width="3.5" height="18" x="0" fill="#FFFFFF" />
        </>
      );
    case 'BG':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#FFFFFF" />
          <rect width="24" height="6" y="6" fill="#00966E" />
          <rect width="24" height="6" y="12" fill="#D62612" />
        </>
      );
    case 'CZ':
      return (
        <>
          <rect width="24" height="9" y="0" fill="#FFFFFF" />
          <rect width="24" height="9" y="9" fill="#D7141A" />
          <polygon points="0,0 11,9 0,18" fill="#11457E" />
        </>
      );
    case 'RS':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#C6363C" />
          <rect width="24" height="6" y="6" fill="#0C4076" />
          <rect width="24" height="6" y="12" fill="#FFFFFF" />
        </>
      );
    case 'AM':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#D90012" />
          <rect width="24" height="6" y="6" fill="#0033A0" />
          <rect width="24" height="6" y="12" fill="#F2A800" />
        </>
      );
    case 'GE':
      return (
        <>
          <rect width="24" height="18" fill="#FFFFFF" />
          <rect width="24" height="3.2" y="7.4" fill="#FF0000" />
          <rect width="3.2" height="18" x="10.4" fill="#FF0000" />
          <rect width="2" height="2" x="4" y="3" fill="#FF0000" />
          <rect width="2" height="2" x="18" y="3" fill="#FF0000" />
          <rect width="2" height="2" x="4" y="13" fill="#FF0000" />
          <rect width="2" height="2" x="18" y="13" fill="#FF0000" />
        </>
      );
    case 'AE':
      return (
        <>
          <rect width="24" height="6" y="0" fill="#00732F" />
          <rect width="24" height="6" y="6" fill="#FFFFFF" />
          <rect width="24" height="6" y="12" fill="#111827" />
          <rect width="6" height="18" x="0" fill="#FF0000" />
        </>
      );
    case 'SG':
      return (
        <>
          <rect width="24" height="9" y="0" fill="#EF3340" />
          <rect width="24" height="9" y="9" fill="#FFFFFF" />
          <circle cx="5.5" cy="4.5" r="2.6" fill="#FFFFFF" />
          <circle cx="6.5" cy="4.5" r="2.1" fill="#EF3340" />
        </>
      );
    case 'HK':
      return (
        <>
          <rect width="24" height="18" fill="#DE2910" />
          <circle cx="12" cy="9" r="3.6" fill="#FFFFFF" opacity="0.9" />
        </>
      );
    case 'AU':
      return (
        <>
          <rect width="24" height="18" fill="#00008B" />
          <rect width="10" height="8" fill="#012169" />
          <rect width="10" height="2" y="3" fill="#FFFFFF" />
          <rect width="2" height="8" x="4" fill="#FFFFFF" />
          <rect width="10" height="1.2" y="3.4" fill="#C8102E" />
          <rect width="1.2" height="8" x="4.4" fill="#C8102E" />
          <circle cx="17.5" cy="5.5" r="1.1" fill="#FFFFFF" />
          <circle cx="16" cy="11" r="1" fill="#FFFFFF" />
          <circle cx="19.5" cy="10" r="1" fill="#FFFFFF" />
          <circle cx="17.5" cy="14" r="1.2" fill="#FFFFFF" />
        </>
      );
    case 'EU':
      return (
        <>
          <rect width="24" height="18" fill="#003399" />
          {[0, 30, 60, 90, 120, 150, 180, 210, 240, 270, 300, 330].map((deg) => {
            const rad = (deg * Math.PI) / 180;
            const cx = 12 + Math.cos(rad) * 5.2;
            const cy = 9 + Math.sin(rad) * 5.2;
            return <circle key={deg} cx={cx} cy={cy} r="0.8" fill="#FFCC00" />;
          })}
        </>
      );
    default:
      if (/^[A-Z]{2}$/.test(code) && code !== 'OTHER') {
        return (
          <>
            <rect width="24" height="18" fill="#1E293B" />
            <rect width="24" height="3" y="0" fill="#0EA5E9" opacity="0.7" />
            <text
              x="12"
              y="13"
              textAnchor="middle"
              fill="#E2E8F0"
              fontSize="8.5"
              fontWeight="700"
              fontFamily="Segoe UI, sans-serif"
            >
              {code}
            </text>
          </>
        );
      }
      return (
        <>
          <rect width="24" height="18" fill="#1E293B" />
          <circle cx="12" cy="9" r="5.5" fill="none" stroke="#38BDF8" strokeWidth="1.2" />
          <ellipse cx="12" cy="9" rx="2.5" ry="5.5" fill="none" stroke="#38BDF8" strokeWidth="1" />
          <line x1="6.5" y1="9" x2="17.5" y2="9" stroke="#38BDF8" strokeWidth="1" />
        </>
      );
  }
}

export const CountryFlag: React.FC<CountryFlagProps> = ({
  code,
  size = 'md',
  className = '',
  title,
}) => {
  const normalized = (code || 'OTHER').trim().toUpperCase();
  const label = title || COUNTRY_NAMES_RU[normalized] || normalized;

  return (
    <svg
      viewBox="0 0 24 18"
      aria-label={label}
      className={`inline-block shrink-0 overflow-hidden shadow-sm ring-1 ring-white/15 ${SIZE_CLASS[size]} ${className}`}
    >
      <title>{label}</title>
      {renderFlagGraphics(normalized)}
    </svg>
  );
};
