import React from 'react';
import {
  Bot,
  Code2,
  Crosshair,
  Film,
  Gamepad2,
  Globe,
  MessageSquare,
  Monitor,
  Music,
  Shield,
  Target,
  Trophy,
  Zap,
} from 'lucide-react';
import type { TranslationKey } from '../i18n';

interface TunnelIconProps {
  icon?: string | null;
  className?: string;
  framed?: boolean;
}

export const TUNNEL_ICON_OPTIONS: ReadonlyArray<{ key: string; labelKey: TranslationKey }> = [
  { key: 'gamepad', labelKey: 'tunnelIcon.gamepad' },
  { key: 'trophy', labelKey: 'tunnelIcon.trophy' },
  { key: 'crosshair', labelKey: 'tunnelIcon.crosshair' },
  { key: 'shield', labelKey: 'tunnelIcon.shield' },
  { key: 'globe', labelKey: 'tunnelIcon.globe' },
  { key: 'bot', labelKey: 'tunnelIcon.bot' },
  { key: 'film', labelKey: 'tunnelIcon.film' },
  { key: 'message', labelKey: 'tunnelIcon.message' },
  { key: 'music', labelKey: 'tunnelIcon.music' },
  { key: 'code', labelKey: 'tunnelIcon.code' },
  { key: 'zap', labelKey: 'tunnelIcon.zap' },
  { key: 'monitor', labelKey: 'tunnelIcon.monitor' },
];

export const TunnelIcon: React.FC<TunnelIconProps> = ({
  icon,
  className = 'w-4 h-4',
  framed = false,
}) => {
  if (framed) {
    // Scale the tile and glyph from one centre, including at fractional Windows DPI.
    return (
      <svg viewBox="0 0 40 40" className="tunnel-icon" aria-hidden="true">
        <rect x=".5" y=".5" width="39" height="39" rx="11.5" fill="#19191e" stroke="#31343a" />
        <g transform="translate(10 10) scale(0.83333333)">
          <TunnelIcon icon={icon} className="" />
        </g>
      </svg>
    );
  }
  const key = (icon || 'shield').toLowerCase().trim();
  switch (key) {
    case 'gamepad':
    case 'game':
      return <Gamepad2 className={className} />;
    case 'trophy':
    case 'tournament':
      return <Trophy className={className} />;
    case 'target':
      return <Target className={className} />;
    case 'crosshair':
    case 'shooter':
      return <Crosshair className={className} />;
    case 'globe':
    case 'web':
    case 'browser':
      return <Globe className={className} />;
    case 'bot':
    case 'ai':
      return <Bot className={className} />;
    case 'film':
    case 'video':
    case 'youtube':
      return <Film className={className} />;
    case 'message':
    case 'discord':
    case 'chat':
      return <MessageSquare className={className} />;
    case 'music':
      return <Music className={className} />;
    case 'code':
    case 'dev':
      return <Code2 className={className} />;
    case 'zap':
    case 'direct':
      return <Zap className={className} />;
    case 'monitor':
    case 'app':
      return <Monitor className={className} />;
    case 'shield':
    default:
      return <Shield className={className} />;
  }
};
