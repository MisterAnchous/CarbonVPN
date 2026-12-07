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

interface TunnelIconProps {
  icon?: string | null;
  className?: string;
}

export const TUNNEL_ICON_OPTIONS = [
  { key: 'gamepad', label: 'Игры' },
  { key: 'trophy', label: 'Турниры / Спорт' },
  { key: 'crosshair', label: 'Шутеры' },
  { key: 'shield', label: 'Защита' },
  { key: 'globe', label: 'Браузер / Сайты' },
  { key: 'bot', label: 'Нейросети' },
  { key: 'film', label: 'Видео / YouTube' },
  { key: 'message', label: 'Мессенджер' },
  { key: 'music', label: 'Музыка' },
  { key: 'code', label: 'Разработка' },
  { key: 'zap', label: 'Прямой / Быстрый' },
  { key: 'monitor', label: 'Программа' },
] as const;

export const TunnelIcon: React.FC<TunnelIconProps> = ({
  icon,
  className = 'w-4 h-4',
}) => {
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
