export type Language = 'ru' | 'en' | 'zh-CN';

export const SUPPORTED_LANGUAGES: readonly Language[] = ['ru', 'en', 'zh-CN'] as const;

export interface LanguageMeta {
  code: Language;
  nativeLabel: string;
  intlLocale: string;
  htmlLang: string;
}

export const LANGUAGE_META: Record<Language, LanguageMeta> = {
  ru: {
    code: 'ru',
    nativeLabel: 'Русский',
    intlLocale: 'ru-RU',
    htmlLang: 'ru',
  },
  en: {
    code: 'en',
    nativeLabel: 'English',
    intlLocale: 'en-US',
    htmlLang: 'en',
  },
  'zh-CN': {
    code: 'zh-CN',
    nativeLabel: '简体中文',
    intlLocale: 'zh-CN',
    htmlLang: 'zh-CN',
  },
};

export function tryNormalizeLanguage(raw?: string | null): Language | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/_/g, '-').toLowerCase();
  if (!trimmed) return null;
  if (trimmed === 'ru' || trimmed.startsWith('ru-')) return 'ru';
  if (trimmed === 'zh' || trimmed.startsWith('zh-')) return 'zh-CN';
  if (trimmed === 'en' || trimmed.startsWith('en-')) return 'en';
  return null;
}

export function normalizeLanguage(raw?: string | null, fallback: Language = 'en'): Language {
  return tryNormalizeLanguage(raw) ?? fallback;
}

export function detectBrowserLanguage(): Language {
  if (typeof navigator === 'undefined') return 'en';
  const candidates = [
    ...(Array.isArray(navigator.languages) ? navigator.languages : []),
    navigator.language,
  ];
  for (const candidate of candidates) {
    const matched = tryNormalizeLanguage(candidate);
    if (matched) return matched;
  }
  return 'en';
}
