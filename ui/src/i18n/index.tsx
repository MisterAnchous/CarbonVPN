import React, { createContext, useCallback, useContext, useMemo } from 'react';
import { getCountryName as resolveCountryName } from './countries';
import { en } from './locales/en';
import { ru, type TranslationKey } from './locales/ru';
import { zhCN } from './locales/zh-CN';
import { LANGUAGE_META, normalizeLanguage, type Language } from './types';

export {
  LANGUAGE_META,
  SUPPORTED_LANGUAGES,
  detectBrowserLanguage,
  normalizeLanguage,
  tryNormalizeLanguage,
  type Language,
  type LanguageMeta,
} from './types';
export { matchesCountryQuery } from './countries';
export type { TranslationKey } from './locales/ru';

const DICTIONARIES: Record<Language, Record<TranslationKey, string>> = {
  ru,
  en,
  'zh-CN': zhCN,
};

let activeLanguage: Language = 'ru';

export function getActiveLanguage(): Language {
  return activeLanguage;
}

export function setActiveLanguage(language: Language): void {
  activeLanguage = normalizeLanguage(language, 'en');
}

export function getIntlLocale(lang: Language = activeLanguage): string {
  return LANGUAGE_META[lang].intlLocale;
}

export function translate(
  key: TranslationKey,
  params?: Record<string, string | number>,
  lang: Language = activeLanguage,
): string {
  const dict = DICTIONARIES[lang] ?? DICTIONARIES.en;
  let text = dict[key] ?? DICTIONARIES.en[key] ?? DICTIONARIES.ru[key] ?? key;
  if (params) {
    for (const [paramKey, paramValue] of Object.entries(params)) {
      text = text.replaceAll(`{${paramKey}}`, String(paramValue));
    }
  }
  return text;
}

export function formatNodeCount(n: number, lang: Language = activeLanguage): string {
  if (lang === 'zh-CN') return `${n} 个节点`;
  if (lang === 'en') return n === 1 ? '1 server' : `${n} servers`;
  const end = Math.abs(n) % 10;
  const tail = Math.abs(n) % 100;
  const suffix =
    tail > 10 && tail < 15 ? ' серверов' : end === 1 ? ' сервер' : end > 1 && end < 5 ? ' сервера' : ' серверов';
  return `${n}${suffix}`;
}

export function getCountryName(
  code?: string | null,
  fallbackRu?: string | null,
  lang: Language = activeLanguage,
): string {
  return resolveCountryName(code, fallbackRu, lang);
}

export interface I18nContextValue {
  language: Language;
  locale: string;
  savingLanguage: boolean;
  setLanguage: (language: Language) => Promise<void>;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  formatNodeCount: (n: number) => string;
  getCountryName: (code?: string | null, fallbackRu?: string | null) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({
  language,
  savingLanguage,
  setLanguage,
  children,
}: React.PropsWithChildren<{
  language: Language;
  savingLanguage: boolean;
  setLanguage: (language: Language) => Promise<void>;
}>) {
  setActiveLanguage(language);

  const t = useCallback(
    (key: TranslationKey, params?: Record<string, string | number>) => translate(key, params, language),
    [language],
  );

  const nodeCount = useCallback((n: number) => formatNodeCount(n, language), [language]);
  const countryName = useCallback(
    (code?: string | null, fallbackRu?: string | null) => resolveCountryName(code, fallbackRu, language),
    [language],
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      language,
      locale: LANGUAGE_META[language].intlLocale,
      savingLanguage,
      setLanguage,
      t,
      formatNodeCount: nodeCount,
      getCountryName: countryName,
    }),
    [language, savingLanguage, setLanguage, t, nodeCount, countryName],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (ctx) return ctx;
  const lang = activeLanguage;
  return {
    language: lang,
    locale: LANGUAGE_META[lang].intlLocale,
    savingLanguage: false,
    setLanguage: async () => {},
    t: (key, params) => translate(key, params, lang),
    formatNodeCount: (n) => formatNodeCount(n, lang),
    getCountryName: (code, fallbackRu) => resolveCountryName(code, fallbackRu, lang),
  };
}
