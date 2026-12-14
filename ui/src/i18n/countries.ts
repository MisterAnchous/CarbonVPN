import { LANGUAGE_META, type Language } from './types';

const COUNTRY_NAMES: Record<Language, Record<string, string>> = {
  ru: {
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
    LT: 'Литва',
    AT: 'Австрия',
    ES: 'Испания',
    US: 'США',
    CA: 'Канада',
    TR: 'Турция',
    KZ: 'Казахстан',
    JP: 'Япония',
    KR: 'Южная Корея',
    BE: 'Бельгия',
    IE: 'Ирландия',
    UA: 'Украина',
    BY: 'Беларусь',
    BG: 'Болгария',
    CZ: 'Чехия',
    RS: 'Сербия',
    AM: 'Армения',
    GE: 'Грузия',
    AE: 'ОАЭ',
    SG: 'Сингапур',
    HK: 'Гонконг',
    TW: 'Тайвань',
    AU: 'Австралия',
    NZ: 'Новая Зеландия',
    AR: 'Аргентина',
    CL: 'Чили',
    BR: 'Бразилия',
    PE: 'Перу',
    IN: 'Индия',
    ID: 'Индонезия',
    TH: 'Таиланд',
    VN: 'Вьетнам',
    MY: 'Малайзия',
    PH: 'Филиппины',
    RO: 'Румыния',
    HU: 'Венгрия',
    SK: 'Словакия',
    HR: 'Хорватия',
    GR: 'Греция',
    PT: 'Португалия',
    DK: 'Дания',
    IS: 'Исландия',
    LU: 'Люксембург',
    MD: 'Молдова',
    IL: 'Израиль',
    MX: 'Мексика',
    ZA: 'ЮАР',
    EU: 'Европа',
    OTHER: 'Другие',
  },
  en: {
    DE: 'Germany',
    NL: 'Netherlands',
    RU: 'Russia',
    FI: 'Finland',
    SE: 'Sweden',
    PL: 'Poland',
    GB: 'United Kingdom',
    FR: 'France',
    IT: 'Italy',
    CH: 'Switzerland',
    NO: 'Norway',
    LV: 'Latvia',
    EE: 'Estonia',
    LT: 'Lithuania',
    AT: 'Austria',
    ES: 'Spain',
    US: 'United States',
    CA: 'Canada',
    TR: 'Turkey',
    KZ: 'Kazakhstan',
    JP: 'Japan',
    KR: 'South Korea',
    BE: 'Belgium',
    IE: 'Ireland',
    UA: 'Ukraine',
    BY: 'Belarus',
    BG: 'Bulgaria',
    CZ: 'Czechia',
    RS: 'Serbia',
    AM: 'Armenia',
    GE: 'Georgia',
    AE: 'UAE',
    SG: 'Singapore',
    HK: 'Hong Kong',
    TW: 'Taiwan',
    AU: 'Australia',
    NZ: 'New Zealand',
    AR: 'Argentina',
    CL: 'Chile',
    BR: 'Brazil',
    PE: 'Peru',
    IN: 'India',
    ID: 'Indonesia',
    TH: 'Thailand',
    VN: 'Vietnam',
    MY: 'Malaysia',
    PH: 'Philippines',
    RO: 'Romania',
    HU: 'Hungary',
    SK: 'Slovakia',
    HR: 'Croatia',
    GR: 'Greece',
    PT: 'Portugal',
    DK: 'Denmark',
    IS: 'Iceland',
    LU: 'Luxembourg',
    MD: 'Moldova',
    IL: 'Israel',
    MX: 'Mexico',
    ZA: 'South Africa',
    EU: 'Europe',
    OTHER: 'Other',
  },
  'zh-CN': {
    DE: '德国',
    NL: '荷兰',
    RU: '俄罗斯',
    FI: '芬兰',
    SE: '瑞典',
    PL: '波兰',
    GB: '英国',
    FR: '法国',
    IT: '意大利',
    CH: '瑞士',
    NO: '挪威',
    LV: '拉脱维亚',
    EE: '爱沙尼亚',
    LT: '立陶宛',
    AT: '奥地利',
    ES: '西班牙',
    US: '美国',
    CA: '加拿大',
    TR: '土耳其',
    KZ: '哈萨克斯坦',
    JP: '日本',
    KR: '韩国',
    BE: '比利时',
    IE: '爱尔兰',
    UA: '乌克兰',
    BY: '白俄罗斯',
    BG: '保加利亚',
    CZ: '捷克',
    RS: '塞尔维亚',
    AM: '亚美尼亚',
    GE: '格鲁吉亚',
    AE: '阿联酋',
    SG: '新加坡',
    HK: '中国香港',
    TW: '中国台湾',
    AU: '澳大利亚',
    NZ: '新西兰',
    AR: '阿根廷',
    CL: '智利',
    BR: '巴西',
    PE: '秘鲁',
    IN: '印度',
    ID: '印度尼西亚',
    TH: '泰国',
    VN: '越南',
    MY: '马来西亚',
    PH: '菲律宾',
    RO: '罗马尼亚',
    HU: '匈牙利',
    SK: '斯洛伐克',
    HR: '克罗地亚',
    GR: '希腊',
    PT: '葡萄牙',
    DK: '丹麦',
    IS: '冰岛',
    LU: '卢森堡',
    MD: '摩尔多瓦',
    IL: '以色列',
    MX: '墨西哥',
    ZA: '南非',
    EU: '欧洲',
    OTHER: '其他地区',
  },
};

const displayNamesCache = new Map<Language, Intl.DisplayNames | null>();

function getDisplayNames(lang: Language): Intl.DisplayNames | null {
  if (displayNamesCache.has(lang)) return displayNamesCache.get(lang) ?? null;
  try {
    const instance =
      typeof Intl !== 'undefined' && typeof Intl.DisplayNames === 'function'
        ? new Intl.DisplayNames([LANGUAGE_META[lang].intlLocale], { type: 'region' })
        : null;
    displayNamesCache.set(lang, instance);
    return instance;
  } catch {
    displayNamesCache.set(lang, null);
    return null;
  }
}

export function getCountryName(
  code?: string | null,
  fallbackRu?: string | null,
  lang: Language = 'ru',
): string {
  const normalized = (code || 'OTHER').trim().toUpperCase();
  const mapped = COUNTRY_NAMES[lang][normalized];
  if (mapped) return mapped;

  if (/^[A-Z]{2}$/.test(normalized)) {
    const intlName = getDisplayNames(lang)?.of(normalized);
    if (intlName && intlName !== normalized) return intlName;
  }

  if (lang === 'ru' && fallbackRu?.trim()) return fallbackRu.trim();
  return normalized === 'OTHER' ? COUNTRY_NAMES[lang].OTHER : normalized;
}

export function matchesCountryQuery(
  code: string,
  fallbackRu: string | undefined,
  queryLower: string,
  activeLang: Language,
): boolean {
  if (!queryLower) return true;
  if (code.toLowerCase().includes(queryLower)) return true;
  if (fallbackRu?.toLowerCase().includes(queryLower)) return true;
  if (getCountryName(code, fallbackRu, activeLang).toLowerCase().includes(queryLower)) return true;
  if (activeLang !== 'en' && getCountryName(code, fallbackRu, 'en').toLowerCase().includes(queryLower)) {
    return true;
  }
  return false;
}
