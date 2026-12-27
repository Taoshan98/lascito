import { de } from './locales/de';
import { en } from './locales/en';
import { es } from './locales/es';
import { fr } from './locales/fr';
import { it, type DictKey, type MessageDict } from './locales/it';
import { ja } from './locales/ja';
import { pt } from './locales/pt';
import { zh } from './locales/zh';

export type Locale = 'it' | 'en' | 'es' | 'zh' | 'de' | 'fr' | 'pt' | 'ja';
export type { DictKey, MessageDict };

export const SUPPORTED_LOCALES: ReadonlyArray<{ code: Locale; nativeName: string; bcp47: string }> = [
  { code: 'it', nativeName: 'Italiano', bcp47: 'it-IT' },
  { code: 'en', nativeName: 'English', bcp47: 'en-US' },
  { code: 'es', nativeName: 'Español', bcp47: 'es-ES' },
  { code: 'zh', nativeName: '中文', bcp47: 'zh-CN' },
  { code: 'de', nativeName: 'Deutsch', bcp47: 'de-DE' },
  { code: 'fr', nativeName: 'Français', bcp47: 'fr-FR' },
  { code: 'pt', nativeName: 'Português', bcp47: 'pt-BR' },
  { code: 'ja', nativeName: '日本語', bcp47: 'ja-JP' },
];

export const LOCALE_BCP47: Record<Locale, string> = {
  it: 'it-IT',
  en: 'en-US',
  es: 'es-ES',
  zh: 'zh-CN',
  de: 'de-DE',
  fr: 'fr-FR',
  pt: 'pt-BR',
  ja: 'ja-JP',
};

const LOCALE_STORAGE_KEY = 'lascito_locale';

export function isSupportedLocale(value: string | null | undefined): value is Locale {
  return SUPPORTED_LOCALES.some((item) => item.code === value);
}

export function detectBrowserLocale(overrideLanguages?: ReadonlyArray<string>): Locale {
  const candidates =
    overrideLanguages ??
    (typeof navigator !== 'undefined'
      ? Array.isArray(navigator.languages) && navigator.languages.length > 0
        ? navigator.languages
        : [navigator.language]
      : []);

  for (const raw of candidates) {
    if (!raw) continue;
    const normalized = raw.trim().toLowerCase();
    const base = normalized.split(/[-_]/)[0];
    if (isSupportedLocale(base)) return base;
  }
  return 'en';
}

export function getInitialLocale(): Locale {
  try {
    const stored = typeof localStorage !== 'undefined' ? localStorage.getItem(LOCALE_STORAGE_KEY) : null;
    if (isSupportedLocale(stored)) return stored;
  } catch {
    // ignore storage errors
  }
  return detectBrowserLocale();
}

export const dict: Record<Locale, MessageDict> = {
  it,
  en,
  es,
  zh,
  de,
  fr,
  pt,
  ja,
};

export function t(locale: Locale, key: DictKey): string {
  return dict[locale]?.[key] ?? dict.en[key] ?? dict.it[key];
}

export function tf(
  locale: Locale,
  key: DictKey,
  params: Record<string, string | number>,
): string {
  let out = t(locale, key);
  for (const [k, v] of Object.entries(params)) {
    out = out.replaceAll(`{${k}}`, String(v));
  }
  return out;
}

export function localeNativeName(locale: Locale): string {
  return SUPPORTED_LOCALES.find((l) => l.code === locale)?.nativeName ?? locale;
}

export function applyHtmlLang(locale: Locale): void {
  if (typeof document !== 'undefined') {
    document.documentElement.lang = locale;
  }
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    }
  } catch {
    // ignore storage errors
  }
}
