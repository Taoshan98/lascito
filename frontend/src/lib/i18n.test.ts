import { describe, expect, it } from 'vitest';
import { detectBrowserLocale, dict, SUPPORTED_LOCALES } from './i18n';

describe('8-language i18n completeness and browser detection', () => {
  it('defines identical non-empty keys across all 8 locales', () => {
    expect(SUPPORTED_LOCALES).toHaveLength(8);
    const baseKeys = Object.keys(dict.it).sort();
    for (const loc of SUPPORTED_LOCALES) {
      const target = dict[loc.code];
      expect(Object.keys(target).sort()).toEqual(baseKeys);
      for (const k of baseKeys) {
        const val = target[k as keyof typeof target];
        expect(val.trim().length, `empty key ${loc.code}.${k}`).toBeGreaterThan(0);
      }
    }
  });

  it('maps regional browser locales accurately with English fallback', () => {
    expect(detectBrowserLocale(['zh-CN'])).toBe('zh');
    expect(detectBrowserLocale(['zh-TW', 'en-US'])).toBe('zh');
    expect(detectBrowserLocale(['pt-BR'])).toBe('pt');
    expect(detectBrowserLocale(['es-MX'])).toBe('es');
    expect(detectBrowserLocale(['de-AT'])).toBe('de');
    expect(detectBrowserLocale(['fr-CA'])).toBe('fr');
    expect(detectBrowserLocale(['ja-JP'])).toBe('ja');
    expect(detectBrowserLocale(['it-IT'])).toBe('it');
    expect(detectBrowserLocale(['sv-SE', 'nb-NO'])).toBe('en');
  });
});
