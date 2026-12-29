import { describe, expect, it } from 'vitest';
import { SUPPORTED_LOCALES } from '../i18n';
import { getEnvelopeTemplates, type EnvelopeTemplateId } from './index';

const EXPECTED_IDS: EnvelopeTemplateId[] = [
  'bank_finance',
  'devices_cloud',
  'subscriptions_utilities',
  'important_docs',
  'homelab_infra',
  'personal_letter',
];

describe('guided envelope templates', () => {
  it('provides all 6 non-empty structured templates across all 8 locales', () => {
    expect(SUPPORTED_LOCALES.length).toBe(8);
    for (const loc of SUPPORTED_LOCALES) {
      const list = getEnvelopeTemplates(loc.code);
      expect(list.map((t) => t.id)).toEqual(EXPECTED_IDS);
      for (const tpl of list) {
        expect(tpl.title.trim().length).toBeGreaterThan(2);
        expect(tpl.summary.trim().length).toBeGreaterThan(8);
        expect(tpl.markdown.trim().length).toBeGreaterThan(80);
      }
    }
  });
});
