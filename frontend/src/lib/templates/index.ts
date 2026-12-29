import type { Locale } from '../i18n';
import { deTemplates } from './de';
import { enTemplates } from './en';
import { esTemplates } from './es';
import { frTemplates } from './fr';
import { itTemplates } from './it';
import { jaTemplates } from './ja';
import { ptTemplates } from './pt';
import type { EnvelopeTemplate, EnvelopeTemplateId } from './types';
import { zhTemplates } from './zh';

export type { EnvelopeTemplate, EnvelopeTemplateId };

const BY_LOCALE: Record<Locale, EnvelopeTemplate[]> = {
  it: itTemplates,
  en: enTemplates,
  es: esTemplates,
  zh: zhTemplates,
  de: deTemplates,
  fr: frTemplates,
  pt: ptTemplates,
  ja: jaTemplates,
};

export function getEnvelopeTemplates(locale: Locale): EnvelopeTemplate[] {
  return BY_LOCALE[locale] ?? enTemplates;
}
