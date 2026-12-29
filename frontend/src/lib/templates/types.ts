export type EnvelopeTemplateId =
  | 'bank_finance'
  | 'devices_cloud'
  | 'subscriptions_utilities'
  | 'important_docs'
  | 'homelab_infra'
  | 'personal_letter';

export interface EnvelopeTemplate {
  id: EnvelopeTemplateId;
  category: 'finance' | 'digital' | 'legal' | 'personal';
  title: string;
  summary: string;
  markdown: string;
}
