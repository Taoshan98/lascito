import type { DictKey, Locale } from '../../lib/i18n';

export interface OwnerInfo {
  username: string;
  email: string;
  simulation_email: string;
  totp_enabled: boolean;
  recovery_codes_remaining: number;
  locale: Locale;
}

export type ChannelKind =
  | 'ntfy'
  | 'gotify'
  | 'discord'
  | 'slack'
  | 'pushover'
  | 'webhook'
  | 'apprise_api';

export interface ChannelView {
  id: string;
  name: string;
  kind: ChannelKind;
  enabled: boolean;
  events: string[];
  config: {
    server_url?: string | null;
    topic?: string | null;
    username?: string | null;
    priority?: number | null;
    endpoint_url?: string | null;
    tag?: string | null;
    notify_type?: string | null;
    url?: string | null;
    has_bearer_token?: boolean;
    has_password?: boolean;
    has_app_token?: boolean;
    has_user_key?: boolean;
    has_webhook_url?: boolean;
    has_auth_header?: boolean;
    has_hmac_secret?: boolean;
    has_urls?: boolean;
  };
  last_test_ok: boolean | null;
  last_test_at: number | null;
  last_error: string | null;
}

export interface SwitchCfg {
  check_in_interval_days: number;
  reminder_count: number;
  reminder_interval_days: number;
  grace_days: number;
  guardian_wait_days: number;
  guardian_pause_days: number;
  guardian_max_pauses: number;
  max_passive_ext_days: number;
  guardian_ping_enabled: boolean;
  guardian_ping_interval_days: number;
}

export interface PasskeyView {
  id: string;
  credential_id: string;
  name: string;
  aaguid: string;
  created_at: number;
  last_used_at: number | null;
}

export interface OidcCfg {
  enabled: boolean;
  provider_name: string;
  issuer_url: string;
  client_id: string;
  client_secret: string;
  has_client_secret: boolean;
  scopes: string;
  linked_subject: string | null;
  linked_issuer: string | null;
  allow_email_match: boolean;
  redirect_uri: string;
}

export interface SmtpCfg {
  enabled: boolean;
  host: string;
  port: number;
  username: string;
  password: string;
  has_password: boolean;
  from_email: string;
  from_name: string;
  tls_mode: string;
}

export interface TgCfg {
  enabled: boolean;
  bot_token: string;
  has_bot_token: boolean;
  owner_chat_id: string;
}

export interface GuardianItem {
  id: string;
  name: string;
  email: string;
  telegram_chat_id?: string | null;
  locale: Locale;
  enabled: boolean;
  last_ping_sent_at?: number | null;
  last_confirmed_at?: number | null;
}

export interface HealthLogItem {
  id: number;
  ok: boolean;
  latency_ms: number | null;
  error_message: string | null;
  checked_at: number;
}

export interface AuditItem {
  id: number;
  category: string;
  action: string;
  actor: string;
  created_at: number;
}

export interface S3Cfg {
  enabled: boolean;
  endpoint: string;
  region: string;
  bucket: string;
  prefix: string;
  force_path_style: boolean;
  access_key: string;
  secret_key: string;
  has_access_key: boolean;
  has_secret_key: boolean;
  sync_blobs: boolean;
  sync_db_snapshots: boolean;
  last_sync_at: number | null;
  last_error: string | null;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  release_url: string;
  release_name: string;
  published_at: string | null;
  checked_at: number;
}

export interface SystemInfo {
  version: string;
  repository: string;
  releases_url: string;
  license: string;
  image: string;
  cached_update: UpdateCheckResult | null;
}

export const TAB_IDS = [
  'timing',
  'notifications',
  'guardians',
  'storage',
  'security',
  'profile',
  'activity',
  'about',
] as const;
export type TabId = (typeof TAB_IDS)[number];

export const CHANNEL_KINDS: ReadonlyArray<{ value: ChannelKind; label: string }> = [
  { value: 'ntfy', label: 'ntfy' },
  { value: 'gotify', label: 'Gotify' },
  { value: 'discord', label: 'Discord' },
  { value: 'slack', label: 'Slack' },
  { value: 'pushover', label: 'Pushover' },
  { value: 'webhook', label: 'Webhook (HMAC)' },
  { value: 'apprise_api', label: 'Apprise API' },
];

export const EVENT_OPTIONS: ReadonlyArray<{ id: string; key: DictKey }> = [
  { id: 'checkin_reminder', key: 'evCheckinReminder' },
  { id: 'grace_urgent', key: 'evGraceUrgent' },
  { id: 'smtp_unhealthy', key: 'evSmtpUnhealthy' },
  { id: 'guardian_alert', key: 'evGuardianAlert' },
  { id: 'delivery_started', key: 'evDeliveryStarted' },
];
