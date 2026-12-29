import { t, tf, type DictKey, type Locale } from './i18n';

export type BadgeTone = 'safe' | 'warn' | 'danger' | 'accent' | 'neutral';

export function formatSwitchState(
  state: string,
  locale: Locale,
): { label: string; description: string; tone: BadgeTone } {
  if (state === 'DRAFT') {
    return { label: t(locale, 'stDraftLabel'), description: t(locale, 'stDraftDesc'), tone: 'neutral' };
  }
  if (state === 'ARMED') {
    return { label: t(locale, 'stArmedLabel'), description: t(locale, 'stArmedDesc'), tone: 'safe' };
  }
  if (state.startsWith('REMINDER')) {
    return { label: t(locale, 'stReminderLabel'), description: t(locale, 'stReminderDesc'), tone: 'warn' };
  }
  if (state === 'GRACE') {
    return { label: t(locale, 'stGraceLabel'), description: t(locale, 'stGraceDesc'), tone: 'warn' };
  }
  if (state === 'GUARDIAN_PINGED') {
    return { label: t(locale, 'stGuardianLabel'), description: t(locale, 'stGuardianDesc'), tone: 'warn' };
  }
  if (state === 'PAUSED_BY_GUARDIAN') {
    return { label: t(locale, 'stPausedLabel'), description: t(locale, 'stPausedDesc'), tone: 'accent' };
  }
  if (state === 'DELIVERING') {
    return { label: t(locale, 'stDeliveringLabel'), description: t(locale, 'stDeliveringDesc'), tone: 'danger' };
  }
  if (state === 'DELIVERED_LOCKED') {
    return { label: t(locale, 'stLockedLabel'), description: t(locale, 'stLockedDesc'), tone: 'danger' };
  }
  return {
    label: state.replaceAll('_', ' ').toLowerCase(),
    description: '',
    tone: 'neutral',
  };
}

export function formatTier(tier: string, locale: Locale): { name: string; shortDesc: string } {
  switch (tier) {
    case 'silent_link':
      return { name: t(locale, 'tier1Name'), shortDesc: t(locale, 'tier1Desc') };
    case 'split_channel':
      return { name: t(locale, 'tier2Name'), shortDesc: t(locale, 'tier2Desc') };
    case 'e2ee_passphrase':
      return { name: t(locale, 'tier3aName'), shortDesc: t(locale, 'tier3aDesc') };
    case 'e2ee_invite_xwing':
      return { name: t(locale, 'tier3bName'), shortDesc: t(locale, 'tier3bDesc') };
    case 'shamir_threshold':
      return { name: t(locale, 'tier4Name'), shortDesc: t(locale, 'tier4Desc') };
    default:
      return { name: tier, shortDesc: '' };
  }
}

export function formatRecipientStatus(status: string, locale: Locale): { label: string; tone: BadgeTone } {
  switch (status) {
    case 'active':
      return { label: t(locale, 'recReady'), tone: 'safe' };
    case 'pending_invite':
      return { label: t(locale, 'recPendingInvite'), tone: 'warn' };
    case 'disabled':
      return { label: t(locale, 'recDisabled'), tone: 'neutral' };
    default:
      return { label: status.replaceAll('_', ' '), tone: 'neutral' };
  }
}

export function formatItemType(itemType: string, locale: Locale): string {
  switch (itemType) {
    case 'letter':
      return t(locale, 'itemLetter');
    case 'managed_media':
      return t(locale, 'itemMedia');
    case 'external_ref':
      return t(locale, 'itemExternalRef');
    default:
      return itemType;
  }
}

export function formatHeartbeatKind(kind: string, locale: Locale): string {
  return kind === 'active_human' ? t(locale, 'hbKindManual') : t(locale, 'hbKindAuto');
}

export function formatHeartbeatAction(action: string, locale: Locale): string {
  const normalized = action.toLowerCase();
  if (normalized.includes('reset')) return t(locale, 'hbActReset');
  if (normalized.includes('extend')) return t(locale, 'hbActExtend');
  if (normalized.includes('cap')) return t(locale, 'hbActCap');
  if (normalized.includes('ignor') || normalized.includes('skip')) return t(locale, 'hbActIgnore');
  if (normalized.includes('draft')) return t(locale, 'hbActDraft');
  return action.replaceAll('_', ' ');
}

export function formatAuditCategory(cat: string, locale: Locale): string {
  switch (cat) {
    case 'auth':
      return t(locale, 'catAuth');
    case 'account':
      return t(locale, 'catAccount');
    case 'security':
      return t(locale, 'catSecurity');
    case 'switch':
      return t(locale, 'catSwitch');
    case 'recipient':
      return t(locale, 'catRecipient');
    case 'guardian':
      return t(locale, 'catGuardian');
    case 'heartbeat':
      return t(locale, 'catHeartbeat');
    case 'delivery':
      return t(locale, 'catDelivery');
    case 'checkin':
      return t(locale, 'catCheckin');
    case 'notifications':
    case 'notification':
    case 'smtp':
    case 'telegram':
      return t(locale, 'catNotifications');
    case 'simulation':
      return t(locale, 'catSimulation');
    case 'storage':
      return t(locale, 'catStorage');
    case 'vault':
      return t(locale, 'catVault');
    default:
      return cat;
  }
}

const AUDIT_ACTION_KEYS: Record<string, DictKey> = {
  owner_setup: 'actOwnerSetup',
  login_success: 'actLoginSuccess',
  login_failed: 'actLoginFailed',
  totp_failed: 'actTotpFailed',
  totp_enabled: 'actTotpEnabled',
  totp_disabled: 'actTotpDisabled',
  config_updated: 'actConfigUpdated',
  armed: 'actArmed',
  disarmed: 'actDisarmed',
  checkin: 'actCheckin',
  active_checkin: 'actCheckin',
  emergency_unlock: 'actEmergencyUnlock',
  created: 'actCreated',
  updated: 'actUpdated',
  deleted: 'actDeleted',
  password_changed: 'actPasswordChanged',
  profile_updated: 'actProfileUpdated',
  portal_tokens_revoked: 'actTokensRevoked',
  xwing_invite_accepted: 'actInviteAccepted',
  recipient_dispatched: 'actRecipientDispatched',
  reminder_sent: 'actReminderSent',
  entered_grace: 'actEnteredGrace',
  guardian_pinged: 'actGuardianPinged',
  paused_switch: 'actGuardianPaused',
  delivered_locked: 'actDeliveredLocked',
  active_reset: 'actActiveReset',
  passive_extended: 'actPassiveExtended',
  smtp_updated: 'actSmtpUpdated',
  telegram_updated: 'actTelegramUpdated',
  channel_created: 'actChannelCreated',
  channel_updated: 'actChannelUpdated',
  channel_deleted: 'actChannelDeleted',
  s3_updated: 'actS3Updated',
  s3_synced: 'actS3Synced',
  emergency_kit_exported: 'actKitExported',
  started: 'actStarted',
  paused_by_guardian: 'actGuardianPaused',
  snoozed: 'actSnoozed',
  snooze_cancelled: 'actSnoozeCancelled',
  confirm_ping_sent: 'actConfirmPingSent',
  contact_confirmed: 'actContactConfirmed',
  passkey_registered: 'actPasskeyRegistered',
  passkey_deleted: 'actPasskeyDeleted',
  passkey_login_success: 'actPasskeyLogin',
  oidc_config_updated: 'actOidcUpdated',
  oidc_unlinked: 'actOidcUnlinked',
  oidc_login_success: 'actOidcLogin',
  oidc_denied: 'actOidcDenied',
  oidc_invalid_token: 'actOidcInvalidToken',
};

export function formatAuditAction(action: string, locale: Locale): string {
  const key = AUDIT_ACTION_KEYS[action];
  if (key) return t(locale, key);
  return action.replaceAll('_', ' ');
}

export function formatCountdown(
  nextEpoch: number | null | undefined,
  serverNow: number,
  locale: Locale,
): string {
  if (!nextEpoch) return '—';
  const diff = nextEpoch - serverNow;
  if (diff <= 0) return t(locale, 'cdDueNow');
  const days = Math.floor(diff / 86400);
  const hours = Math.floor((diff % 86400) / 3600);
  if (days === 0 && hours === 0) return t(locale, 'cdLessThanHour');
  if (days === 0) return tf(locale, hours === 1 ? 'cdHourOne' : 'cdHourMany', { n: hours });
  const dayStr = tf(locale, days === 1 ? 'cdDayOne' : 'cdDayMany', { n: days });
  if (hours === 0) return dayStr;
  const hourStr = tf(locale, hours === 1 ? 'cdHourOne' : 'cdHourMany', { n: hours });
  return `${dayStr}, ${hourStr}`;
}

export function initials(name: string): string {
  const parts = name
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
}
