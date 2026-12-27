import type { Locale } from './i18n';

export type BadgeTone = 'safe' | 'warn' | 'danger' | 'accent' | 'neutral';

export function formatSwitchState(
  state: string,
  locale: Locale,
): { label: string; description: string; tone: BadgeTone } {
  const it = locale === 'it';
  if (state === 'DRAFT') {
    return {
      label: it ? 'In preparazione' : 'Preparing',
      description: it
        ? 'Prepara le buste con calma: nessuno verrà contattato finché non attivi Lascito.'
        : 'Prepare your envelopes at your own pace: no one will be contacted until you activate Lascito.',
      tone: 'neutral',
    };
  }
  if (state === 'ARMED') {
    return {
      label: it ? 'Attivo e protetto' : 'Active & protected',
      description: it
        ? 'Tutto procede regolarmente. Conferma di stare bene prima della prossima scadenza.'
        : 'Everything is running smoothly. Check in before the next deadline.',
      tone: 'safe',
    };
  }
  if (state.startsWith('REMINDER')) {
    return {
      label: it ? 'In attesa di risposta' : 'Waiting for check-in',
      description: it
        ? 'Ti abbiamo inviato un promemoria. Conferma che stai bene per azzerare il timer.'
        : 'We sent you a reminder. Confirm you are okay to reset the timer.',
      tone: 'warn',
    };
  }
  if (state === 'GRACE') {
    return {
      label: it ? 'Periodo di attesa' : 'Grace period',
      description: it
        ? 'Ultimo margine prima di avvisare i contatti fidati o procedere alla consegna.'
        : 'Final window before alerting your trusted contacts or starting delivery.',
      tone: 'warn',
    };
  }
  if (state === 'GUARDIAN_PINGED') {
    return {
      label: it ? 'Contatti fidati avvisati' : 'Trusted contacts notified',
      description: it
        ? 'Abbiamo chiesto una verifica ai tuoi contatti fidati. Puoi comunque annullare confermando qui.'
        : 'We asked your trusted contacts to check on you. You can still reset by checking in here.',
      tone: 'warn',
    };
  }
  if (state === 'PAUSED_BY_GUARDIAN') {
    return {
      label: it ? 'In pausa da contatto fidato' : 'Paused by trusted contact',
      description: it
        ? 'Un contatto fidato ha confermato che stai bene e ha sospeso temporaneamente la consegna.'
        : 'A trusted contact confirmed you are safe and paused delivery temporarily.',
      tone: 'accent',
    };
  }
  if (state === 'DELIVERING') {
    return {
      label: it ? 'Consegna in corso' : 'Delivery in progress',
      description: it
        ? 'Le buste stanno per essere consegnate. Conferma ora se si tratta di un errore.'
        : 'Envelopes are being delivered. Check in now if this was a mistake.',
      tone: 'danger',
    };
  }
  if (state === 'DELIVERED_LOCKED') {
    return {
      label: it ? 'Consegnato e bloccato' : 'Delivered & locked',
      description: it
        ? 'Le buste sono state consegnate. L’archivio è ora in sola lettura.'
        : 'The envelopes have been delivered. The vault is now read-only.',
      tone: 'danger',
    };
  }
  return {
    label: state.replaceAll('_', ' ').toLowerCase(),
    description: '',
    tone: 'neutral',
  };
}

export function formatTier(tier: string, locale: Locale): { name: string; shortDesc: string } {
  const it = locale === 'it';
  switch (tier) {
    case 'silent_link':
      return {
        name: it ? 'Semplice' : 'Simple',
        shortDesc: it
          ? 'Accesso tramite link privato, con PIN opzionale. Ideale per familiari.'
          : 'Private link access with optional PIN. Best for family members.',
      };
    case 'e2ee_passphrase':
      return {
        name: it ? 'Parola segreta' : 'Secret phrase',
        shortDesc: it
          ? 'Protetta da una frase segreta che conoscete solo tu e il destinatario.'
          : 'Protected by a secret phrase known only to you and the recipient.',
      };
    case 'split_channel':
      return {
        name: it ? 'Doppia chiave' : 'Two-part key',
        shortDesc: it
          ? 'Richiede sia il link inviato via email sia un codice consegnato a parte.'
          : 'Requires both the emailed link and a separate personal code.',
      };
    case 'e2ee_invite_xwing':
      return {
        name: it ? 'Invito personale' : 'Personal invite',
        shortDesc: it
          ? 'Il destinatario crea la propria chiave personale tramite un link d’invito.'
          : 'The recipient creates their own personal key through a one-time invite link.',
      };
    default:
      return { name: tier, shortDesc: '' };
  }
}

export function formatRecipientStatus(status: string, locale: Locale): { label: string; tone: BadgeTone } {
  const it = locale === 'it';
  switch (status) {
    case 'active':
      return { label: it ? 'Pronto' : 'Ready', tone: 'safe' };
    case 'pending_invite':
      return { label: it ? 'In attesa invito' : 'Awaiting invite', tone: 'warn' };
    case 'disabled':
      return { label: it ? 'Disattivato' : 'Disabled', tone: 'neutral' };
    default:
      return { label: status.replaceAll('_', ' '), tone: 'neutral' };
  }
}

export function formatItemType(itemType: string, locale: Locale): string {
  const it = locale === 'it';
  switch (itemType) {
    case 'letter':
      return it ? 'Lettera' : 'Letter';
    case 'managed_media':
      return it ? 'Allegato' : 'Attachment';
    case 'external_ref':
      return it ? 'Nota o link' : 'Note or link';
    default:
      return itemType;
  }
}

export function formatHeartbeatKind(kind: string, locale: Locale): string {
  const it = locale === 'it';
  return kind === 'active_human'
    ? (it ? 'Manuale' : 'Manual')
    : (it ? 'Automatico' : 'Automatic');
}

export function formatHeartbeatAction(action: string, locale: Locale): string {
  const it = locale === 'it';
  const normalized = action.toLowerCase();
  if (normalized.includes('reset')) return it ? 'Timer azzerato' : 'Timer reset';
  if (normalized.includes('extend')) return it ? 'Scadenza estesa' : 'Deadline extended';
  if (normalized.includes('cap')) return it ? 'Limite raggiunto' : 'Limit reached';
  if (normalized.includes('ignor') || normalized.includes('skip')) return it ? 'Ignorato' : 'Ignored';
  if (normalized.includes('draft')) return it ? 'In preparazione' : 'Still preparing';
  return action.replaceAll('_', ' ');
}

export function formatAuditCategory(cat: string, locale: Locale): string {
  const it = locale === 'it';
  switch (cat) {
    case 'auth': return it ? 'Accesso' : 'Sign-in';
    case 'account': return it ? 'Account' : 'Account';
    case 'security': return it ? 'Sicurezza' : 'Security';
    case 'switch': return it ? 'Timer' : 'Timer';
    case 'recipient': return it ? 'Destinatari' : 'Recipients';
    case 'guardian': return it ? 'Contatti fidati' : 'Trusted contacts';
    case 'heartbeat': return it ? 'Dispositivi' : 'Devices';
    case 'delivery': return it ? 'Consegna' : 'Delivery';
    case 'checkin': return it ? 'Conferme' : 'Check-ins';
    case 'notifications':
    case 'notification':
    case 'smtp':
    case 'telegram': return it ? 'Notifiche' : 'Notifications';
    case 'simulation': return it ? 'Simulazione' : 'Simulation';
    default: return cat;
  }
}

export function formatAuditAction(action: string, locale: Locale): string {
  const it = locale === 'it';
  const map: Record<string, [string, string]> = {
    owner_setup: ['Account creato', 'Account created'],
    login_success: ['Accesso effettuato', 'Signed in'],
    login_failed: ['Tentativo di accesso non riuscito', 'Failed sign-in attempt'],
    totp_failed: ['Codice di verifica non valido', 'Invalid verification code'],
    totp_enabled: ['Verifica in due passaggi attivata', 'Two-step verification enabled'],
    totp_disabled: ['Verifica in due passaggi disattivata', 'Two-step verification disabled'],
    config_updated: ['Impostazioni aggiornate', 'Settings updated'],
    armed: ['Lascito attivato', 'Lascito activated'],
    disarmed: ['Riportato in preparazione', 'Returned to preparing'],
    checkin: ['Check-in registrato', 'Check-in recorded'],
    active_checkin: ['Check-in manuale registrato', 'Manual check-in recorded'],
    emergency_unlock: ['Sblocco d’emergenza effettuato', 'Emergency unlock performed'],
    created: ['Creato', 'Created'],
    updated: ['Aggiornato', 'Updated'],
    deleted: ['Eliminato', 'Deleted'],
    password_changed: ['Password aggiornata', 'Password changed'],
    profile_updated: ['Profilo aggiornato', 'Profile updated'],
    portal_tokens_revoked: ['Link del portale revocati', 'Portal links revoked'],
    xwing_invite_accepted: ['Invito personale completato', 'Personal invite completed'],
    recipient_dispatched: ['Busta inviata al destinatario', 'Envelope dispatched to recipient'],
    reminder_sent: ['Promemoria inviato', 'Reminder sent'],
    entered_grace: ['Iniziata attesa finale', 'Final waiting window started'],
    guardian_pinged: ['Contatti fidati avvisati', 'Trusted contacts notified'],
    paused_switch: ['Consegna messa in pausa da contatto fidato', 'Delivery paused by trusted contact'],
    delivered_locked: ['Archivio consegnato e bloccato', 'Vault delivered and locked'],
    active_reset: ['Conferma manuale registrata', 'Manual confirmation recorded'],
    passive_extended: ['Scadenza estesa automaticamente', 'Deadline extended automatically'],
    smtp_updated: ['Configurazione email aggiornata', 'Email settings updated'],
    telegram_updated: ['Configurazione Telegram aggiornata', 'Telegram settings updated'],
    started: ['Avviata', 'Started'],
    paused_by_guardian: ['Messo in pausa da contatto fidato', 'Paused by trusted contact'],
  };
  const found = map[action];
  if (found) return it ? found[0] : found[1];
  return action.replaceAll('_', ' ');
}

export function formatCountdown(
  nextEpoch: number | null | undefined,
  serverNow: number,
  locale: Locale,
): string {
  const it = locale === 'it';
  if (!nextEpoch) return '—';
  const diff = nextEpoch - serverNow;
  if (diff <= 0) return it ? 'In scadenza ora' : 'Due now';
  const days = Math.floor(diff / 86400);
  const hours = Math.floor((diff % 86400) / 3600);
  if (days === 0 && hours === 0) {
    return it ? 'Meno di un’ora' : 'Less than an hour';
  }
  if (days === 0) {
    return it
      ? `${hours} ${hours === 1 ? 'ora' : 'ore'}`
      : `${hours} ${hours === 1 ? 'hour' : 'hours'}`;
  }
  const dayWord = it ? (days === 1 ? 'giorno' : 'giorni') : (days === 1 ? 'day' : 'days');
  if (hours === 0) return `${days} ${dayWord}`;
  const hourWord = it ? (hours === 1 ? 'ora' : 'ore') : (hours === 1 ? 'hour' : 'hours');
  return `${days} ${dayWord}, ${hours} ${hourWord}`;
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
