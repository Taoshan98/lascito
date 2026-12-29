<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    Bell,
    ChevronRight,
    CircleCheck,
    Clock,
    Cloud,
    Download,
    HardDrive,
    KeyRound,
    Mail,
    MessageCircle,
    Pencil,
    Plus,
    RefreshCw,
    Send,
    ShieldCheck,
    Trash2,
    Unlink,
    User,
    UserCheck,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import ThemeSwitcher from '../components/ThemeSwitcher.svelte';
  import ToggleSwitch from '../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp, getCsrfToken } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { localeNativeName, SUPPORTED_LOCALES, t, tf, type DictKey, type Locale } from '../lib/i18n';
  import { formatAuditAction, formatAuditCategory, initials } from '../lib/labels';
  import { toast } from '../lib/toast';
  import {
    detectPasskeyCapabilities,
    parseCreationOptions,
    serializeRegistrationCredential,
    signalAllAcceptedCredentials,
  } from '../lib/webauthn';

  interface OwnerInfo {
    username: string;
    email: string;
    simulation_email: string;
    totp_enabled: boolean;
    recovery_codes_remaining: number;
    locale: Locale;
  }

  type ChannelKind = 'ntfy' | 'gotify' | 'discord' | 'slack' | 'pushover' | 'webhook' | 'apprise_api';

  interface ChannelView {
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

  let {
    locale,
    initialTab = 'timing',
    owner = null,
    onLocaleChange,
    onAuthChange,
  }: {
    locale: Locale;
    initialTab?: string;
    owner?: OwnerInfo | null;
    onLocaleChange?: (next: Locale) => void;
    onAuthChange: () => void | Promise<void>;
  } = $props();

  const TAB_IDS = ['timing', 'notifications', 'guardians', 'storage', 'security', 'profile', 'activity'] as const;
  type TabId = (typeof TAB_IDS)[number];

  const CHANNEL_KINDS: ReadonlyArray<{ value: ChannelKind; label: string }> = [
    { value: 'ntfy', label: 'ntfy' },
    { value: 'gotify', label: 'Gotify' },
    { value: 'discord', label: 'Discord' },
    { value: 'slack', label: 'Slack' },
    { value: 'pushover', label: 'Pushover' },
    { value: 'webhook', label: 'Webhook (HMAC)' },
    { value: 'apprise_api', label: 'Apprise API' },
  ];

  const EVENT_OPTIONS: ReadonlyArray<{ id: string; key: DictKey }> = [
    { id: 'checkin_reminder', key: 'evCheckinReminder' },
    { id: 'grace_urgent', key: 'evGraceUrgent' },
    { id: 'smtp_unhealthy', key: 'evSmtpUnhealthy' },
    { id: 'guardian_alert', key: 'evGuardianAlert' },
    { id: 'delivery_started', key: 'evDeliveryStarted' },
  ];

  function normalizeTab(value: string | undefined): TabId {
    return TAB_IDS.includes(value as TabId) ? (value as TabId) : 'timing';
  }

  let activeTab = $state<TabId>('timing');
  $effect(() => {
    activeTab = normalizeTab(initialTab);
  });

  let switchCfg = $state({
    check_in_interval_days: 30,
    reminder_count: 3,
    reminder_interval_days: 7,
    grace_days: 7,
    guardian_wait_days: 7,
    guardian_pause_days: 30,
    guardian_max_pauses: 3,
    max_passive_ext_days: 60,
    guardian_ping_enabled: false,
    guardian_ping_interval_days: 180,
  });

  interface PasskeyView {
    id: string;
    credential_id: string;
    name: string;
    aaguid: string;
    created_at: number;
    last_used_at: number | null;
  }

  let passkeysSupported = $state(false);
  let passkeyRpId = $state('');
  let passkeyUserId = $state('');
  let passkeys = $state<PasskeyView[]>([]);
  let newPasskeyName = $state('');
  let passkeyDialog: HTMLDialogElement | undefined = $state();
  let passkeyBusy = $state(false);
  let passkeyError = $state('');

  let oidcCfg = $state({
    enabled: false,
    provider_name: 'SSO',
    issuer_url: '',
    client_id: '',
    client_secret: '',
    has_client_secret: false,
    scopes: 'openid email profile',
    linked_subject: null as string | null,
    linked_issuer: null as string | null,
    allow_email_match: true,
    redirect_uri: '',
  });
  let oidcBusy = $state(false);
  let oidcError = $state('');
  let oidcFeedback = $state('');

  let smtp = $state({
    enabled: false,
    host: '',
    port: 587,
    username: '',
    password: '',
    has_password: false,
    from_email: '',
    from_name: 'Lascito',
    tls_mode: 'starttls',
  });

  let tg = $state({ enabled: false, bot_token: '', has_bot_token: false, owner_chat_id: '' });
  let channels = $state<ChannelView[]>([]);
  let guardians = $state<{
    id: string;
    name: string;
    email: string;
    telegram_chat_id?: string | null;
    locale: Locale;
    enabled: boolean;
    last_ping_sent_at?: number | null;
    last_confirmed_at?: number | null;
  }[]>([]);
  let healthLog = $state<{ id: number; ok: boolean; latency_ms: number | null; error_message: string | null; checked_at: number }[]>([]);
  let audit = $state<{ id: number; category: string; action: string; actor: string; created_at: number }[]>([]);

  // S3 Mirror config
  let s3 = $state({
    enabled: false,
    endpoint: '',
    region: 'us-east-1',
    bucket: '',
    prefix: '',
    force_path_style: true,
    access_key: '',
    secret_key: '',
    has_access_key: false,
    has_secret_key: false,
    sync_blobs: true,
    sync_db_snapshots: false,
    last_sync_at: null as number | null,
    last_error: null as string | null,
  });
  let s3Busy = $state(false);

  // Emergency USB Kit modal
  let kitDialog: HTMLDialogElement | undefined = $state();
  let kitAccountPassword = $state('');
  let kitPassphrase = $state('');
  let kitPassphraseConfirm = $state('');
  let kitError = $state('');
  let kitBusy = $state(false);

  // Multi-channel modal state
  let channelDialog: HTMLDialogElement | undefined = $state();
  let editingChannelId = $state<string | null>(null);
  let chName = $state('');
  let chKind = $state<ChannelKind>('ntfy');
  let chEnabled = $state(true);
  let chEvents = $state<string[]>(EVENT_OPTIONS.map((e) => e.id));
  let chServerUrl = $state('');
  let chTopic = $state('');
  let chBearerToken = $state('');
  let chUsername = $state('');
  let chPassword = $state('');
  let chPriority = $state<number>(3);
  let chAppToken = $state('');
  let chUserKey = $state('');
  let chWebhookUrl = $state('');
  let chUrl = $state('');
  let chAuthHeader = $state('');
  let chHmacSecret = $state('');
  let chEndpointUrl = $state('');
  let chUrls = $state('');
  let chTag = $state('');
  let chNotifyType = $state('');
  let chExistingSecrets = $state<ChannelView['config']>({});
  let chError = $state('');
  let chFeedback = $state('');

  let gName = $state('');
  let gEmail = $state('');
  let gTelegram = $state('');
  let gLocale = $state<Locale>('it');

  let curPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwError = $state('');
  let pwFeedback = $state('');

  let profEmail = $state('');
  let profSimEmail = $state('');
  let profLocale = $state<Locale>('it');
  let profError = $state('');
  let profFeedback = $state('');
  let profileHydrated = $state(false);

  $effect(() => {
    if (owner && !profileHydrated) {
      profEmail = owner.email;
      profSimEmail = owner.simulation_email;
      profLocale = owner.locale;
      profileHydrated = true;
    }
  });

  let totpData = $state<{ secret_base32: string; qr_png_base64: string; recovery_codes: string[] } | null>(null);
  let totpConfirmCode = $state('');
  let totpError = $state('');
  let totpDialog: HTMLDialogElement | undefined = $state();

  let disablePw = $state('');
  let disableCode = $state('');
  let disableError = $state('');
  let disableDialog: HTMLDialogElement | undefined = $state();

  let feedback = $state('');
  let error = $state('');
  let busy = $state(false);

  $effect(() => {
    gLocale = locale;
  });

  async function loadAll() {
    try {
      const [sw, s, tr, ch, s3r, g, hl, au, pk, oi] = await Promise.all([
        apiFetch<{ config: typeof switchCfg }>('/switch'),
        apiFetch<Omit<typeof smtp, 'password'>>('/notifications/smtp'),
        apiFetch<Omit<typeof tg, 'bot_token'>>('/notifications/telegram'),
        apiFetch<{ channels: ChannelView[] }>('/notifications/channels'),
        apiFetch<Omit<typeof s3, 'access_key' | 'secret_key'>>('/storage/s3'),
        apiFetch<{ guardians: typeof guardians }>('/guardians'),
        apiFetch<{ entries: typeof healthLog }>('/notifications/smtp/health-log'),
        apiFetch<{ entries: typeof audit }>('/audit?limit=40'),
        apiFetch<{ rp_id: string; user_id: string; credentials: PasskeyView[] }>('/auth/passkeys'),
        apiFetch<Omit<typeof oidcCfg, 'client_secret'>>('/auth/oidc/config'),
      ]);
      switchCfg = {
        ...sw.config,
        guardian_ping_enabled: Boolean(sw.config.guardian_ping_enabled),
        guardian_ping_interval_days: Number(sw.config.guardian_ping_interval_days || 180),
      };
      smtp = { ...s, password: '' };
      tg = { ...tr, bot_token: '' };
      channels = ch.channels;
      s3 = { ...s3r, access_key: '', secret_key: '' };
      guardians = g.guardians;
      healthLog = hl.entries;
      audit = au.entries;
      passkeyRpId = pk.rp_id;
      passkeyUserId = pk.user_id;
      passkeys = pk.credentials;
      oidcCfg = { ...oi, client_secret: '' };
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(() => {
    void loadAll();
    void detectPasskeyCapabilities().then((caps) => {
      passkeysSupported = caps.supported;
    });
  });

  async function syncPasskeySignals() {
    await signalAllAcceptedCredentials(
      passkeyRpId,
      passkeyUserId,
      passkeys.map((p) => p.credential_id),
    );
  }

  async function registerPasskey(e: SubmitEvent) {
    e.preventDefault();
    passkeyError = '';
    passkeyBusy = true;
    try {
      const start = await apiFetch<{ challenge_id: string; publicKey: Record<string, unknown> }>(
        '/auth/passkeys/register/start',
        { method: 'POST' },
      );
      const cred = (await navigator.credentials.create({
        publicKey: parseCreationOptions(start.publicKey),
      })) as PublicKeyCredential | null;
      if (!cred) {
        passkeyError = t(locale, 'passkeyFailed');
        return;
      }
      await apiFetch('/auth/passkeys/register/finish', {
        method: 'POST',
        body: JSON.stringify({
          challenge_id: start.challenge_id,
          name: newPasskeyName.trim() || 'Passkey',
          credential: serializeRegistrationCredential(cred),
        }),
      });
      await closeDialog(passkeyDialog);
      newPasskeyName = '';
      toast.success(t(locale, 'passkeyRegistered'));
      await onAuthChange();
      await loadAll();
      await syncPasskeySignals();
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        passkeyError = err instanceof Error ? err.message : String(err);
      }
    } finally {
      passkeyBusy = false;
    }
  }

  async function renamePasskey(pk: PasskeyView) {
    const next = window.prompt(t(locale, 'passkeyRenamePrompt'), pk.name)?.trim();
    if (!next || next === pk.name) return;
    try {
      await apiFetch(`/auth/passkeys/${pk.id}`, {
        method: 'PUT',
        body: JSON.stringify({ name: next }),
      });
      toast.success(t(locale, 'passkeyRenamed'));
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function deletePasskey(id: string) {
    try {
      await apiFetch(`/auth/passkeys/${id}`, { method: 'DELETE' });
      toast.success(t(locale, 'passkeyDeleted'));
      await onAuthChange();
      await loadAll();
      await syncPasskeySignals();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function saveOidc(e: SubmitEvent) {
    e.preventDefault();
    oidcError = '';
    oidcFeedback = '';
    oidcBusy = true;
    try {
      await apiFetch('/auth/oidc/config', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: oidcCfg.enabled,
          provider_name: oidcCfg.provider_name,
          issuer_url: oidcCfg.issuer_url,
          client_id: oidcCfg.client_id,
          client_secret: oidcCfg.client_secret === '' ? undefined : oidcCfg.client_secret,
          scopes: oidcCfg.scopes,
          allow_email_match: oidcCfg.allow_email_match,
        }),
      });
      oidcCfg.client_secret = '';
      oidcFeedback = t(locale, 'oidcSaved');
      await onAuthChange();
      await loadAll();
    } catch (err) {
      oidcError = err instanceof Error ? err.message : String(err);
    } finally {
      oidcBusy = false;
    }
  }

  async function testOidc() {
    oidcError = '';
    oidcFeedback = '';
    oidcBusy = true;
    try {
      const r = await apiFetch<{ keys_count: number }>('/auth/oidc/test', {
        method: 'POST',
        body: JSON.stringify({ issuer_url: oidcCfg.issuer_url || undefined }),
      });
      oidcFeedback = tf(locale, 'oidcTestOk', { n: r.keys_count });
    } catch (err) {
      oidcError = err instanceof Error ? err.message : String(err);
    } finally {
      oidcBusy = false;
    }
  }

  async function unlinkOidc() {
    oidcError = '';
    oidcFeedback = '';
    oidcBusy = true;
    try {
      await apiFetch('/auth/oidc/unlink', { method: 'POST' });
      oidcFeedback = t(locale, 'oidcUnlinked');
      await loadAll();
    } catch (err) {
      oidcError = err instanceof Error ? err.message : String(err);
    } finally {
      oidcBusy = false;
    }
  }

  async function saveGuardianPing(e: SubmitEvent) {
    e.preventDefault();
    feedback = '';
    error = '';
    busy = true;
    try {
      await apiFetch('/switch/config', {
        method: 'PUT',
        body: JSON.stringify({
          check_in_interval_days: Number(switchCfg.check_in_interval_days),
          reminder_count: Number(switchCfg.reminder_count),
          reminder_interval_days: Number(switchCfg.reminder_interval_days),
          grace_days: Number(switchCfg.grace_days),
          guardian_wait_days: Number(switchCfg.guardian_wait_days),
          guardian_pause_days: Number(switchCfg.guardian_pause_days) === 15 ? 15 : 30,
          guardian_max_pauses: Number(switchCfg.guardian_max_pauses),
          max_passive_ext_days: Number(switchCfg.max_passive_ext_days),
          guardian_ping_enabled: switchCfg.guardian_ping_enabled,
          guardian_ping_interval_days: Number(switchCfg.guardian_ping_interval_days),
        }),
      });
      toast.success(t(locale, 'guardianPingSaved'));
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function pingGuardianNow(id: string) {
    error = '';
    try {
      await apiFetch(`/guardians/${id}/ping`, { method: 'POST' });
      toast.success(t(locale, 'guardianPingSent'));
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  function selectTab(tab: TabId) {
    activeTab = tab;
    feedback = '';
    error = '';
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      url.searchParams.set('tab', tab);
      window.history.replaceState({}, '', url.pathname + url.search);
    }
  }

  function handleTabKeydown(e: KeyboardEvent, index: number) {
    let target = -1;
    if (e.key === 'ArrowRight') target = (index + 1) % TAB_IDS.length;
    else if (e.key === 'ArrowLeft') target = (index - 1 + TAB_IDS.length) % TAB_IDS.length;
    else if (e.key === 'Home') target = 0;
    else if (e.key === 'End') target = TAB_IDS.length - 1;
    if (target >= 0) {
      e.preventDefault();
      const id = TAB_IDS[target];
      selectTab(id);
      document.getElementById(`settings-tab-${id}`)?.focus();
    }
  }

  function applyPreset(kind: 'frequent' | 'balanced' | 'relaxed') {
    if (kind === 'frequent') {
      switchCfg = {
        ...switchCfg,
        check_in_interval_days: 14,
        reminder_count: 2,
        reminder_interval_days: 3,
        grace_days: 5,
        guardian_wait_days: 5,
        guardian_pause_days: 15,
        guardian_max_pauses: 2,
        max_passive_ext_days: 30,
      };
    } else if (kind === 'balanced') {
      switchCfg = {
        ...switchCfg,
        check_in_interval_days: 30,
        reminder_count: 3,
        reminder_interval_days: 7,
        grace_days: 7,
        guardian_wait_days: 7,
        guardian_pause_days: 30,
        guardian_max_pauses: 3,
        max_passive_ext_days: 60,
      };
    } else {
      switchCfg = {
        ...switchCfg,
        check_in_interval_days: 90,
        reminder_count: 3,
        reminder_interval_days: 10,
        grace_days: 14,
        guardian_wait_days: 14,
        guardian_pause_days: 30,
        guardian_max_pauses: 3,
        max_passive_ext_days: 120,
      };
    }
  }

  let totalDaysBeforeDelivery = $derived(
    Number(switchCfg.check_in_interval_days || 0) +
      Number(switchCfg.reminder_count || 0) * Number(switchCfg.reminder_interval_days || 0) +
      Number(switchCfg.grace_days || 0) +
      (guardians.length > 0 ? Number(switchCfg.guardian_wait_days || 0) : 0),
  );

  let timingSummary = $derived.by(() => {
    const ci = Number(switchCfg.check_in_interval_days || 0);
    const rc = Number(switchCfg.reminder_count || 0);
    const ri = Number(switchCfg.reminder_interval_days || 0);
    const gr = Number(switchCfg.grace_days || 0);
    const gw = Number(switchCfg.guardian_wait_days || 0);
    const rem = rc > 0 ? tf(locale, 'timingRemSome', { rc, ri }) : t(locale, 'timingRemNone');
    const guard = guardians.length > 0 ? tf(locale, 'timingGuardSome', { gw }) : '';
    return tf(locale, 'timingSummaryLine', { ci, rem, gr, guard, total: totalDaysBeforeDelivery });
  });

  async function saveSwitch(e: SubmitEvent) {
    e.preventDefault();
    feedback = '';
    error = '';
    busy = true;
    try {
      await apiFetch('/switch/config', {
        method: 'PUT',
        body: JSON.stringify({
          check_in_interval_days: Number(switchCfg.check_in_interval_days),
          reminder_count: Number(switchCfg.reminder_count),
          reminder_interval_days: Number(switchCfg.reminder_interval_days),
          grace_days: Number(switchCfg.grace_days),
          guardian_wait_days: Number(switchCfg.guardian_wait_days),
          guardian_pause_days: Number(switchCfg.guardian_pause_days) === 15 ? 15 : 30,
          guardian_max_pauses: Number(switchCfg.guardian_max_pauses),
          max_passive_ext_days: Number(switchCfg.max_passive_ext_days),
        }),
      });
      feedback = t(locale, 'timingSaved');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  function smtpTestPayload() {
    return {
      host: smtp.host,
      port: Number(smtp.port),
      username: smtp.username,
      password: smtp.password || undefined,
      from_email: smtp.from_email,
      from_name: smtp.from_name,
      tls_mode: smtp.tls_mode,
    };
  }

  async function saveSmtp(e: SubmitEvent) {
    e.preventDefault();
    feedback = '';
    error = '';
    busy = true;
    try {
      await apiFetch('/notifications/smtp', {
        method: 'PUT',
        body: JSON.stringify({
          ...smtp,
          port: Number(smtp.port),
          password: smtp.password === '' ? undefined : smtp.password,
        }),
      });
      smtp.password = '';
      feedback = t(locale, 'smtpSaved');
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function testSmtp() {
    feedback = '';
    error = '';
    try {
      const r = await apiFetch<{ sent_to: string }>('/notifications/smtp/test', {
        method: 'POST',
        body: JSON.stringify(smtpTestPayload()),
      });
      feedback = tf(locale, 'smtpTestSent', { email: r.sent_to });
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function runHealth() {
    feedback = '';
    error = '';
    try {
      const r = await apiFetch<{ ok: boolean; error_message: string | null }>('/notifications/smtp/health-check', {
        method: 'POST',
        body: JSON.stringify(smtpTestPayload()),
      });
      if (r.ok) {
        feedback = t(locale, 'smtpHealthOk');
      } else {
        error = r.error_message || t(locale, 'smtpHealthFail');
      }
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function saveTg(e: SubmitEvent) {
    e.preventDefault();
    feedback = '';
    error = '';
    busy = true;
    try {
      await apiFetch('/notifications/telegram', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: tg.enabled,
          bot_token: tg.bot_token === '' ? undefined : tg.bot_token,
          owner_chat_id: tg.owner_chat_id,
        }),
      });
      tg.bot_token = '';
      feedback = t(locale, 'telegramSaved');
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function testTg() {
    feedback = '';
    error = '';
    try {
      await apiFetch('/notifications/telegram/test', {
        method: 'POST',
        body: JSON.stringify({
          bot_token: tg.bot_token || undefined,
          owner_chat_id: tg.owner_chat_id || undefined,
        }),
      });
      feedback = t(locale, 'telegramTestSent');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  // --- Multi-channel helpers ---
  function resetChannelForm() {
    editingChannelId = null;
    chName = '';
    chKind = 'ntfy';
    chEnabled = true;
    chEvents = EVENT_OPTIONS.map((e) => e.id);
    chServerUrl = 'https://ntfy.sh';
    chTopic = '';
    chBearerToken = '';
    chUsername = '';
    chPassword = '';
    chPriority = 3;
    chAppToken = '';
    chUserKey = '';
    chWebhookUrl = '';
    chUrl = '';
    chAuthHeader = '';
    chHmacSecret = '';
    chEndpointUrl = '';
    chUrls = '';
    chTag = '';
    chNotifyType = '';
    chExistingSecrets = {};
    chError = '';
    chFeedback = '';
  }

  function openNewChannel() {
    resetChannelForm();
    channelDialog?.showModal();
  }

  function openEditChannel(ch: ChannelView) {
    resetChannelForm();
    editingChannelId = ch.id;
    chName = ch.name;
    chKind = ch.kind;
    chEnabled = ch.enabled;
    chEvents = [...ch.events];
    chServerUrl = ch.config.server_url ?? '';
    chTopic = ch.config.topic ?? '';
    chUsername = ch.config.username ?? '';
    chPriority = ch.config.priority ?? 3;
    chUrl = ch.config.url ?? '';
    chEndpointUrl = ch.config.endpoint_url ?? '';
    chTag = ch.config.tag ?? '';
    chNotifyType = ch.config.notify_type ?? '';
    chExistingSecrets = ch.config;
    channelDialog?.showModal();
  }

  function buildChannelConfigPayload() {
    return {
      server_url: chServerUrl || undefined,
      topic: chTopic || undefined,
      bearer_token: chBearerToken || undefined,
      username: chUsername || undefined,
      password: chPassword || undefined,
      priority: Number(chPriority) || undefined,
      app_token: chAppToken || undefined,
      user_key: chUserKey || undefined,
      webhook_url: chWebhookUrl || undefined,
      url: chUrl || undefined,
      auth_header: chAuthHeader || undefined,
      hmac_secret: chHmacSecret || undefined,
      endpoint_url: chEndpointUrl || undefined,
      urls: chUrls || undefined,
      tag: chTag || undefined,
      notify_type: chNotifyType || undefined,
    };
  }

  function toggleChannelEvent(evId: string) {
    if (chEvents.includes(evId)) {
      chEvents = chEvents.filter((x) => x !== evId);
    } else {
      chEvents = [...chEvents, evId];
    }
  }

  async function saveChannel(e: SubmitEvent) {
    e.preventDefault();
    chError = '';
    chFeedback = '';
    busy = true;
    try {
      const body = JSON.stringify({
        name: chName,
        kind: chKind,
        enabled: chEnabled,
        events: chEvents,
        config: buildChannelConfigPayload(),
      });
      if (editingChannelId) {
        await apiFetch(`/notifications/channels/${editingChannelId}`, { method: 'PUT', body });
      } else {
        await apiFetch('/notifications/channels', { method: 'POST', body });
      }
      await closeDialog(channelDialog);
      feedback = t(locale, 'channelSaved');
      await loadAll();
    } catch (err) {
      chError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function testChannelFromModal() {
    chError = '';
    chFeedback = '';
    try {
      await apiFetch('/notifications/channels/test', {
        method: 'POST',
        body: JSON.stringify({
          id: editingChannelId || undefined,
          kind: chKind,
          name: chName || chKind,
          config: buildChannelConfigPayload(),
        }),
      });
      chFeedback = t(locale, 'channelTestOk');
    } catch (err) {
      chError = err instanceof Error ? err.message : String(err);
    }
  }

  async function testSavedChannel(id: string) {
    feedback = '';
    error = '';
    try {
      await apiFetch('/notifications/channels/test', {
        method: 'POST',
        body: JSON.stringify({ id }),
      });
      feedback = t(locale, 'channelTestOk');
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
      await loadAll();
    }
  }

  async function delChannel(id: string) {
    error = '';
    feedback = '';
    try {
      await apiFetch(`/notifications/channels/${id}`, { method: 'DELETE' });
      feedback = t(locale, 'channelDeleted');
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  // --- S3 Mirror ---
  async function saveS3(e: SubmitEvent) {
    e.preventDefault();
    feedback = '';
    error = '';
    s3Busy = true;
    try {
      await apiFetch('/storage/s3', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: s3.enabled,
          endpoint: s3.endpoint,
          region: s3.region,
          bucket: s3.bucket,
          prefix: s3.prefix,
          force_path_style: s3.force_path_style,
          access_key: s3.access_key === '' ? undefined : s3.access_key,
          secret_key: s3.secret_key === '' ? undefined : s3.secret_key,
          sync_blobs: s3.sync_blobs,
          sync_db_snapshots: s3.sync_db_snapshots,
        }),
      });
      s3.access_key = '';
      s3.secret_key = '';
      feedback = t(locale, 's3Saved');
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      s3Busy = false;
    }
  }

  async function testS3() {
    feedback = '';
    error = '';
    s3Busy = true;
    try {
      const r = await apiFetch<{ object_count: number }>('/storage/s3/test', {
        method: 'POST',
        body: JSON.stringify({
          endpoint: s3.endpoint,
          region: s3.region,
          bucket: s3.bucket,
          prefix: s3.prefix,
          force_path_style: s3.force_path_style,
          access_key: s3.access_key || undefined,
          secret_key: s3.secret_key || undefined,
        }),
      });
      feedback = tf(locale, 's3TestOk', { n: r.object_count });
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      s3Busy = false;
    }
  }

  async function syncS3Now() {
    feedback = '';
    error = '';
    s3Busy = true;
    try {
      const r = await apiFetch<{ uploaded_blobs: number; skipped_blobs: number }>('/storage/s3/sync', {
        method: 'POST',
      });
      feedback = tf(locale, 's3SyncDone', { up: r.uploaded_blobs, skip: r.skipped_blobs });
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      s3Busy = false;
    }
  }

  // --- Offline Emergency USB Kit ---
  function openKitModal() {
    kitAccountPassword = '';
    kitPassphrase = '';
    kitPassphraseConfirm = '';
    kitError = '';
    kitDialog?.showModal();
  }

  async function exportKit(e: SubmitEvent) {
    e.preventDefault();
    kitError = '';
    if (kitPassphrase !== kitPassphraseConfirm) {
      kitError = t(locale, 'passwordsMismatch');
      return;
    }
    kitBusy = true;
    try {
      const headers = new Headers({ 'Content-Type': 'application/json' });
      const csrf = getCsrfToken();
      if (csrf) headers.set('X-CSRF-Token', csrf);
      const resp = await fetch('/api/v1/vault/emergency-kit', {
        method: 'POST',
        credentials: 'same-origin',
        headers,
        body: JSON.stringify({
          password: kitAccountPassword,
          kit_passphrase: kitPassphrase || undefined,
        }),
      });
      if (!resp.ok) {
        let msg = resp.statusText;
        try {
          const data = await resp.json();
          if (data?.error) msg = data.error;
        } catch {
          // ignore
        }
        throw new Error(msg);
      }
      const cd = resp.headers.get('content-disposition') || '';
      const match = cd.match(/filename="([^"]+)"/);
      const fname = match ? match[1] : 'lascito-emergency-kit.zip';
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fname;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      await closeDialog(kitDialog);
      feedback = t(locale, 'kitDownloaded');
      await loadAll();
    } catch (err) {
      kitError = err instanceof Error ? err.message : String(err);
    } finally {
      kitBusy = false;
    }
  }

  async function addGuardian(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    try {
      await apiFetch('/guardians', {
        method: 'POST',
        body: JSON.stringify({
          name: gName,
          email: gEmail,
          telegram_chat_id: gTelegram.trim() || undefined,
          locale: gLocale,
          enabled: true,
        }),
      });
      gName = '';
      gEmail = '';
      gTelegram = '';
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function submitProfile(e: SubmitEvent) {
    e.preventDefault();
    profError = '';
    profFeedback = '';
    busy = true;
    try {
      const res = await apiFetch<{ ok: boolean; locale: Locale }>('/auth/profile', {
        method: 'PUT',
        body: JSON.stringify({
          email: profEmail,
          simulation_email: profSimEmail,
          locale: profLocale,
        }),
      });
      onLocaleChange?.(res.locale);
      profFeedback = t(res.locale, 'profileSaved');
      await onAuthChange();
      await loadAll();
    } catch (err) {
      profError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function submitChangePassword(e: SubmitEvent) {
    e.preventDefault();
    pwError = '';
    pwFeedback = '';
    if (newPassword !== confirmPassword) {
      pwError = t(locale, 'passwordsMismatch');
      return;
    }
    busy = true;
    try {
      await apiFetch('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: curPassword, new_password: newPassword }),
      });
      curPassword = '';
      newPassword = '';
      confirmPassword = '';
      pwFeedback = t(locale, 'passwordChanged');
      await loadAll();
    } catch (err) {
      pwError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function delGuardian(id: string) {
    try {
      await apiFetch(`/guardians/${id}`, { method: 'DELETE' });
      await loadAll();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function beginTotp() {
    totpError = '';
    try {
      totpData = await apiFetch('/auth/totp/begin', { method: 'POST' });
      totpConfirmCode = '';
      totpDialog?.showModal();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function confirmTotp(e: SubmitEvent) {
    e.preventDefault();
    totpError = '';
    try {
      await apiFetch('/auth/totp/confirm', {
        method: 'POST',
        body: JSON.stringify({ code: totpConfirmCode }),
      });
      await closeDialog(totpDialog);
      totpConfirmCode = '';
      feedback = t(locale, 'twoFactorEnabledFeedback');
      await onAuthChange();
      await loadAll();
    } catch (err) {
      totpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function submitDisableTotp(e: SubmitEvent) {
    e.preventDefault();
    disableError = '';
    try {
      await apiFetch('/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify({ password: disablePw, totp_code: disableCode }),
      });
      await closeDialog(disableDialog);
      disablePw = '';
      disableCode = '';
      feedback = t(locale, 'twoFactorDisabledFeedback');
      await onAuthChange();
      await loadAll();
    } catch (err) {
      disableError = err instanceof Error ? err.message : String(err);
    }
  }

  let tabs = $derived([
    { id: 'timing' as TabId, label: t(locale, 'tabTiming'), icon: Clock },
    { id: 'notifications' as TabId, label: t(locale, 'tabNotifications'), icon: Bell },
    { id: 'guardians' as TabId, label: t(locale, 'tabGuardians'), icon: UserCheck },
    { id: 'storage' as TabId, label: t(locale, 'tabStorage'), icon: HardDrive },
    { id: 'security' as TabId, label: t(locale, 'tabSecurity'), icon: ShieldCheck },
    { id: 'profile' as TabId, label: t(locale, 'tabProfile'), icon: User },
    { id: 'activity' as TabId, label: t(locale, 'tabActivity'), icon: Activity },
  ]);
</script>

<div class="space-y-6">
  <div class="page-header">
    <h1 class="page-title">{t(locale, 'settingsTitle')}</h1>
  </div>

  <div role="tablist" aria-label={t(locale, 'settingsTitle')} class="tablist">
    {#each tabs as tab, idx}
      {const Icon = $derived(tab.icon)}
      <button
        type="button"
        role="tab"
        id="settings-tab-{tab.id}"
        class="tab-btn"
        aria-selected={activeTab === tab.id}
        tabindex={activeTab === tab.id ? 0 : -1}
        onclick={() => selectTab(tab.id)}
        onkeydown={(e) => handleTabKeydown(e, idx)}
      >
        <Icon size={16} strokeWidth={1.8} aria-hidden="true" />
        <span>{tab.label}</span>
      </button>
    {/each}
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}
  {#if feedback}
    <AlertBanner kind="success" message={feedback} {locale} onDismiss={() => (feedback = '')} />
  {/if}

  <!-- Tab 1: Timing -->
  {#if activeTab === 'timing'}
    <div role="tabpanel" aria-labelledby="settings-tab-timing" class="grid gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(20rem,0.9fr)] items-start">
      <form class="card space-y-6 min-w-0" onsubmit={saveSwitch}>
        <div class="space-y-2.5">
          <span class="field-label mb-0">{t(locale, 'presetsLabel')}</span>
          <div class="flex flex-wrap gap-2">
            <button type="button" class="btn btn-secondary btn-sm" onclick={() => applyPreset('frequent')}>
              {t(locale, 'presetFrequent')}
            </button>
            <button type="button" class="btn btn-secondary btn-sm" onclick={() => applyPreset('balanced')}>
              {t(locale, 'presetBalanced')}
            </button>
            <button type="button" class="btn btn-secondary btn-sm" onclick={() => applyPreset('relaxed')}>
              {t(locale, 'presetRelaxed')}
            </button>
          </div>
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label for="sc-int" class="field-label">{t(locale, 'checkInInterval')}</label>
            <input id="sc-int" type="number" min="1" bind:value={switchCfg.check_in_interval_days} />
          </div>
          <div>
            <label for="sc-rc" class="field-label">{t(locale, 'reminderCount')}</label>
            <input id="sc-rc" type="number" min="0" bind:value={switchCfg.reminder_count} />
          </div>
          <div>
            <label for="sc-ri" class="field-label">{t(locale, 'reminderInterval')}</label>
            <input id="sc-ri" type="number" min="1" bind:value={switchCfg.reminder_interval_days} />
          </div>
          <div>
            <label for="sc-gr" class="field-label">{t(locale, 'graceDays')}</label>
            <input id="sc-gr" type="number" min="1" bind:value={switchCfg.grace_days} />
          </div>
        </div>

        <details class="disclosure">
          <summary>
            <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
            <span>{t(locale, 'advancedTiming')}</span>
          </summary>
          <div class="disclosure-body pt-4 grid gap-4 sm:grid-cols-2">
            <div>
              <label for="sc-gw" class="field-label">{t(locale, 'guardianWaitDays')}</label>
              <input id="sc-gw" type="number" min="1" bind:value={switchCfg.guardian_wait_days} />
            </div>
            <div>
              <label for="sc-gp" class="field-label">{t(locale, 'guardianPauseDays')}</label>
              <select id="sc-gp" bind:value={switchCfg.guardian_pause_days}>
                <option value={15}>{t(locale, 'days15')}</option>
                <option value={30}>{t(locale, 'days30')}</option>
              </select>
            </div>
            <div>
              <label for="sc-gm" class="field-label">{t(locale, 'guardianMaxPauses')}</label>
              <input id="sc-gm" type="number" min="1" bind:value={switchCfg.guardian_max_pauses} />
            </div>
            <div>
              <label for="sc-mp" class="field-label">{t(locale, 'maxPassiveExt')}</label>
              <input id="sc-mp" type="number" min="0" bind:value={switchCfg.max_passive_ext_days} />
              <span class="field-hint">{t(locale, 'maxPassiveExtHint')}</span>
            </div>
          </div>
        </details>

        <div class="flex justify-end">
          <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
        </div>
      </form>

      <aside class="card space-y-5 xl:sticky xl:top-8" style="background-color: var(--surface-elevated)">
        <div class="space-y-1.5">
          <p class="text-xs font-semibold" style="color: var(--accent)">{t(locale, 'timingFlowTitle')}</p>
          <p class="text-sm leading-relaxed">{timingSummary}</p>
        </div>

        <ol class="space-y-2.5 text-sm border-t pt-4" style="border-color: var(--border)">
          <li class="flex items-center justify-between gap-2">
            <span style="color: var(--ink-muted)">{t(locale, 'timingRowCheckin')}</span>
            <strong class="tabular-nums">{Number(switchCfg.check_in_interval_days || 0)} {t(locale, 'dayShort')}</strong>
          </li>
          <li class="flex items-center justify-between gap-2">
            <span style="color: var(--ink-muted)">{t(locale, 'timingRowReminders')}</span>
            <strong class="tabular-nums">
              {Number(switchCfg.reminder_count || 0)} × {Number(switchCfg.reminder_interval_days || 0)} {t(locale, 'dayShort')}
            </strong>
          </li>
          <li class="flex items-center justify-between gap-2">
            <span style="color: var(--ink-muted)">{t(locale, 'timingRowGrace')}</span>
            <strong class="tabular-nums">{Number(switchCfg.grace_days || 0)} {t(locale, 'dayShort')}</strong>
          </li>
          {#if guardians.length > 0}
            <li class="flex items-center justify-between gap-2">
              <span style="color: var(--ink-muted)">{t(locale, 'timingRowGuardian')}</span>
              <strong class="tabular-nums">{Number(switchCfg.guardian_wait_days || 0)} {t(locale, 'dayShort')}</strong>
            </li>
          {/if}
          <li class="flex items-center justify-between gap-2 border-t pt-2.5 font-bold" style="border-color: var(--border)">
            <span>{t(locale, 'timingRowTotal')}</span>
            <span class="tabular-nums" style="color: var(--accent)">
              ~{totalDaysBeforeDelivery} {t(locale, 'daysWord')}
            </span>
          </li>
        </ol>
      </aside>
    </div>
  {/if}

  <!-- Tab 2: Notifications -->
  {#if activeTab === 'notifications'}
    <div role="tabpanel" aria-labelledby="settings-tab-notifications" class="space-y-6">
      <div class="grid gap-6 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] items-start">
        <form class="card space-y-5 min-w-0" onsubmit={saveSmtp}>
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="flex items-center gap-2.5">
              <Mail size={19} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
              <h2 class="text-lg font-bold">{t(locale, 'smtpTitle')}</h2>
              <span class="pill {smtp.enabled ? 'pill-safe' : 'pill-neutral'}">
                {smtp.enabled ? t(locale, 'active') : t(locale, 'inactive')}
              </span>
            </div>
            <ToggleSwitch bind:checked={smtp.enabled} label={t(locale, 'active')} />
          </div>

          <div class="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div class="sm:col-span-2 lg:col-span-2">
              <label for="sh" class="field-label">{t(locale, 'smtpHost')}</label>
              <input id="sh" type="text" autocorrect="off" autocapitalize="none" placeholder="smtp.example.com" bind:value={smtp.host} />
            </div>
            <div>
              <label for="sp" class="field-label">{t(locale, 'smtpPort')}</label>
              <input id="sp" type="number" bind:value={smtp.port} />
            </div>
            <div>
              <label for="st" class="field-label">{t(locale, 'smtpTls')}</label>
              <select id="st" bind:value={smtp.tls_mode}>
                <option value="starttls">STARTTLS</option>
                <option value="smtps">SSL / TLS</option>
                <option value="none">{t(locale, 'smtpTlsNone')}</option>
              </select>
            </div>
            <div>
              <label for="su" class="field-label">{t(locale, 'smtpUser')}</label>
              <input id="su" type="text" autocorrect="off" autocapitalize="none" bind:value={smtp.username} />
            </div>
            <div>
              <label for="spw" class="field-label">
                {t(locale, 'smtpPassword')} {smtp.has_password ? `(${t(locale, 'smtpSavedPw')})` : ''}
              </label>
              <PasswordInput
                id="spw"
                placeholder={smtp.has_password ? '••••••••' : ''}
                {locale}
                bind:value={smtp.password}
              />
            </div>
            <div class="sm:col-span-2 lg:col-span-2">
              <label for="sf" class="field-label">{t(locale, 'smtpFromEmail')}</label>
              <input id="sf" type="email" autocorrect="off" autocapitalize="none" bind:value={smtp.from_email} />
            </div>
            <div>
              <label for="sfn" class="field-label">{t(locale, 'smtpFromName')}</label>
              <input id="sfn" type="text" bind:value={smtp.from_name} />
            </div>
          </div>

          <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5">
            <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
            <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={testSmtp}>{t(locale, 'smtpTest')}</button>
            <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={runHealth}>{t(locale, 'smtpVerify')}</button>
          </div>

          {#if healthLog.length > 0}
            <div class="pt-4 border-t space-y-2" style="border-color: var(--border)">
              <p class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'smtpHistory')}</p>
              <div class="space-y-1.5 text-xs">
                {#each healthLog.slice(0, 3) as h}
                  <div class="flex flex-wrap items-center gap-2">
                    <span class="pill py-0 px-2 {h.ok ? 'pill-safe' : 'pill-danger'}">
                      {h.ok ? t(locale, 'healthy') : t(locale, 'failing')}
                    </span>
                    <span class="tabular-nums" style="color: var(--ink-muted)">{formatTimestamp(h.checked_at, locale)}</span>
                    {#if !h.ok && h.error_message}
                      <span style="color: var(--danger)">{h.error_message}</span>
                    {/if}
                  </div>
                {/each}
              </div>
            </div>
          {/if}
        </form>

        <form class="card space-y-5 min-w-0" onsubmit={saveTg}>
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="space-y-1">
              <div class="flex items-center gap-2.5">
                <MessageCircle size={19} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
                <h2 class="text-lg font-bold">{t(locale, 'telegramTitle')}</h2>
                <span class="pill {tg.enabled ? 'pill-safe' : 'pill-neutral'}">
                  {tg.enabled ? t(locale, 'active') : t(locale, 'inactive')}
                </span>
              </div>
              <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'telegramDesc')}</p>
            </div>
            <ToggleSwitch bind:checked={tg.enabled} label={t(locale, 'active')} />
          </div>

          <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-1">
            <div>
              <label for="tgt" class="field-label">
                {t(locale, 'telegramToken')} {tg.has_bot_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
              </label>
              <PasswordInput
                id="tgt"
                placeholder={tg.has_bot_token ? '••••••••' : ''}
                {locale}
                bind:value={tg.bot_token}
              />
            </div>
            <div>
              <label for="tgc" class="field-label">{t(locale, 'telegramChatId')}</label>
              <input id="tgc" type="text" autocorrect="off" autocapitalize="none" bind:value={tg.owner_chat_id} />
            </div>
          </div>

          <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5">
            <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
            <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={testTg}>{t(locale, 'telegramTest')}</button>
          </div>
        </form>
      </div>

      <!-- Universal multi-channel notifications & Apprise API -->
      <section class="card space-y-5">
        <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div class="space-y-1">
            <div class="flex items-center gap-2.5">
              <Send size={19} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
              <h2 class="text-lg font-bold">{t(locale, 'channelsTitle')}</h2>
            </div>
            <p class="text-sm max-w-3xl" style="color: var(--ink-muted)">{t(locale, 'channelsDesc')}</p>
          </div>
          <button type="button" class="btn btn-primary btn-sm w-full sm:w-auto shrink-0" onclick={openNewChannel}>
            <Plus size={16} strokeWidth={2} aria-hidden="true" />
            <span>{t(locale, 'addChannel')}</span>
          </button>
        </div>

        {#if channels.length === 0}
          <p class="text-sm py-3" style="color: var(--ink-muted)">{t(locale, 'noChannels')}</p>
        {:else}
          <div class="divide-y" style="border-color: var(--border)">
            {#each channels as ch}
              <div class="py-3.5 first:pt-0 last:pb-0 flex flex-wrap items-center justify-between gap-3">
                <div class="space-y-1 min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <strong class="text-sm">{ch.name}</strong>
                    <span class="pill pill-accent py-0 px-2 text-xs">{ch.kind}</span>
                    <span class="pill py-0 px-2 text-xs {ch.enabled ? 'pill-safe' : 'pill-neutral'}">
                      {ch.enabled ? t(locale, 'active') : t(locale, 'inactive')}
                    </span>
                    {#if ch.last_test_ok !== null}
                      <span class="pill py-0 px-2 text-xs {ch.last_test_ok ? 'pill-safe' : 'pill-danger'}">
                        {ch.last_test_ok ? t(locale, 'healthy') : t(locale, 'failing')}
                      </span>
                    {/if}
                  </div>
                  {#if ch.last_error}
                    <p class="text-xs" style="color: var(--danger)">{ch.last_error}</p>
                  {:else if ch.last_test_at}
                    <p class="text-xs tabular-nums" style="color: var(--ink-muted)">
                      {t(locale, 'channelLastTest')}: {formatTimestamp(ch.last_test_at, locale)}
                    </p>
                  {/if}
                </div>
                <div class="flex items-center gap-2 shrink-0">
                  <button type="button" class="btn btn-secondary btn-sm" onclick={() => testSavedChannel(ch.id)}>
                    {t(locale, 'smtpTest')}
                  </button>
                  <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'edit')} onclick={() => openEditChannel(ch)}>
                    <Pencil size={15} strokeWidth={1.9} aria-hidden="true" />
                  </button>
                  <button type="button" class="btn btn-danger-soft btn-icon" aria-label={t(locale, 'delete')} onclick={() => delChannel(ch.id)}>
                    <Trash2 size={15} strokeWidth={1.9} aria-hidden="true" />
                  </button>
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </section>
    </div>
  {/if}

  <!-- Tab 3: Guardians / Trusted Contacts -->
  {#if activeTab === 'guardians'}
    <div role="tabpanel" aria-labelledby="settings-tab-guardians" class="grid gap-6 xl:grid-cols-[24rem_minmax(0,1fr)] items-start">
      <form class="card space-y-4 min-w-0" onsubmit={addGuardian}>
        <div class="space-y-1">
          <h2 class="text-lg font-bold">{t(locale, 'guardiansTitle')}</h2>
          <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'guardiansDesc')}</p>
        </div>

        <div>
          <label for="gn" class="field-label">{t(locale, 'recipientName')}</label>
          <input id="gn" type="text" required bind:value={gName} />
        </div>
        <div>
          <label for="ge" class="field-label">{t(locale, 'recipientEmail')}</label>
          <input id="ge" type="email" autocorrect="off" autocapitalize="none" required bind:value={gEmail} />
        </div>
        <div>
          <label for="gtg" class="field-label">{t(locale, 'guardianTelegramOptional')}</label>
          <input id="gtg" type="text" inputmode="numeric" autocorrect="off" autocapitalize="none" placeholder="123456789" bind:value={gTelegram} />
          <span class="field-hint">{t(locale, 'guardianTelegramHint')}</span>
        </div>
        <div>
          <label for="gl" class="field-label">{t(locale, 'language')}</label>
          <select id="gl" bind:value={gLocale}>
            {#each SUPPORTED_LOCALES as item}
              <option value={item.code}>{item.nativeName}</option>
            {/each}
          </select>
        </div>
        <button type="submit" class="btn btn-primary w-full">
          <Plus size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'addGuardian')}</span>
        </button>
      </form>

      <div class="space-y-6 min-w-0">
        <form class="card space-y-4" onsubmit={saveGuardianPing}>
          <div class="flex flex-wrap items-center justify-between gap-3">
            <div class="space-y-1">
              <h2 class="text-base font-bold">{t(locale, 'guardianPingTitle')}</h2>
              <p class="text-xs leading-relaxed max-w-xl" style="color: var(--ink-muted)">{t(locale, 'guardianPingDesc')}</p>
            </div>
            <ToggleSwitch bind:checked={switchCfg.guardian_ping_enabled} label={t(locale, 'guardianPingEnable')} />
          </div>
          <div class="flex flex-col sm:flex-row sm:items-end gap-3">
            <div class="sm:w-56">
              <label for="gp-int" class="field-label">{t(locale, 'guardianPingInterval')}</label>
              <select id="gp-int" bind:value={switchCfg.guardian_ping_interval_days}>
                <option value={90}>{t(locale, 'guardianInterval90')}</option>
                <option value={180}>{t(locale, 'guardianInterval180')}</option>
                <option value={365}>{t(locale, 'guardianInterval365')}</option>
              </select>
            </div>
            <button type="submit" class="btn btn-secondary btn-sm w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
          </div>
        </form>

        <div class="card space-y-3 min-w-0">
          {#if guardians.length === 0}
            <div class="empty-state py-8">
              <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'noGuardians')}</p>
            </div>
          {:else}
            <div class="divide-y" style="border-color: var(--border)">
              {#each guardians as g}
                <div class="py-3.5 first:pt-0 last:pb-0 flex flex-wrap items-center justify-between gap-3">
                  <div class="flex items-center gap-3 min-w-0">
                    <span class="avatar w-10 h-10 text-sm" aria-hidden="true">{initials(g.name)}</span>
                    <div class="min-w-0 space-y-0.5">
                      <div class="font-semibold text-sm truncate">{g.name}</div>
                      <div class="text-xs truncate" style="color: var(--ink-muted)">{g.email}</div>
                      <div class="flex flex-wrap items-center gap-1.5 pt-0.5">
                        {#if g.last_confirmed_at && (!g.last_ping_sent_at || g.last_confirmed_at >= g.last_ping_sent_at)}
                          <span class="pill pill-safe py-0 px-2 text-[0.7rem]">
                            {tf(locale, 'guardianStatusConfirmed', { date: formatTimestamp(g.last_confirmed_at, locale) })}
                          </span>
                        {:else if g.last_ping_sent_at}
                          <span class="pill pill-warn py-0 px-2 text-[0.7rem]">
                            {tf(locale, 'guardianStatusPending', { date: formatTimestamp(g.last_ping_sent_at, locale) })}
                          </span>
                        {:else}
                          <span class="pill pill-neutral py-0 px-2 text-[0.7rem]">{t(locale, 'guardianStatusNever')}</span>
                        {/if}
                      </div>
                    </div>
                  </div>
                  <div class="flex flex-wrap items-center gap-2 shrink-0">
                    {#if g.telegram_chat_id}
                      <span class="pill pill-accent">
                        <MessageCircle size={12} strokeWidth={2} aria-hidden="true" />
                        <span>Telegram</span>
                      </span>
                    {/if}
                    <span class="pill pill-neutral">{g.locale.toUpperCase()}</span>
                    <button type="button" class="btn btn-secondary btn-sm" onclick={() => pingGuardianNow(g.id)}>
                      <Send size={14} strokeWidth={1.9} aria-hidden="true" />
                      <span>{t(locale, 'guardianPingNow')}</span>
                    </button>
                    <button
                      type="button"
                      class="btn btn-danger-soft btn-icon"
                      aria-label={t(locale, 'delete')}
                      onclick={() => delGuardian(g.id)}
                    >
                      <Trash2 size={15} strokeWidth={1.9} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      </div>
    </div>
  {/if}

  <!-- Tab 4: Storage & Backup (S3 Mirror + Offline Emergency USB Kit) -->
  {#if activeTab === 'storage'}
    <div role="tabpanel" aria-labelledby="settings-tab-storage" class="grid gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(20rem,0.9fr)] items-start">
      <form class="card space-y-5 min-w-0" onsubmit={saveS3}>
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="space-y-1">
            <div class="flex items-center gap-2.5">
              <Cloud size={19} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
              <h2 class="text-lg font-bold">{t(locale, 's3Title')}</h2>
              <span class="pill {s3.enabled ? 'pill-safe' : 'pill-neutral'}">
                {s3.enabled ? t(locale, 'active') : t(locale, 'inactive')}
              </span>
            </div>
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 's3Desc')}</p>
          </div>
          <ToggleSwitch bind:checked={s3.enabled} label={t(locale, 'active')} />
        </div>

        <div class="grid gap-4 sm:grid-cols-2">
          <div class="sm:col-span-2">
            <label for="s3-ep" class="field-label">{t(locale, 's3Endpoint')}</label>
            <input id="s3-ep" type="url" autocorrect="off" autocapitalize="none" placeholder="https://s3.amazonaws.com" bind:value={s3.endpoint} />
          </div>
          <div>
            <label for="s3-reg" class="field-label">{t(locale, 's3Region')}</label>
            <input id="s3-reg" type="text" autocorrect="off" autocapitalize="none" bind:value={s3.region} />
          </div>
          <div>
            <label for="s3-bkt" class="field-label">{t(locale, 's3Bucket')}</label>
            <input id="s3-bkt" type="text" autocorrect="off" autocapitalize="none" bind:value={s3.bucket} />
          </div>
          <div class="sm:col-span-2">
            <label for="s3-pfx" class="field-label">{t(locale, 's3Prefix')}</label>
            <input id="s3-pfx" type="text" autocorrect="off" autocapitalize="none" placeholder="lascito" bind:value={s3.prefix} />
          </div>
          <div>
            <label for="s3-ak" class="field-label">
              {t(locale, 's3AccessKey')} {s3.has_access_key ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="s3-ak" placeholder={s3.has_access_key ? '••••••••' : ''} {locale} bind:value={s3.access_key} />
          </div>
          <div>
            <label for="s3-sk" class="field-label">
              {t(locale, 's3SecretKey')} {s3.has_secret_key ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="s3-sk" placeholder={s3.has_secret_key ? '••••••••' : ''} {locale} bind:value={s3.secret_key} />
          </div>
        </div>

        <div class="space-y-1.5">
          <ToggleSwitch bind:checked={s3.force_path_style} label={t(locale, 's3PathStyle')} />
          <ToggleSwitch bind:checked={s3.sync_blobs} label={t(locale, 's3SyncBlobs')} />
          <ToggleSwitch bind:checked={s3.sync_db_snapshots} label={t(locale, 's3SyncSnapshots')} />
        </div>

        {#if s3.last_sync_at || s3.last_error}
          <div class="card-muted text-xs space-y-1">
            {#if s3.last_sync_at}
              <p class="tabular-nums" style="color: var(--ink-muted)">
                {t(locale, 's3LastSync')}: <strong>{formatTimestamp(s3.last_sync_at, locale)}</strong>
              </p>
            {/if}
            {#if s3.last_error}
              <p style="color: var(--danger)">{s3.last_error}</p>
            {/if}
          </div>
        {/if}

        <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5">
          <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={s3Busy}>{t(locale, 'save')}</button>
          <button type="button" class="btn btn-secondary w-full sm:w-auto" disabled={s3Busy} onclick={testS3}>{t(locale, 'smtpVerify')}</button>
          <button type="button" class="btn btn-secondary w-full sm:w-auto" disabled={s3Busy || !s3.enabled} onclick={syncS3Now}>
            <RefreshCw size={15} strokeWidth={1.9} aria-hidden="true" />
            <span>{t(locale, 's3SyncNow')}</span>
          </button>
        </div>
      </form>

      <aside class="card space-y-4" style="background-color: var(--surface-elevated)">
        <div class="flex items-center gap-2.5">
          <HardDrive size={19} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
          <h2 class="text-lg font-bold">{t(locale, 'kitTitle')}</h2>
        </div>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'kitDesc')}</p>
        <button type="button" class="btn btn-primary w-full" onclick={openKitModal}>
          <Download size={17} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(locale, 'kitExportBtn')}</span>
        </button>
      </aside>
    </div>
  {/if}

  <!-- Tab 5: Security -->
  {#if activeTab === 'security'}
    <div role="tabpanel" aria-labelledby="settings-tab-security" class="grid gap-6 xl:grid-cols-2 items-start">
      <section class="card space-y-5">
        <div class="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
          <div class="space-y-1.5 max-w-xl">
            <div class="flex flex-wrap items-center gap-2.5">
              <h2 class="text-lg font-bold">{t(locale, 'twoFactorTitle')}</h2>
              <span class="pill {owner?.totp_enabled ? 'pill-safe' : 'pill-warn'}">
                {#if owner?.totp_enabled}
                  <CircleCheck size={13} strokeWidth={2.2} aria-hidden="true" />
                {/if}
                <span>{owner?.totp_enabled ? t(locale, 'twoFactorEnabled') : t(locale, 'twoFactorDisabled')}</span>
              </span>
            </div>
            <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'twoFactorDesc')}</p>
            {#if owner?.totp_enabled}
              <p class="text-xs font-medium pt-1" style="color: var(--ink-muted)">
                {t(locale, 'recoveryCodesLeft')}: <strong class="tabular-nums" style="color: var(--ink)">{owner.recovery_codes_remaining}</strong>
              </p>
            {/if}
          </div>

          <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2 shrink-0">
            <button type="button" class="btn btn-primary btn-sm w-full sm:w-auto" onclick={beginTotp}>
              {owner?.totp_enabled ? t(locale, 'regen2fa') : t(locale, 'setup2fa')}
            </button>
            {#if owner?.totp_enabled}
              <button type="button" class="btn btn-danger-soft btn-sm w-full sm:w-auto" onclick={() => { disableError = ''; disableDialog?.showModal(); }}>
                {t(locale, 'disable2fa')}
              </button>
            {/if}
          </div>
        </div>
      </section>

      <form class="card space-y-4" onsubmit={submitChangePassword}>
        <h2 class="text-lg font-bold">{t(locale, 'changePasswordTitle')}</h2>
        {#if pwError}
          <AlertBanner kind="error" message={pwError} {locale} onDismiss={() => (pwError = '')} />
        {/if}
        {#if pwFeedback}
          <AlertBanner kind="success" message={pwFeedback} {locale} onDismiss={() => (pwFeedback = '')} />
        {/if}
        <div>
          <label for="cp-cur" class="field-label">{t(locale, 'currentPassword')}</label>
          <PasswordInput id="cp-cur" autocomplete="current-password" required {locale} bind:value={curPassword} />
        </div>
        <div>
          <label for="cp-new" class="field-label">{t(locale, 'newPassword')}</label>
          <PasswordInput id="cp-new" autocomplete="new-password" minlength={10} required ariaDescribedby="cp-hint" {locale} bind:value={newPassword} />
          <span id="cp-hint" class="field-hint">{t(locale, 'passwordHint')}</span>
        </div>
        <div>
          <label for="cp-conf" class="field-label">{t(locale, 'confirmPassword')}</label>
          <PasswordInput id="cp-conf" autocomplete="new-password" minlength={10} required {locale} bind:value={confirmPassword} />
        </div>
        <div class="flex justify-end">
          <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
            {t(locale, 'changePasswordTitle')}
          </button>
        </div>
      </form>

      <!-- Passkeys / WebAuthn Card -->
      <section class="card space-y-4">
        <div class="flex flex-wrap items-start justify-between gap-3">
          <div class="space-y-1 max-w-lg">
            <div class="flex items-center gap-2">
              <KeyRound size={18} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
              <h2 class="text-lg font-bold">{t(locale, 'passkeysTitle')}</h2>
            </div>
            <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'passkeysDesc')}</p>
          </div>
          {#if passkeysSupported}
            <button
              type="button"
              class="btn btn-primary btn-sm w-full sm:w-auto"
              onclick={() => { passkeyError = ''; newPasskeyName = ''; passkeyDialog?.showModal(); }}
            >
              <Plus size={15} strokeWidth={2} aria-hidden="true" />
              <span>{t(locale, 'passkeyAddBtn')}</span>
            </button>
          {/if}
        </div>

        {#if !passkeysSupported}
          <p class="text-xs" style="color: var(--ink-muted)">{t(locale, 'passkeyNotSupported')}</p>
        {:else if passkeys.length === 0}
          <p class="text-sm py-2" style="color: var(--ink-muted)">{t(locale, 'passkeysEmpty')}</p>
        {:else}
          <div class="divide-y" style="border-color: var(--border)">
            {#each passkeys as pk}
              <div class="py-3 first:pt-0 last:pb-0 flex items-center justify-between gap-3">
                <div class="min-w-0 space-y-0.5">
                  <div class="text-sm font-semibold truncate">{pk.name}</div>
                  <div class="text-xs tabular-nums" style="color: var(--ink-muted)">
                    {t(locale, 'passkeyCreatedLabel')}: {formatTimestamp(pk.created_at, locale)} ·
                    {t(locale, 'passkeyLastUsedLabel')}: {pk.last_used_at ? formatTimestamp(pk.last_used_at, locale) : t(locale, 'passkeyNeverUsed')}
                  </div>
                </div>
                <div class="flex items-center gap-1.5 shrink-0">
                  <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'edit')} onclick={() => renamePasskey(pk)}>
                    <Pencil size={15} strokeWidth={1.9} aria-hidden="true" />
                  </button>
                  <button type="button" class="btn btn-danger-soft btn-icon" aria-label={t(locale, 'delete')} onclick={() => deletePasskey(pk.id)}>
                    <Trash2 size={15} strokeWidth={1.9} aria-hidden="true" />
                  </button>
                </div>
              </div>
            {/each}
          </div>
        {/if}
      </section>

      <!-- OIDC / SSO Card -->
      <form class="card space-y-4" onsubmit={saveOidc}>
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="space-y-1">
            <div class="flex items-center gap-2">
              <ShieldCheck size={18} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
              <h2 class="text-lg font-bold">{t(locale, 'oidcTitle')}</h2>
            </div>
            <p class="text-xs leading-relaxed max-w-lg" style="color: var(--ink-muted)">{t(locale, 'oidcDesc')}</p>
          </div>
          <ToggleSwitch bind:checked={oidcCfg.enabled} label={t(locale, 'active')} />
        </div>

        {#if oidcError}
          <AlertBanner kind="error" message={oidcError} {locale} onDismiss={() => (oidcError = '')} />
        {/if}
        {#if oidcFeedback}
          <AlertBanner kind="success" message={oidcFeedback} {locale} onDismiss={() => (oidcFeedback = '')} />
        {/if}

        <div class="card-muted space-y-1.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'oidcRedirectUri')}</span>
            <CopyButton text={oidcCfg.redirect_uri} {locale} />
          </div>
          <div class="font-mono text-xs break-all select-all">{oidcCfg.redirect_uri}</div>
        </div>

        <div class="grid gap-3.5 sm:grid-cols-2">
          <div>
            <label for="oidc-prov" class="field-label">{t(locale, 'oidcProviderName')}</label>
            <input id="oidc-prov" type="text" bind:value={oidcCfg.provider_name} placeholder="Pocket ID" />
          </div>
          <div>
            <label for="oidc-scopes" class="field-label">{t(locale, 'oidcScopes')}</label>
            <input id="oidc-scopes" type="text" bind:value={oidcCfg.scopes} placeholder="openid email profile" />
          </div>
          <div class="sm:col-span-2">
            <label for="oidc-iss" class="field-label">{t(locale, 'oidcIssuerUrl')}</label>
            <input id="oidc-iss" type="url" autocorrect="off" autocapitalize="none" bind:value={oidcCfg.issuer_url} placeholder="https://auth.example.com" />
          </div>
          <div>
            <label for="oidc-cid" class="field-label">{t(locale, 'oidcClientId')}</label>
            <input id="oidc-cid" type="text" autocorrect="off" autocapitalize="none" bind:value={oidcCfg.client_id} />
          </div>
          <div>
            <label for="oidc-csec" class="field-label">
              {t(locale, 'oidcClientSecret')} {oidcCfg.has_client_secret ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="oidc-csec" placeholder={oidcCfg.has_client_secret ? '••••••••' : ''} {locale} bind:value={oidcCfg.client_secret} />
          </div>
        </div>

        <ToggleSwitch bind:checked={oidcCfg.allow_email_match} label={t(locale, 'oidcAllowEmailMatch')} />

        <div class="card-muted flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>
            <span style="color: var(--ink-muted)">{t(locale, 'oidcLinkedLabel')}: </span>
            <strong>{oidcCfg.linked_subject ?? t(locale, 'oidcNotLinked')}</strong>
          </div>
          {#if oidcCfg.linked_subject}
            <button type="button" class="btn btn-danger-soft btn-sm" disabled={oidcBusy} onclick={unlinkOidc}>
              <Unlink size={14} strokeWidth={1.9} aria-hidden="true" />
              <span>{t(locale, 'oidcUnlinkBtn')}</span>
            </button>
          {/if}
        </div>

        <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5 justify-end">
          <button type="button" class="btn btn-secondary w-full sm:w-auto" disabled={oidcBusy} onclick={testOidc}>
            {t(locale, 'oidcTestDiscovery')}
          </button>
          <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={oidcBusy}>{t(locale, 'save')}</button>
        </div>
      </form>
    </div>
  {/if}

  <!-- Tab 6: Profile (Full-width balanced 2-column redesign) -->
  {#if activeTab === 'profile'}
    <div role="tabpanel" aria-labelledby="settings-tab-profile" class="grid gap-6 xl:grid-cols-[minmax(0,1.35fr)_minmax(20rem,0.9fr)] items-start">
      <form class="card space-y-6 min-w-0" onsubmit={submitProfile}>
        <div class="flex items-center gap-4 pb-4 border-b" style="border-color: var(--border)">
          <span class="avatar w-12 h-12 text-base" aria-hidden="true">{initials(owner?.username ?? 'U')}</span>
          <div class="min-w-0">
            <h2 class="text-lg font-bold truncate">{owner?.username ?? t(locale, 'profileTitle')}</h2>
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'profileDesc')}</p>
          </div>
        </div>

        {#if profError}
          <AlertBanner kind="error" message={profError} {locale} onDismiss={() => (profError = '')} />
        {/if}
        {#if profFeedback}
          <AlertBanner kind="success" message={profFeedback} {locale} onDismiss={() => (profFeedback = '')} />
        {/if}

        <div class="grid gap-4 sm:grid-cols-2 items-start">
          <div>
            <label for="prof-email" class="field-label">{t(locale, 'email')}</label>
            <input id="prof-email" type="email" autocomplete="email" required bind:value={profEmail} />
            <span class="field-hint">{t(locale, 'ownerEmailHint')}</span>
          </div>
          <div>
            <label for="prof-sim-email" class="field-label">{t(locale, 'simEmail')}</label>
            <input id="prof-sim-email" type="email" required bind:value={profSimEmail} />
            <span class="field-hint">{t(locale, 'simEmailHint')}</span>
          </div>
          <div class="sm:col-span-2">
            <label for="prof-lang" class="field-label">{t(locale, 'language')}</label>
            <select id="prof-lang" bind:value={profLocale}>
              {#each SUPPORTED_LOCALES as item}
                <option value={item.code}>{item.nativeName}</option>
              {/each}
            </select>
            <span class="field-hint">{t(locale, 'languageHint')}</span>
          </div>
        </div>

        <div class="flex justify-end pt-2 border-t" style="border-color: var(--border)">
          <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
            {busy ? t(locale, 'saving') : t(locale, 'save')}
          </button>
        </div>
      </form>

      <aside class="card space-y-5" style="background-color: var(--surface-elevated)">
        <h2 class="text-base font-bold">{t(locale, 'accountSummaryTitle')}</h2>
        <dl class="space-y-3 text-sm border-t pt-4" style="border-color: var(--border)">
          <div class="flex items-center justify-between gap-2">
            <dt style="color: var(--ink-muted)">{t(locale, 'username')}</dt>
            <dd class="font-semibold truncate">{owner?.username ?? '—'}</dd>
          </div>
          <div class="flex items-center justify-between gap-2">
            <dt style="color: var(--ink-muted)">{t(locale, 'activeLanguageLabel')}</dt>
            <dd class="font-semibold">{localeNativeName(owner?.locale ?? locale)}</dd>
          </div>
          <div class="flex items-center justify-between gap-2">
            <dt style="color: var(--ink-muted)">{t(locale, 'twoFactorTitle')}</dt>
            <dd>
              <span class="pill py-0 px-2.5 text-xs {owner?.totp_enabled ? 'pill-safe' : 'pill-warn'}">
                {owner?.totp_enabled ? t(locale, 'twoFactorEnabled') : t(locale, 'twoFactorDisabled')}
              </span>
            </dd>
          </div>
          {#if owner?.totp_enabled}
            <div class="flex items-center justify-between gap-2">
              <dt style="color: var(--ink-muted)">{t(locale, 'recoveryCodesLeft')}</dt>
              <dd class="font-semibold tabular-nums">{owner.recovery_codes_remaining}</dd>
            </div>
          {/if}
        </dl>

        <div class="space-y-2 pt-3 border-t" style="border-color: var(--border)">
          <p class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'themeLabel')}</p>
          <ThemeSwitcher {locale} />
        </div>

        <div class="grid gap-2.5 pt-2 border-t" style="border-color: var(--border)">
          <button type="button" class="btn btn-secondary btn-sm w-full" onclick={() => selectTab('security')}>
            <ShieldCheck size={16} strokeWidth={1.9} aria-hidden="true" />
            <span>{t(locale, 'manageSecurity')}</span>
          </button>
          <button type="button" class="btn btn-secondary btn-sm w-full" onclick={openKitModal}>
            <Download size={16} strokeWidth={1.9} aria-hidden="true" />
            <span>{t(locale, 'kitExportBtn')}</span>
          </button>
        </div>
      </aside>
    </div>
  {/if}

  <!-- Tab 7: Activity -->
  {#if activeTab === 'activity'}
    <div role="tabpanel" aria-labelledby="settings-tab-activity" class="space-y-5">
      <section class="card space-y-4">
        <h2 class="text-lg font-bold">{t(locale, 'activityTitle')}</h2>
        {#if audit.length === 0}
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'noActivity')}</p>
        {:else}
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <div tabindex="0" role="region" aria-label={t(locale, 'activityTitle')} class="table-wrapper">
            <table class="responsive-table">
              <thead>
                <tr>
                  <th>{t(locale, 'colDate')}</th>
                  <th>{t(locale, 'colSection')}</th>
                  <th>{t(locale, 'colEvent')}</th>
                  <th>{t(locale, 'colActor')}</th>
                </tr>
              </thead>
              <tbody>
                {#each audit as a}
                  <tr>
                    <td data-label={t(locale, 'colDate')} class="text-xs tabular-nums whitespace-nowrap" style="color: var(--ink-muted)">
                      {formatTimestamp(a.created_at, locale)}
                    </td>
                    <td data-label={t(locale, 'colSection')}>
                      <span class="pill pill-neutral">{formatAuditCategory(a.category, locale)}</span>
                    </td>
                    <td data-label={t(locale, 'colEvent')} class="text-xs font-medium">{formatAuditAction(a.action, locale)}</td>
                    <td data-label={t(locale, 'colActor')} class="text-xs" style="color: var(--ink-muted)">{a.actor}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    </div>
  {/if}
</div>

<!-- Multi-channel Notification Dialog -->
<dialog bind:this={channelDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="ch-dlg-title">
  <div class="dialog-header">
    <h1 id="ch-dlg-title" class="text-lg sm:text-xl font-bold">
      {editingChannelId ? t(locale, 'editChannel') : t(locale, 'addChannel')}
    </h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(channelDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={saveChannel}>
    <div class="dialog-body space-y-4">
      {#if chError}
        <AlertBanner kind="error" message={chError} {locale} onDismiss={() => (chError = '')} />
      {/if}
      {#if chFeedback}
        <AlertBanner kind="success" message={chFeedback} {locale} onDismiss={() => (chFeedback = '')} />
      {/if}

      <div class="grid gap-5 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,0.85fr)] items-start">
        <div class="space-y-4">
          <div class="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label for="ch-name" class="field-label">{t(locale, 'channelName')}</label>
              <input id="ch-name" type="text" required bind:value={chName} placeholder="es. iPhone Push" />
            </div>
            <div>
              <label for="ch-kind" class="field-label">{t(locale, 'channelProvider')}</label>
              <select id="ch-kind" bind:value={chKind}>
                {#each CHANNEL_KINDS as k}
                  <option value={k.value}>{k.label}</option>
                {/each}
              </select>
            </div>
          </div>

          {#if chKind === 'ntfy'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label for="ch-ntfy-url" class="field-label">{t(locale, 'channelServerUrl')}</label>
                <input id="ch-ntfy-url" type="url" placeholder="https://ntfy.sh" bind:value={chServerUrl} />
              </div>
              <div>
                <label for="ch-ntfy-topic" class="field-label">{t(locale, 'channelTopic')}</label>
                <input id="ch-ntfy-topic" type="text" required bind:value={chTopic} />
              </div>
              <div>
                <label for="ch-ntfy-tok" class="field-label">
                  {t(locale, 'channelBearerToken')} {chExistingSecrets.has_bearer_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-ntfy-tok" {locale} placeholder={chExistingSecrets.has_bearer_token ? '••••••••' : ''} bind:value={chBearerToken} />
              </div>
              <div>
                <label for="ch-ntfy-prio" class="field-label">{t(locale, 'channelPriority')} (1–5)</label>
                <input id="ch-ntfy-prio" type="number" min="1" max="5" bind:value={chPriority} />
              </div>
              <div>
                <label for="ch-ntfy-user" class="field-label">{t(locale, 'smtpUser')} ({t(locale, 'optional')})</label>
                <input id="ch-ntfy-user" type="text" bind:value={chUsername} />
              </div>
              <div>
                <label for="ch-ntfy-pw" class="field-label">
                  {t(locale, 'smtpPassword')} {chExistingSecrets.has_password ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-ntfy-pw" {locale} placeholder={chExistingSecrets.has_password ? '••••••••' : ''} bind:value={chPassword} />
              </div>
            </div>
          {:else if chKind === 'gotify'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div class="sm:col-span-2">
                <label for="ch-got-url" class="field-label">{t(locale, 'channelServerUrl')}</label>
                <input id="ch-got-url" type="url" required placeholder="https://gotify.example.com" bind:value={chServerUrl} />
              </div>
              <div>
                <label for="ch-got-tok" class="field-label">
                  {t(locale, 'channelAppToken')} {chExistingSecrets.has_app_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-got-tok" {locale} placeholder={chExistingSecrets.has_app_token ? '••••••••' : ''} bind:value={chAppToken} />
              </div>
              <div>
                <label for="ch-got-prio" class="field-label">{t(locale, 'channelPriority')} (0–10)</label>
                <input id="ch-got-prio" type="number" min="0" max="10" bind:value={chPriority} />
              </div>
            </div>
          {:else if chKind === 'discord' || chKind === 'slack'}
            <div>
              <label for="ch-wh-url" class="field-label">
                {t(locale, 'channelWebhookUrl')} {chExistingSecrets.has_webhook_url ? `(${t(locale, 'smtpSavedPw')})` : ''}
              </label>
              <PasswordInput id="ch-wh-url" {locale} placeholder={chExistingSecrets.has_webhook_url ? '••••••••' : 'https://...'} bind:value={chWebhookUrl} />
            </div>
          {:else if chKind === 'pushover'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label for="ch-po-user" class="field-label">
                  {t(locale, 'channelUserKey')} {chExistingSecrets.has_user_key ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-po-user" {locale} placeholder={chExistingSecrets.has_user_key ? '••••••••' : ''} bind:value={chUserKey} />
              </div>
              <div>
                <label for="ch-po-tok" class="field-label">
                  {t(locale, 'channelAppToken')} {chExistingSecrets.has_app_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-po-tok" {locale} placeholder={chExistingSecrets.has_app_token ? '••••••••' : ''} bind:value={chAppToken} />
              </div>
              <div>
                <label for="ch-po-prio" class="field-label">{t(locale, 'channelPriority')} (-2..1)</label>
                <input id="ch-po-prio" type="number" min="-2" max="1" bind:value={chPriority} />
              </div>
            </div>
          {:else if chKind === 'webhook'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div class="sm:col-span-2">
                <label for="ch-gen-url" class="field-label">URL</label>
                <input id="ch-gen-url" type="url" required placeholder="https://example.com/hook" bind:value={chUrl} />
              </div>
              <div>
                <label for="ch-gen-auth" class="field-label">
                  {t(locale, 'channelAuthHeader')} {chExistingSecrets.has_auth_header ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-gen-auth" {locale} placeholder={chExistingSecrets.has_auth_header ? '••••••••' : ''} bind:value={chAuthHeader} />
              </div>
              <div>
                <label for="ch-gen-hmac" class="field-label">
                  {t(locale, 'channelHmacSecret')} {chExistingSecrets.has_hmac_secret ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-gen-hmac" {locale} placeholder={chExistingSecrets.has_hmac_secret ? '••••••••' : ''} bind:value={chHmacSecret} />
              </div>
            </div>
          {:else if chKind === 'apprise_api'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div class="sm:col-span-2">
                <label for="ch-ap-ep" class="field-label">{t(locale, 'channelEndpointUrl')}</label>
                <input id="ch-ap-ep" type="url" required placeholder="http://apprise:8000/notify" bind:value={chEndpointUrl} />
              </div>
              <div class="sm:col-span-2">
                <label for="ch-ap-urls" class="field-label">
                  {t(locale, 'channelAppriseUrls')} {chExistingSecrets.has_urls ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-ap-urls" {locale} placeholder={chExistingSecrets.has_urls ? '••••••••' : 'mailto://..., gotify://...'} bind:value={chUrls} />
              </div>
              <div>
                <label for="ch-ap-tag" class="field-label">{t(locale, 'channelAppriseTag')}</label>
                <input id="ch-ap-tag" type="text" bind:value={chTag} />
              </div>
              <div>
                <label for="ch-ap-type" class="field-label">{t(locale, 'channelNotifyType')}</label>
                <select id="ch-ap-type" bind:value={chNotifyType}>
                  <option value="">auto</option>
                  <option value="info">info</option>
                  <option value="success">success</option>
                  <option value="warning">warning</option>
                  <option value="failure">failure</option>
                </select>
              </div>
            </div>
          {/if}
        </div>

        <fieldset class="card-muted space-y-2.5 border-0 m-0">
          <legend class="field-label mb-1">{t(locale, 'channelEvents')}</legend>
          {#each EVENT_OPTIONS as ev}
            <label class="flex items-center gap-2.5 text-sm cursor-pointer">
              <input type="checkbox" checked={chEvents.includes(ev.id)} onchange={() => toggleChannelEvent(ev.id)} />
              <span>{t(locale, ev.key)}</span>
            </label>
          {/each}
          <div class="pt-3 mt-2 border-t" style="border-color: var(--border)">
            <ToggleSwitch bind:checked={chEnabled} label={t(locale, 'active')} />
          </div>
        </fieldset>
      </div>
    </div>

    <div class="dialog-footer justify-between">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={testChannelFromModal}>
        {t(locale, 'smtpTest')}
      </button>
      <div class="flex flex-col sm:flex-row gap-2 w-full sm:w-auto">
        <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(channelDialog)}>{t(locale, 'cancel')}</button>
        <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
      </div>
    </div>
  </form>
</dialog>

<!-- Offline Emergency USB Kit Dialog -->
<dialog bind:this={kitDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="kit-dlg-title">
  <div class="dialog-header">
    <h1 id="kit-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'kitModalTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(kitDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={exportKit}>
    <div class="dialog-body space-y-4">
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'kitModalDesc')}</p>
      {#if kitError}
        <AlertBanner kind="error" message={kitError} {locale} onDismiss={() => (kitError = '')} />
      {/if}
      <div>
        <label for="kit-acc-pw" class="field-label">{t(locale, 'currentPassword')}</label>
        <PasswordInput id="kit-acc-pw" autocomplete="current-password" required {locale} bind:value={kitAccountPassword} />
      </div>
      <div class="grid gap-3.5 sm:grid-cols-2">
        <div>
          <label for="kit-pass" class="field-label">{t(locale, 'kitPassphrase')}</label>
          <PasswordInput id="kit-pass" minlength={8} autocomplete="new-password" {locale} bind:value={kitPassphrase} />
        </div>
        <div>
          <label for="kit-pass-c" class="field-label">{t(locale, 'kitPassphraseConfirm')}</label>
          <PasswordInput id="kit-pass-c" minlength={8} autocomplete="new-password" {locale} bind:value={kitPassphraseConfirm} />
        </div>
      </div>
    </div>
    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(kitDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={kitBusy}>
        <Download size={16} strokeWidth={1.9} aria-hidden="true" />
        <span>{kitBusy ? t(locale, 'kitDownloading') : t(locale, 'kitExportBtn')}</span>
      </button>
    </div>
  </form>
</dialog>

<!-- 2FA Setup Dialog -->
<dialog bind:this={totpDialog} {@attach modalDialog({ lightDismiss: false })} class="dialog-wide" aria-labelledby="totp-dlg-title">
  <div class="dialog-header">
    <h1 id="totp-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'twoFactorTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(totpDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  {#if totpData}
    <form class="dialog-form" onsubmit={confirmTotp}>
      <div class="dialog-body">
        <div class="grid gap-6 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.25fr)] items-start">
          <div class="space-y-4">
            <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'scanQrHint')}</p>
            <div class="flex justify-center bg-white p-3.5 rounded-2xl border mx-auto w-fit" style="border-color: var(--border)">
              <img src="data:image/png;base64,{totpData.qr_png_base64}" alt="QR code" class="w-40 h-40" />
            </div>
            <div class="card-muted space-y-1.5">
              <div class="flex items-center justify-between gap-2">
                <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'manualKeyLabel')}</span>
                <CopyButton text={totpData.secret_base32} {locale} />
              </div>
              <div class="font-mono text-xs break-all select-all">{totpData.secret_base32}</div>
            </div>
          </div>

          <div class="space-y-4">
            <div class="card-muted space-y-2.5">
              <div class="flex items-center justify-between gap-2">
                <div>
                  <p class="text-xs font-semibold">{t(locale, 'recoveryCodesTitle')}</p>
                  <p class="text-xs" style="color: var(--ink-muted)">{t(locale, 'recoveryCodesHint')}</p>
                </div>
                <CopyButton text={totpData.recovery_codes.join('\n')} {locale} />
              </div>
              <div class="grid grid-cols-2 gap-1.5 text-xs font-mono">
                {#each totpData.recovery_codes as c}
                  <span class="px-2.5 py-1.5 rounded-lg select-all text-center" style="background-color: var(--card)">{c}</span>
                {/each}
              </div>
            </div>

            {#if totpError}
              <AlertBanner kind="error" message={totpError} {locale} onDismiss={() => (totpError = '')} />
            {/if}

            <div>
              <label for="totp-verify" class="field-label">{t(locale, 'totpCode')}</label>
              <p id="totp-verify-hint" class="field-hint mb-1.5 mt-0">{t(locale, 'totpFormatHint')}</p>
              <input
                id="totp-verify"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                pattern={"[0-9]{6}"}
                maxlength="12"
                placeholder="000000"
                aria-describedby="totp-verify-hint"
                class="tabular-nums tracking-widest text-center text-lg font-mono"
                required
                bind:value={totpConfirmCode}
                oninput={() => (totpConfirmCode = totpConfirmCode.replace(/\D/g, '').slice(0, 6))}
              />
            </div>
          </div>
        </div>
      </div>

      <div class="dialog-footer">
        <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(totpDialog)}>{t(locale, 'cancel')}</button>
        <button type="submit" class="btn btn-primary w-full sm:w-auto">{t(locale, 'verifyAndEnable')}</button>
      </div>
    </form>
  {/if}
</dialog>

<!-- Disable 2FA Dialog -->
<dialog bind:this={disableDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="disable-totp-title">
  <div class="dialog-header">
    <h1 id="disable-totp-title" class="text-lg sm:text-xl font-bold">{t(locale, 'disable2faTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(disableDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={submitDisableTotp}>
    <div class="dialog-body space-y-4">
      {#if disableError}
        <AlertBanner kind="error" message={disableError} {locale} onDismiss={() => (disableError = '')} />
      {/if}

      <div class="grid gap-4 sm:grid-cols-2 items-end">
        <div>
          <label for="dis-pw" class="field-label">{t(locale, 'password')}</label>
          <PasswordInput id="dis-pw" autocomplete="current-password" required {locale} bind:value={disablePw} />
        </div>
        <div>
          <label for="dis-totp" class="field-label">{t(locale, 'totpCode')}</label>
          <input
            id="dis-totp"
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern={"[0-9]{6}"}
            maxlength="12"
            placeholder="000000"
            class="tabular-nums tracking-widest text-center text-lg font-mono"
            required
            bind:value={disableCode}
            oninput={() => (disableCode = disableCode.replace(/\D/g, '').slice(0, 6))}
          />
        </div>
      </div>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(disableDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-danger w-full sm:w-auto">{t(locale, 'disable2fa')}</button>
    </div>
  </form>
</dialog>

<!-- Register Passkey Dialog -->
<dialog bind:this={passkeyDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="pk-dlg-title">
  <div class="dialog-header">
    <h1 id="pk-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'passkeyAddBtn')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(passkeyDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={registerPasskey}>
    <div class="dialog-body space-y-4">
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'passkeysDesc')}</p>
      {#if passkeyError}
        <AlertBanner kind="error" message={passkeyError} {locale} onDismiss={() => (passkeyError = '')} />
      {/if}
      <div>
        <label for="pk-name" class="field-label">{t(locale, 'passkeyNameLabel')}</label>
        <input id="pk-name" type="text" maxlength="64" required placeholder={t(locale, 'passkeyNamePlaceholder')} bind:value={newPasskeyName} />
      </div>
    </div>
    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(passkeyDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={passkeyBusy}>
        <KeyRound size={16} strokeWidth={1.9} aria-hidden="true" />
        <span>{passkeyBusy ? t(locale, 'loading') : t(locale, 'passkeyAddBtn')}</span>
      </button>
    </div>
  </form>
</dialog>
