<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    Bell,
    Clock,
    Download,
    HardDrive,
    Info,
    ShieldCheck,
    User,
    UserCheck,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch, getCsrfToken } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, type DictKey, type Locale } from '../lib/i18n';
  import { toast } from '../lib/toast';
  import { detectPasskeyCapabilities } from '../lib/webauthn';
  import AboutTab from './settings/AboutTab.svelte';
  import ActivityTab from './settings/ActivityTab.svelte';
  import GuardiansTab from './settings/GuardiansTab.svelte';
  import NotificationsTab from './settings/NotificationsTab.svelte';
  import ProfileTab from './settings/ProfileTab.svelte';
  import SecurityTab from './settings/SecurityTab.svelte';
  import StorageTab from './settings/StorageTab.svelte';
  import TimingTab from './settings/TimingTab.svelte';
  import {
    TAB_IDS,
    type AuditItem,
    type ChannelView,
    type GuardianItem,
    type HealthLogItem,
    type OidcCfg,
    type OwnerInfo,
    type PasskeyView,
    type S3Cfg,
    type SmtpCfg,
    type SwitchCfg,
    type SystemInfo,
    type TabId,
    type TgCfg,
    type UpdateCheckResult,
  } from './settings/types';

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

  function normalizeTab(value: string | undefined): TabId {
    return TAB_IDS.includes(value as TabId) ? (value as TabId) : 'timing';
  }

  let activeTab = $state<TabId>('timing');
  $effect(() => {
    activeTab = normalizeTab(initialTab);
  });

  let error = $state('');

  let switchCfg = $state<SwitchCfg>({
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

  let smtp = $state<SmtpCfg>({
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

  let tg = $state<TgCfg>({ enabled: false, bot_token: '', has_bot_token: false, owner_chat_id: '' });
  let channels = $state<ChannelView[]>([]);
  let guardians = $state<GuardianItem[]>([]);
  let healthLog = $state<HealthLogItem[]>([]);
  let audit = $state<AuditItem[]>([]);
  let systemInfo = $state<SystemInfo | null>(null);

  let s3 = $state<S3Cfg>({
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
    last_sync_at: null,
    last_error: null,
  });

  let passkeysSupported = $state(false);
  let passkeyRpId = $state('');
  let passkeyUserId = $state('');
  let passkeys = $state<PasskeyView[]>([]);

  let oidcCfg = $state<OidcCfg>({
    enabled: false,
    provider_name: 'SSO',
    issuer_url: '',
    client_id: '',
    client_secret: '',
    has_client_secret: false,
    scopes: 'openid email profile',
    linked_subject: null,
    linked_issuer: null,
    allow_email_match: true,
    redirect_uri: '',
  });

  // Shared Emergency USB Kit modal
  let kitDialog: HTMLDialogElement | undefined = $state();
  let kitAccountPassword = $state('');
  let kitPassphrase = $state('');
  let kitPassphraseConfirm = $state('');
  let kitError = $state('');
  let kitBusy = $state(false);

  async function loadAll() {
    try {
      const [sw, s, tr, ch, s3r, g, hl, au, pk, oi, si] = await Promise.all([
        apiFetch<{ config: SwitchCfg }>('/switch'),
        apiFetch<Omit<SmtpCfg, 'password'>>('/notifications/smtp'),
        apiFetch<Omit<TgCfg, 'bot_token'>>('/notifications/telegram'),
        apiFetch<{ channels: ChannelView[] }>('/notifications/channels'),
        apiFetch<Omit<S3Cfg, 'access_key' | 'secret_key'>>('/storage/s3'),
        apiFetch<{ guardians: GuardianItem[] }>('/guardians'),
        apiFetch<{ entries: HealthLogItem[] }>('/notifications/smtp/health-log'),
        apiFetch<{ entries: AuditItem[] }>('/audit?limit=40'),
        apiFetch<{ rp_id: string; user_id: string; credentials: PasskeyView[] }>('/auth/passkeys'),
        apiFetch<Omit<OidcCfg, 'client_secret'>>('/auth/oidc/config'),
        apiFetch<SystemInfo>('/system/info'),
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
      systemInfo = si;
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

  function selectTab(tab: TabId) {
    activeTab = tab;
    error = '';
    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      url.searchParams.set('tab', tab);
      window.history.replaceState({}, '', url.pathname + url.search);
    }
  }

  const orderedTabIds: TabId[] = [
    'timing',
    'guardians',
    'profile',
    'notifications',
    'storage',
    'security',
    'activity',
    'about',
  ];

  function handleTabKeydown(e: KeyboardEvent, id: TabId) {
    const idx = orderedTabIds.indexOf(id);
    if (idx < 0) return;
    let target = -1;
    if (e.key === 'ArrowDown' || e.key === 'ArrowRight') target = (idx + 1) % orderedTabIds.length;
    else if (e.key === 'ArrowUp' || e.key === 'ArrowLeft')
      target = (idx - 1 + orderedTabIds.length) % orderedTabIds.length;
    else if (e.key === 'Home') target = 0;
    else if (e.key === 'End') target = orderedTabIds.length - 1;
    if (target >= 0) {
      e.preventDefault();
      const next = orderedTabIds[target];
      selectTab(next);
      document.getElementById(`settings-tab-${next}`)?.focus();
    }
  }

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
      toast.success(t(locale, 'kitDownloaded'));
      await loadAll();
    } catch (err) {
      kitError = err instanceof Error ? err.message : String(err);
    } finally {
      kitBusy = false;
    }
  }

  let navGroups = $derived<
    Array<{
      labelKey: DictKey;
      items: Array<{ id: TabId; label: string; icon: typeof Clock }>;
    }>
  >([
    {
      labelKey: 'settingsGroupGeneral',
      items: [
        { id: 'timing', label: t(locale, 'tabTiming'), icon: Clock },
        { id: 'guardians', label: t(locale, 'tabLabelContacts'), icon: UserCheck },
        { id: 'profile', label: t(locale, 'tabProfile'), icon: User },
      ],
    },
    {
      labelKey: 'settingsGroupChannels',
      items: [
        { id: 'notifications', label: t(locale, 'tabNotifications'), icon: Bell },
        { id: 'storage', label: t(locale, 'tabLabelBackup'), icon: HardDrive },
      ],
    },
    {
      labelKey: 'settingsGroupAccount',
      items: [
        { id: 'security', label: t(locale, 'tabSecurity'), icon: ShieldCheck },
        { id: 'activity', label: t(locale, 'tabActivity'), icon: Activity },
        { id: 'about', label: t(locale, 'tabAbout'), icon: Info },
      ],
    },
  ]);
</script>

<div class="space-y-6">
  <div class="page-header">
    <h1 class="page-title">{t(locale, 'settingsTitle')}</h1>
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  <div class="settings-shell">
    <!-- Secondary inner sidebar (desktop) / horizontal strip (mobile & tablet) -->
    <div role="tablist" aria-label={t(locale, 'settingsTitle')} class="settings-nav">
      {#each navGroups as group}
        <div class="settings-nav-group">
          <span class="settings-nav-label">{t(locale, group.labelKey)}</span>
          {#each group.items as tab}
            {const Icon = $derived(tab.icon)}
            <button
              type="button"
              role="tab"
              id="settings-tab-{tab.id}"
              class="settings-nav-item"
              aria-selected={activeTab === tab.id}
              tabindex={activeTab === tab.id ? 0 : -1}
              onclick={() => selectTab(tab.id)}
              onkeydown={(e) => handleTabKeydown(e, tab.id)}
            >
              <Icon size={16} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          {/each}
        </div>
      {/each}
    </div>

    <!-- Full-width active section -->
    <div class="min-w-0">
      {#if activeTab === 'timing'}
        <TimingTab
          {locale}
          bind:switchCfg
          guardianCount={guardians.length}
          onSaved={loadAll}
          onError={(m) => (error = m)}
        />
      {:else if activeTab === 'notifications'}
        <NotificationsTab
          {locale}
          bind:smtp
          bind:tg
          {channels}
          {healthLog}
          onReload={loadAll}
          onError={(m) => (error = m)}
        />
      {:else if activeTab === 'guardians'}
        <GuardiansTab
          {locale}
          bind:switchCfg
          {guardians}
          onReload={loadAll}
          onError={(m) => (error = m)}
        />
      {:else if activeTab === 'storage'}
        <StorageTab
          {locale}
          bind:s3
          onReload={loadAll}
          onError={(m) => (error = m)}
          onOpenKit={openKitModal}
        />
      {:else if activeTab === 'security'}
        <SecurityTab
          {locale}
          {owner}
          {passkeysSupported}
          {passkeyRpId}
          {passkeyUserId}
          {passkeys}
          bind:oidcCfg
          {onAuthChange}
          onReload={loadAll}
          onError={(m) => (error = m)}
        />
      {:else if activeTab === 'profile'}
        <ProfileTab
          {locale}
          {owner}
          {onLocaleChange}
          {onAuthChange}
          onSaved={loadAll}
          onSelectTab={selectTab}
          onOpenKit={openKitModal}
        />
      {:else if activeTab === 'activity'}
        <ActivityTab {locale} {audit} />
      {:else if activeTab === 'about'}
        <AboutTab
          {locale}
          {systemInfo}
          onUpdateChecked={async (res: UpdateCheckResult) => {
            if (systemInfo) {
              systemInfo = { ...systemInfo, cached_update: res };
            }
            await onAuthChange();
          }}
        />
      {/if}
    </div>
  </div>
</div>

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
        <Download size={16} strokeWidth={1.85} aria-hidden="true" />
        <span>{kitBusy ? t(locale, 'kitDownloading') : t(locale, 'kitExportBtn')}</span>
      </button>
    </div>
  </form>
</dialog>
