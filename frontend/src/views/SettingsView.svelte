<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    Bell,
    ChevronRight,
    CircleCheck,
    Clock,
    Mail,
    MessageCircle,
    Plus,
    ShieldCheck,
    Trash2,
    User,
    UserCheck,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { SUPPORTED_LOCALES, t, type Locale } from '../lib/i18n';
  import { formatAuditAction, formatAuditCategory, initials } from '../lib/labels';

  interface OwnerInfo {
    username: string;
    email: string;
    simulation_email: string;
    totp_enabled: boolean;
    recovery_codes_remaining: number;
    locale: Locale;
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

  const TAB_IDS = ['timing', 'notifications', 'guardians', 'security', 'profile', 'activity'] as const;
  type TabId = (typeof TAB_IDS)[number];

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
  });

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
  let guardians = $state<{ id: string; name: string; email: string; telegram_chat_id?: string | null; locale: Locale; enabled: boolean }[]>([]);
  let healthLog = $state<{ id: number; ok: boolean; latency_ms: number | null; error_message: string | null; checked_at: number }[]>([]);
  let audit = $state<{ id: number; category: string; action: string; actor: string; created_at: number }[]>([]);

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
      const [sw, s, tr, g, hl, au] = await Promise.all([
        apiFetch<{ config: typeof switchCfg }>('/switch'),
        apiFetch<Omit<typeof smtp, 'password'>>('/notifications/smtp'),
        apiFetch<Omit<typeof tg, 'bot_token'>>('/notifications/telegram'),
        apiFetch<{ guardians: typeof guardians }>('/guardians'),
        apiFetch<{ entries: typeof healthLog }>('/notifications/smtp/health-log'),
        apiFetch<{ entries: typeof audit }>('/audit?limit=40'),
      ]);
      switchCfg = sw.config;
      smtp = { ...s, password: '' };
      tg = { ...tr, bot_token: '' };
      guardians = g.guardians;
      healthLog = hl.entries;
      audit = au.entries;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(loadAll);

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
    if (locale === 'it') {
      const rem = rc > 0 ? `${rc} ${rc === 1 ? 'promemoria' : 'promemoria'} (ogni ${ri}g)` : 'nessun promemoria';
      const guard = guardians.length > 0 ? ` → attesa contatti fidati (${gw}g)` : '';
      return `Controllo ogni ${ci} giorni → ${rem} → ${gr} giorni di attesa finale${guard}. Consegna dopo circa ${totalDaysBeforeDelivery} giorni senza risposta.`;
    }
    const rem = rc > 0 ? `${rc} ${rc === 1 ? 'reminder' : 'reminders'} (every ${ri}d)` : 'no reminders';
    const guard = guardians.length > 0 ? ` → trusted contact wait (${gw}d)` : '';
    return `Check-in every ${ci} days → ${rem} → ${gr} final grace days${guard}. Delivery starts after roughly ${totalDaysBeforeDelivery} days without a response.`;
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
      const r = await apiFetch<{ sent_to: string }>('/notifications/smtp/test', { method: 'POST' });
      feedback = `${locale === 'it' ? 'Email di prova inviata a' : 'Test email sent to'} ${r.sent_to}`;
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
      });
      if (r.ok) {
        feedback = locale === 'it' ? 'Connessione email funzionante.' : 'Email connection is working.';
      } else {
        error = r.error_message || (locale === 'it' ? 'Verifica non riuscita.' : 'Check failed.');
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
      await apiFetch('/notifications/telegram/test', { method: 'POST' });
      feedback = locale === 'it' ? 'Messaggio di prova inviato su Telegram.' : 'Test message sent on Telegram.';
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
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
            <span style="color: var(--ink-muted)">{locale === 'it' ? 'Intervallo di controllo' : 'Check-in interval'}</span>
            <strong class="tabular-nums">{Number(switchCfg.check_in_interval_days || 0)} {locale === 'it' ? 'g' : 'd'}</strong>
          </li>
          <li class="flex items-center justify-between gap-2">
            <span style="color: var(--ink-muted)">{locale === 'it' ? 'Promemoria' : 'Reminders'}</span>
            <strong class="tabular-nums">
              {Number(switchCfg.reminder_count || 0)} × {Number(switchCfg.reminder_interval_days || 0)} {locale === 'it' ? 'g' : 'd'}
            </strong>
          </li>
          <li class="flex items-center justify-between gap-2">
            <span style="color: var(--ink-muted)">{locale === 'it' ? 'Attesa finale' : 'Grace period'}</span>
            <strong class="tabular-nums">{Number(switchCfg.grace_days || 0)} {locale === 'it' ? 'g' : 'd'}</strong>
          </li>
          {#if guardians.length > 0}
            <li class="flex items-center justify-between gap-2">
              <span style="color: var(--ink-muted)">{locale === 'it' ? 'Attesa contatti fidati' : 'Trusted contact wait'}</span>
              <strong class="tabular-nums">{Number(switchCfg.guardian_wait_days || 0)} {locale === 'it' ? 'g' : 'd'}</strong>
            </li>
          {/if}
          <li class="flex items-center justify-between gap-2 border-t pt-2.5 font-bold" style="border-color: var(--border)">
            <span>{locale === 'it' ? 'Totale stimato' : 'Estimated total'}</span>
            <span class="tabular-nums" style="color: var(--accent)">
              ~{totalDaysBeforeDelivery} {locale === 'it' ? 'giorni' : 'days'}
            </span>
          </li>
        </ol>
      </aside>
    </div>
  {/if}

  <!-- Tab 2: Notifications -->
  {#if activeTab === 'notifications'}
    <div role="tabpanel" aria-labelledby="settings-tab-notifications" class="grid gap-6 xl:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] items-start">
      <form class="card space-y-5 min-w-0" onsubmit={saveSmtp}>
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="flex items-center gap-2.5">
            <Mail size={19} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
            <h2 class="text-lg font-bold">{t(locale, 'smtpTitle')}</h2>
            <span class="pill {smtp.enabled ? 'pill-safe' : 'pill-neutral'}">
              {smtp.enabled ? t(locale, 'active') : t(locale, 'inactive')}
            </span>
          </div>
          <label class="flex items-center gap-2 text-sm font-medium cursor-pointer">
            <input type="checkbox" bind:checked={smtp.enabled} />
            <span>{t(locale, 'active')}</span>
          </label>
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
              <option value="none">{locale === 'it' ? 'Nessuna (solo test locale)' : 'None (local test only)'}</option>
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
          <label class="flex items-center gap-2 text-sm font-medium cursor-pointer">
            <input type="checkbox" bind:checked={tg.enabled} />
            <span>{t(locale, 'active')}</span>
          </label>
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
          <input id="gtg" type="text" inputmode="numeric" autocorrect="off" autocapitalize="none" placeholder="es. 123456789" bind:value={gTelegram} />
          <span class="field-hint">{t(locale, 'guardianTelegramHint')}</span>
        </div>
        <div>
          <label for="gl" class="field-label">{t(locale, 'language')}</label>
          <select id="gl" bind:value={gLocale}>
            <option value="it">IT</option>
            <option value="en">EN</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary w-full">
          <Plus size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'addGuardian')}</span>
        </button>
      </form>

      <div class="card space-y-3 min-w-0">
        {#if guardians.length === 0}
          <div class="empty-state py-8">
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'noGuardians')}</p>
          </div>
        {:else}
          <div class="divide-y" style="border-color: var(--border)">
            {#each guardians as g}
              <div class="py-3.5 first:pt-0 last:pb-0 flex items-center justify-between gap-3">
                <div class="flex items-center gap-3 min-w-0">
                  <span class="avatar w-10 h-10 text-sm" aria-hidden="true">{initials(g.name)}</span>
                  <div class="min-w-0">
                    <div class="font-semibold text-sm truncate">{g.name}</div>
                    <div class="text-xs truncate" style="color: var(--ink-muted)">{g.email}</div>
                  </div>
                </div>
                <div class="flex items-center gap-2 shrink-0">
                  {#if g.telegram_chat_id}
                    <span class="pill pill-accent">
                      <MessageCircle size={12} strokeWidth={2} aria-hidden="true" />
                      <span>Telegram</span>
                    </span>
                  {/if}
                  <span class="pill pill-neutral">{g.locale.toUpperCase()}</span>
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
  {/if}

  <!-- Tab 4: Security -->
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
    </div>
  {/if}

  <!-- Tab 5: Profile -->
  {#if activeTab === 'profile'}
    <div role="tabpanel" aria-labelledby="settings-tab-profile" class="max-w-3xl">
      <form class="card space-y-5" onsubmit={submitProfile}>
        <div class="flex items-center gap-3.5 pb-4 border-b" style="border-color: var(--border)">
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

        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label for="prof-email" class="field-label">{t(locale, 'email')}</label>
            <input id="prof-email" type="email" autocomplete="email" required bind:value={profEmail} />
          </div>
          <div>
            <label for="prof-sim-email" class="field-label">{t(locale, 'simEmail')}</label>
            <input id="prof-sim-email" type="email" required bind:value={profSimEmail} />
            <span class="field-hint">{t(locale, 'simEmailHint')}</span>
          </div>
        </div>

        <div class="max-w-xs">
          <label for="prof-lang" class="field-label">{t(locale, 'language')}</label>
          <select id="prof-lang" bind:value={profLocale}>
            {#each SUPPORTED_LOCALES as item}
              <option value={item.code}>{item.nativeName}</option>
            {/each}
          </select>
          <span class="field-hint">{t(locale, 'languageHint')}</span>
        </div>

        <div class="flex justify-end pt-1">
          <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
            {busy ? t(locale, 'saving') : t(locale, 'save')}
          </button>
        </div>
      </form>
    </div>
  {/if}

  <!-- Tab 6: Activity -->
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

<!-- 2FA Setup Dialog -->
<dialog bind:this={totpDialog} {@attach modalDialog({ lightDismiss: false })} class="dialog-wide" aria-labelledby="totp-dlg-title">
  <div class="dialog-header">
    <h1 id="totp-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'twoFactorTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(totpDialog)}
    >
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
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(disableDialog)}
    >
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
