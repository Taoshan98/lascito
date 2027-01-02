<script lang="ts">
  import { onMount } from 'svelte';
  import {
    CalendarClock,
    ChevronRight,
    CircleCheck,
    Clock,
    Lock,
    Mail,
    MessageCircle,
    Pause,
    Plane,
    Play,
    ShieldCheck,
    UserCheck,
    Users,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import Skeleton from '../components/Skeleton.svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, tf, type Locale } from '../lib/i18n';
  import { formatCountdown, formatSwitchState, type BadgeTone } from '../lib/labels';
  import { toast } from '../lib/toast';

  let { locale, navigate, totpEnabled }: { locale: Locale; navigate: (p: string) => void; totpEnabled: boolean } = $props();

  interface SwitchData {
    config: {
      check_in_interval_days: number;
      reminder_count: number;
      reminder_interval_days: number;
      grace_days: number;
      guardian_wait_days: number;
      guardian_pause_days: number;
      guardian_max_pauses: number;
      max_passive_ext_days: number;
    };
    state: {
      state: string;
      last_active_checkin_at: number | null;
      last_passive_hb_at: number | null;
      next_transition_at: number | null;
      reminder_sent_count: number;
      guardian_pause_count: number;
      locked_at: number | null;
      snoozed_until?: number | null;
      snooze_reason?: string | null;
    };
    summary: {
      recipients: number;
      guardians_enabled: number;
      heartbeat_clients_enabled: number;
      smtp_enabled: boolean;
      telegram_enabled: boolean;
      pending_shared_updates?: number;
      smtp_last_health: { ok: boolean; latency_ms: number | null; error_message: string | null; checked_at: number } | null;
    };
    server_time_utc: number;
  }

  let data = $state<SwitchData | null>(null);
  let error = $state('');
  let feedback = $state('');
  let busy = $state(false);
  let unlockDialog: HTMLDialogElement | undefined = $state();
  let recoveryCode = $state('');
  let totpCode = $state('');
  let unlockError = $state('');
  let vacationDialog: HTMLDialogElement | undefined = $state();
  let vacationDays = $state(15);
  let vacationReason = $state('');
  let vacationError = $state('');

  let isSnoozed = $derived(
    Boolean(
      data &&
        data.state.state === 'ARMED' &&
        data.state.snoozed_until &&
        data.state.snoozed_until > data.server_time_utc,
    ),
  );

  function openVacationModal() {
    vacationDays = 15;
    vacationReason = '';
    vacationError = '';
    vacationDialog?.showModal();
  }

  async function submitVacation(e: SubmitEvent) {
    e.preventDefault();
    vacationError = '';
    busy = true;
    try {
      await apiFetch('/switch/snooze', {
        method: 'POST',
        body: JSON.stringify({
          days: Number(vacationDays),
          reason: vacationReason.trim() || undefined,
        }),
      });
      await closeDialog(vacationDialog);
      toast.success(t(locale, 'vacationStarted'));
      await load();
    } catch (err) {
      vacationError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function endVacation() {
    await action('/switch/snooze/cancel', t(locale, 'vacationCancelled'));
  }

  async function load() {
    try {
      data = await apiFetch<SwitchData>('/switch');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(load);

  async function action(path: string, msg: string) {
    busy = true;
    error = '';
    feedback = '';
    try {
      await apiFetch(path, { method: 'POST' });
      toast.success(msg);
      await load();
    } catch (err) {
      const m = err instanceof Error ? err.message : String(err);
      error = m;
      toast.error(m);
    } finally {
      busy = false;
    }
  }

  async function submitEmergencyUnlock(e: SubmitEvent) {
    e.preventDefault();
    unlockError = '';
    busy = true;
    try {
      await apiFetch('/auth/emergency-unlock', {
        method: 'POST',
        body: JSON.stringify({
          recovery_code: recoveryCode,
          totp_code: totpEnabled ? totpCode : undefined,
        }),
      });
      await closeDialog(unlockDialog);
      recoveryCode = '';
      totpCode = '';
      feedback = t(locale, 'unlockedFeedback');
      await load();
    } catch (err) {
      unlockError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  let stateInfo = $derived(data ? formatSwitchState(data.state.state, locale) : null);

  let checklist = $derived.by(() => {
    if (!data) return [];
    return [
      {
        done: data.summary.recipients > 0,
        label: t(locale, 'stepAddRecipient'),
        href: '/recipients',
      },
      {
        done: data.summary.smtp_enabled,
        label: t(locale, 'stepConfigureEmail'),
        href: '/settings?tab=notifications',
      },
      {
        done: data.summary.guardians_enabled > 0,
        label: t(locale, 'stepAddGuardian'),
        href: '/settings?tab=guardians',
      },
      {
        done: totpEnabled,
        label: t(locale, 'stepEnable2fa'),
        href: '/settings?tab=security',
      },
    ];
  });

  let completedCount = $derived(checklist.filter((c) => c.done).length);
  let showChecklist = $derived(
    Boolean(
      data &&
        (data.state.state === 'DRAFT' ||
          data.summary.recipients === 0 ||
          !data.summary.smtp_enabled ||
          !totpEnabled),
    ),
  );

  let emailStatus = $derived.by((): { label: string; tone: BadgeTone } => {
    if (!data || !data.summary.smtp_enabled) return { label: t(locale, 'notConfigured'), tone: 'neutral' };
    if (!data.summary.smtp_last_health) return { label: t(locale, 'notChecked'), tone: 'warn' };
    if (data.summary.smtp_last_health.ok) return { label: t(locale, 'healthy'), tone: 'safe' };
    return { label: t(locale, 'failing'), tone: 'danger' };
  });
</script>

<div class="space-y-6">
  <div class="page-header">
    <h1 class="page-title">{t(locale, 'navDashboard')}</h1>
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}
  {#if feedback}
    <AlertBanner kind="success" message={feedback} {locale} onDismiss={() => (feedback = '')} />
  {/if}

  {#if !data || !stateInfo}
    <Skeleton variant="hero" />
  {:else}
    {#if data.state.state === 'DELIVERED_LOCKED'}
      <div
        class="card flex flex-wrap items-center justify-between gap-4"
        style="background-color: var(--danger-soft); border-color: color-mix(in oklab, var(--danger) 30%, transparent)"
      >
        <div class="flex items-start gap-3 max-w-2xl">
          <Lock size={20} strokeWidth={1.9} class="mt-0.5 shrink-0" style="color: var(--danger)" aria-hidden="true" />
          <p class="text-sm font-medium" style="color: var(--danger)">{t(locale, 'lockedBanner')}</p>
        </div>
        <button type="button" class="btn btn-danger" onclick={() => { unlockError = ''; unlockDialog?.showModal(); }}>
          {t(locale, 'emergencyUnlock')}
        </button>
      </div>
    {/if}

    {#if isSnoozed && data.state.snoozed_until}
      <div
        class="card p-4 sm:p-5 flex flex-wrap items-center justify-between gap-4"
        style="background-color: var(--accent-soft); border-color: color-mix(in oklab, var(--accent) 26%, transparent)"
      >
        <div class="flex items-start gap-3 min-w-0">
          <Plane size={19} strokeWidth={1.85} class="mt-0.5 shrink-0" style="color: var(--accent)" aria-hidden="true" />
          <div class="space-y-0.5 min-w-0">
            <p class="text-sm font-semibold" style="color: var(--accent)">{t(locale, 'vacationBannerTitle')}</p>
            <p class="text-xs leading-relaxed" style="color: var(--ink-muted)">
              {tf(locale, 'vacationBannerUntil', { date: formatTimestamp(data.state.snoozed_until, locale) })}
              {#if data.state.snooze_reason} — <strong>{data.state.snooze_reason}</strong>{/if}
            </p>
          </div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" disabled={busy} onclick={endVacation}>
          {t(locale, 'vacationEndBtn')}
        </button>
      </div>
    {/if}

    {#if (data.summary.pending_shared_updates ?? 0) > 0}
      <div
        class="card p-4 flex flex-wrap items-center justify-between gap-3"
        style="background-color: var(--warn-soft); border-color: color-mix(in oklab, var(--warn) 26%, transparent)"
      >
        <p class="text-sm font-medium" style="color: var(--warn)">
          {data.summary.pending_shared_updates === 1
            ? t(locale, 'sharePendingCountOne')
            : tf(locale, 'sharePendingCountBanner', { n: data.summary.pending_shared_updates ?? 0 })}
        </p>
        <button type="button" class="btn btn-secondary btn-sm" onclick={() => navigate('/recipients')}>
          {t(locale, 'navRecipients')}
        </button>
      </div>
    {/if}

    <!-- Full-Width Hero Sanctuary Card -->
    <section class="settings-panel">
      <div class="settings-row lg:grid lg:grid-cols-[minmax(0,1fr)_auto] lg:items-center gap-6 space-y-5 lg:space-y-0">
        <div class="space-y-2.5 max-w-2xl">
          <div class="inline-flex items-center gap-2 text-xs font-semibold" style="color: var(--ink-muted)">
            <span class="status-dot status-dot-{stateInfo.tone}" aria-hidden="true"></span>
            <span>{stateInfo.label}</span>
          </div>
          <h2 class="text-2xl sm:text-3xl font-semibold tracking-tight leading-snug">
            {#if data.state.state === 'DRAFT'}
              {t(locale, 'readyWhenYouAre')}
            {:else}
              {formatCountdown(data.state.next_transition_at, data.server_time_utc, locale)}
            {/if}
          </h2>
          <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{stateInfo.description}</p>
        </div>

        {#if data.state.state !== 'DELIVERED_LOCKED'}
          <div class="flex flex-col sm:flex-row sm:flex-wrap lg:flex-col gap-2.5 shrink-0 lg:min-w-[14rem]">
            {#if data.state.state === 'DRAFT'}
              <button
                type="button"
                class="btn btn-primary w-full"
                disabled={busy}
                onclick={() => action('/switch/arm', t(locale, 'switchArmed'))}
              >
                <ShieldCheck size={17} strokeWidth={1.85} aria-hidden="true" />
                <span>{t(locale, 'armSwitch')}</span>
              </button>
              <button type="button" class="btn btn-secondary w-full" onclick={() => navigate('/simulation')}>
                <Play size={15} strokeWidth={1.85} aria-hidden="true" />
                <span>{t(locale, 'navSimulation')}</span>
              </button>
            {:else}
              <button
                type="button"
                class="btn btn-primary w-full"
                disabled={busy}
                onclick={() => action('/switch/checkin', t(locale, 'checkinSaved'))}
              >
                <CircleCheck size={17} strokeWidth={1.85} aria-hidden="true" />
                <span>{t(locale, 'checkinNow')}</span>
              </button>
              <div class="grid grid-cols-2 gap-2">
                {#if data.state.state === 'ARMED' || data.state.state.startsWith('REMINDER')}
                  <button
                    type="button"
                    class="btn btn-secondary btn-sm w-full"
                    disabled={busy}
                    onclick={openVacationModal}
                  >
                    <Plane size={14} strokeWidth={1.85} aria-hidden="true" />
                    <span>{t(locale, 'vacationBtn')}</span>
                  </button>
                {/if}
                <button
                  type="button"
                  class="btn btn-secondary btn-sm w-full"
                  disabled={busy}
                  onclick={() => action('/switch/disarm', t(locale, 'switchPaused'))}
                >
                  <Pause size={14} strokeWidth={1.85} aria-hidden="true" />
                  <span>{t(locale, 'disarmSwitch')}</span>
                </button>
              </div>
            {/if}
          </div>
        {/if}
      </div>

      <div
        class="settings-row py-4 flex flex-wrap items-center justify-between gap-x-8 gap-y-2 text-xs"
        style="background-color: var(--surface-elevated); color: var(--ink-muted)"
      >
        <span class="inline-flex items-center gap-2">
          <Clock size={14} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
          <span>
            {t(locale, 'lastCheckin')}:
            <strong class="font-semibold tabular-nums" style="color: var(--ink)">
              {data.state.last_active_checkin_at
                ? formatTimestamp(data.state.last_active_checkin_at, locale)
                : t(locale, 'noCheckinYet')}
            </strong>
          </span>
        </span>

        {#if data.state.state !== 'DRAFT' && data.state.next_transition_at}
          <span class="inline-flex items-center gap-2">
            <CalendarClock size={14} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
            <span>
              {t(locale, 'nextDeadline')}:
              <strong class="font-semibold tabular-nums" style="color: var(--ink)">
                {formatTimestamp(data.state.next_transition_at, locale)}
              </strong>
            </span>
          </span>
        {/if}
      </div>
    </section>

    <!-- Uniform 4-Column Status Strip -->
    <section class="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <button type="button" class="card-interactive p-5 text-left space-y-2" onclick={() => navigate('/recipients')}>
        <div class="flex items-center justify-between gap-2 text-xs font-medium" style="color: var(--ink-muted)">
          <span>{t(locale, 'recipientsLabel')}</span>
          <Users size={15} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
        </div>
        <p class="text-xl font-semibold tabular-nums">{data.summary.recipients}</p>
      </button>

      <button type="button" class="card-interactive p-5 text-left space-y-2" onclick={() => navigate('/settings?tab=guardians')}>
        <div class="flex items-center justify-between gap-2 text-xs font-medium" style="color: var(--ink-muted)">
          <span>{t(locale, 'guardiansLabel')}</span>
          <UserCheck size={15} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
        </div>
        <p class="text-xl font-semibold tabular-nums">{data.summary.guardians_enabled}</p>
      </button>

      <button type="button" class="card-interactive p-5 text-left space-y-2" onclick={() => navigate('/settings?tab=notifications')}>
        <div class="flex items-center justify-between gap-2 text-xs font-medium" style="color: var(--ink-muted)">
          <span>{t(locale, 'emailStatusLabel')}</span>
          <Mail size={15} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
        </div>
        <p class="text-base font-semibold inline-flex items-center gap-2">
          <span class="status-dot status-dot-{emailStatus.tone}" aria-hidden="true"></span>
          <span>{emailStatus.label}</span>
        </p>
      </button>

      <button type="button" class="card-interactive p-5 text-left space-y-2" onclick={() => navigate('/settings?tab=notifications')}>
        <div class="flex items-center justify-between gap-2 text-xs font-medium" style="color: var(--ink-muted)">
          <span>{t(locale, 'telegramLabel')}</span>
          <MessageCircle size={15} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
        </div>
        <p class="text-base font-semibold inline-flex items-center gap-2">
          <span class="status-dot {data.summary.telegram_enabled ? 'status-dot-safe' : 'status-dot-neutral'}" aria-hidden="true"></span>
          <span>{data.summary.telegram_enabled ? t(locale, 'active') : t(locale, 'inactive')}</span>
        </p>
      </button>
    </section>

    <!-- Full-Width Guided Checklist (balanced 2 columns on desktop) -->
    {#if showChecklist}
      <section class="settings-panel">
        <div class="settings-row flex flex-wrap items-center justify-between gap-4">
          <div class="space-y-0.5">
            <h2 class="text-base font-semibold">{t(locale, 'gettingStarted')}</h2>
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'gettingStartedHint')}</p>
          </div>
          <div class="flex items-center gap-4">
            <span class="text-xs font-semibold tabular-nums" style="color: var(--ink-muted)">
              {completedCount} / {checklist.length}
            </span>
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              onclick={() => navigate('/simulation')}
            >
              <Play size={14} strokeWidth={1.85} aria-hidden="true" />
              <span>{t(locale, 'navSimulation')}</span>
            </button>
          </div>
        </div>

        <div class="px-6">
          <div class="h-1 w-full rounded-full overflow-hidden" style="background-color: var(--card-muted)">
            <div
              class="h-full rounded-full transition-all duration-300"
              style="width: {(completedCount / checklist.length) * 100}%; background-color: var(--accent)"
            ></div>
          </div>
        </div>

        <div class="settings-row grid sm:grid-cols-2 gap-x-8 gap-y-1">
          {#each checklist as step}
            <button
              type="button"
              class="w-full flex items-center justify-between gap-3 py-3 px-2.5 -mx-2.5 rounded-xl text-left cursor-pointer bg-transparent border-0 transition-colors hover:bg-[var(--card-muted)]"
              onclick={() => navigate(step.href)}
            >
              <span class="flex items-center gap-3 min-w-0">
                {#if step.done}
                  <span
                    class="inline-flex h-5 w-5 items-center justify-center rounded-full shrink-0"
                    style="background-color: var(--safe-soft); color: var(--safe)"
                    aria-hidden="true"
                  >
                    <CircleCheck size={14} strokeWidth={2.2} />
                  </span>
                {:else}
                  <span
                    class="inline-flex h-5 w-5 rounded-full border-2 shrink-0"
                    style="border-color: var(--border-strong)"
                    aria-hidden="true"
                  ></span>
                {/if}
                <span
                  class="text-sm font-medium"
                  style="color: {step.done ? 'var(--ink-muted)' : 'var(--ink)'}; text-decoration: {step.done ? 'line-through' : 'none'}"
                >
                  {step.label}
                </span>
              </span>
              <ChevronRight size={15} strokeWidth={1.8} style="color: var(--ink-muted)" class="shrink-0" aria-hidden="true" />
            </button>
          {/each}
        </div>
      </section>
    {/if}
  {/if}
</div>

<dialog bind:this={unlockDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="unlock-title">
  <div class="dialog-header">
    <h1 id="unlock-title" class="text-lg sm:text-xl font-bold">{t(locale, 'emergencyUnlock')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(unlockDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={submitEmergencyUnlock}>
    <div class="dialog-body space-y-4">
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'lockedBanner')}</p>

      {#if unlockError}
        <AlertBanner kind="error" message={unlockError} {locale} onDismiss={() => (unlockError = '')} />
      {/if}

      <div class="grid gap-4 {totpEnabled ? 'sm:grid-cols-2' : ''}">
        <div>
          <label for="rec-code" class="field-label">{t(locale, 'recoveryCode')}</label>
          <input
            id="rec-code"
            type="text"
            autocorrect="off"
            autocapitalize="characters"
            spellcheck="false"
            placeholder="XXXX-XXXX-XXXX"
            required
            bind:value={recoveryCode}
          />
        </div>
        {#if totpEnabled}
          <div>
            <label for="unlock-totp" class="field-label">{t(locale, 'totpCode')}</label>
            <input
              id="unlock-totp"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              pattern={"[0-9]{6}"}
              maxlength="12"
              placeholder="000000"
              class="tabular-nums tracking-widest text-center text-lg font-mono"
              required
              bind:value={totpCode}
              oninput={() => (totpCode = totpCode.replace(/\D/g, '').slice(0, 6))}
            />
          </div>
        {/if}
      </div>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(unlockDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-danger w-full sm:w-auto" disabled={busy}>{t(locale, 'unlockBtn')}</button>
    </div>
  </form>
</dialog>

<!-- Vacation Mode Dialog -->
<dialog bind:this={vacationDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="vac-title">
  <div class="dialog-header">
    <h1 id="vac-title" class="text-lg sm:text-xl font-bold">{t(locale, 'vacationTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(vacationDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={submitVacation}>
    <div class="dialog-body space-y-4">
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'vacationDesc')}</p>
      {#if vacationError}
        <AlertBanner kind="error" message={vacationError} {locale} onDismiss={() => (vacationError = '')} />
      {/if}

      <div class="flex flex-wrap gap-2">
        <button type="button" class="btn btn-secondary btn-sm" onclick={() => (vacationDays = 7)}>{t(locale, 'vacationPreset7')}</button>
        <button type="button" class="btn btn-secondary btn-sm" onclick={() => (vacationDays = 15)}>{t(locale, 'vacationPreset15')}</button>
        <button type="button" class="btn btn-secondary btn-sm" onclick={() => (vacationDays = 30)}>{t(locale, 'vacationPreset30')}</button>
      </div>

      <div class="grid gap-4 sm:grid-cols-2">
        <div>
          <label for="vac-days" class="field-label">{t(locale, 'vacationDaysLabel')}</label>
          <input id="vac-days" type="number" min="1" max="60" required bind:value={vacationDays} />
        </div>
        <div>
          <label for="vac-reason" class="field-label">{t(locale, 'vacationReasonLabel')}</label>
          <input id="vac-reason" type="text" maxlength="120" placeholder={t(locale, 'vacationReasonPlaceholder')} bind:value={vacationReason} />
        </div>
      </div>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(vacationDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        <Plane size={16} strokeWidth={1.9} aria-hidden="true" />
        <span>{t(locale, 'vacationStartBtn')}</span>
      </button>
    </div>
  </form>
</dialog>
