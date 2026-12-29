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
    Play,
    ShieldCheck,
    TriangleAlert,
    UserCheck,
    Users,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import Skeleton from '../components/Skeleton.svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, type Locale } from '../lib/i18n';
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
    };
    summary: {
      recipients: number;
      guardians_enabled: number;
      heartbeat_clients_enabled: number;
      smtp_enabled: boolean;
      telegram_enabled: boolean;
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

  function pillClass(tone: BadgeTone): string {
    return `pill pill-${tone}`;
  }

  let stateInfo = $derived(data ? formatSwitchState(data.state.state, locale) : null);

  let checklist = $derived.by(() => {
    if (!data) return [];
    return [
      {
        done: data.summary.recipients > 0,
        label: t(locale, 'stepAddRecipient'),
        optional: false,
        href: '/recipients',
      },
      {
        done: data.summary.smtp_enabled,
        label: t(locale, 'stepConfigureEmail'),
        optional: false,
        href: '/settings?tab=notifications',
      },
      {
        done: data.summary.guardians_enabled > 0,
        label: t(locale, 'stepAddGuardian'),
        optional: true,
        href: '/settings?tab=guardians',
      },
      {
        done: totpEnabled,
        label: t(locale, 'stepEnable2fa'),
        optional: true,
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

    <div class="grid gap-6 {showChecklist ? 'xl:grid-cols-[minmax(0,1.45fr)_minmax(21rem,0.95fr)] items-start' : ''}">
      <div class="space-y-6 min-w-0">
        <!-- Hero Status Card -->
        <section class="card p-5 sm:p-7 space-y-6">
          <div class="flex flex-col sm:flex-row sm:items-start justify-between gap-5">
            <div class="space-y-3 max-w-xl">
              <span class={pillClass(stateInfo.tone)}>
                {#if stateInfo.tone === 'safe'}
                  <CircleCheck size={14} strokeWidth={2.2} aria-hidden="true" />
                {:else if stateInfo.tone === 'warn'}
                  <TriangleAlert size={14} strokeWidth={2.2} aria-hidden="true" />
                {:else if stateInfo.tone === 'danger'}
                  <Lock size={14} strokeWidth={2.2} aria-hidden="true" />
                {:else if stateInfo.tone === 'accent'}
                  <Pause size={14} strokeWidth={2.2} aria-hidden="true" />
                {:else}
                  <Clock size={14} strokeWidth={2.2} aria-hidden="true" />
                {/if}
                <span>{stateInfo.label}</span>
              </span>
              <h2 class="text-xl sm:text-2xl font-bold leading-snug">
                {#if data.state.state === 'DRAFT'}
                  {t(locale, 'readyWhenYouAre')}
                {:else}
                  {formatCountdown(data.state.next_transition_at, data.server_time_utc, locale)}
                {/if}
              </h2>
              <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{stateInfo.description}</p>
            </div>

            {#if data.state.state !== 'DRAFT' && data.state.next_transition_at}
              <div class="card-muted sm:text-right shrink-0 space-y-1">
                <div class="inline-flex items-center gap-1.5 text-xs font-medium" style="color: var(--ink-muted)">
                  <CalendarClock size={14} strokeWidth={1.8} aria-hidden="true" />
                  <span>{t(locale, 'nextDeadline')}</span>
                </div>
                <p class="text-base font-bold tabular-nums">{formatTimestamp(data.state.next_transition_at, locale)}</p>
              </div>
            {/if}
          </div>

          <div class="flex flex-col sm:flex-row sm:flex-wrap sm:items-center justify-between gap-4 pt-5 border-t" style="border-color: var(--border)">
            <div class="inline-flex items-center gap-2 text-sm" style="color: var(--ink-muted)">
              <Clock size={15} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
              <span>
                {t(locale, 'lastCheckin')}:
                <strong class="font-semibold" style="color: var(--ink)">
                  {data.state.last_active_checkin_at
                    ? formatTimestamp(data.state.last_active_checkin_at, locale)
                    : t(locale, 'noCheckinYet')}
                </strong>
              </span>
            </div>

            {#if data.state.state !== 'DELIVERED_LOCKED'}
              <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5">
                {#if data.state.state === 'DRAFT'}
                  <button
                    type="button"
                    class="btn btn-primary w-full sm:w-auto"
                    disabled={busy}
                    onclick={() => action('/switch/arm', t(locale, 'switchArmed'))}
                  >
                    <ShieldCheck size={18} strokeWidth={1.9} aria-hidden="true" />
                    <span>{t(locale, 'armSwitch')}</span>
                  </button>
                  <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => navigate('/simulation')}>
                    <Play size={16} strokeWidth={1.9} aria-hidden="true" />
                    <span>{t(locale, 'navSimulation')}</span>
                  </button>
                {:else}
                  <button
                    type="button"
                    class="btn btn-safe w-full sm:w-auto"
                    disabled={busy}
                    onclick={() => action('/switch/checkin', t(locale, 'checkinSaved'))}
                  >
                    <CircleCheck size={18} strokeWidth={1.9} aria-hidden="true" />
                    <span>{t(locale, 'checkinNow')}</span>
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary w-full sm:w-auto"
                    disabled={busy}
                    onclick={() => action('/switch/disarm', t(locale, 'switchPaused'))}
                  >
                    <Pause size={16} strokeWidth={1.9} aria-hidden="true" />
                    <span>{t(locale, 'disarmSwitch')}</span>
                  </button>
                {/if}
              </div>
            {/if}
          </div>
        </section>

        <!-- Compact Quick Summary Cards -->
        <section class="grid grid-cols-2 {showChecklist ? 'sm:grid-cols-4 xl:grid-cols-2 2xl:grid-cols-4' : 'lg:grid-cols-4'} gap-3 sm:gap-4">
          <button type="button" class="card-interactive text-left space-y-2.5" onclick={() => navigate('/recipients')}>
            <div class="flex items-center justify-between gap-2" style="color: var(--ink-muted)">
              <span class="text-xs font-semibold">{t(locale, 'recipientsLabel')}</span>
              <Users size={16} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
            </div>
            <p class="text-2xl font-bold tabular-nums">{data.summary.recipients}</p>
          </button>

          <button type="button" class="card-interactive text-left space-y-2.5" onclick={() => navigate('/settings?tab=guardians')}>
            <div class="flex items-center justify-between gap-2" style="color: var(--ink-muted)">
              <span class="text-xs font-semibold">{t(locale, 'guardiansLabel')}</span>
              <UserCheck size={16} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
            </div>
            <p class="text-2xl font-bold tabular-nums">{data.summary.guardians_enabled}</p>
          </button>

          <button type="button" class="card-interactive text-left space-y-2.5" onclick={() => navigate('/settings?tab=notifications')}>
            <div class="flex items-center justify-between gap-2" style="color: var(--ink-muted)">
              <span class="text-xs font-semibold">{t(locale, 'emailStatusLabel')}</span>
              <Mail size={16} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
            </div>
            <div>
              <span class={pillClass(emailStatus.tone)}>{emailStatus.label}</span>
            </div>
          </button>

          <button type="button" class="card-interactive text-left space-y-2.5" onclick={() => navigate('/settings?tab=notifications')}>
            <div class="flex items-center justify-between gap-2" style="color: var(--ink-muted)">
              <span class="text-xs font-semibold">{t(locale, 'telegramLabel')}</span>
              <MessageCircle size={16} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
            </div>
            <div>
              <span class={pillClass(data.summary.telegram_enabled ? 'safe' : 'neutral')}>
                {data.summary.telegram_enabled ? t(locale, 'active') : t(locale, 'inactive')}
              </span>
            </div>
          </button>
        </section>
      </div>

      <!-- Guided Setup Checklist -->
      {#if showChecklist}
        <section class="card p-5 sm:p-6 space-y-4 xl:sticky xl:top-8">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 class="text-lg font-bold">{t(locale, 'gettingStarted')}</h2>
              <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'gettingStartedHint')}</p>
            </div>
            <span class="pill pill-accent tabular-nums">{completedCount} / {checklist.length}</span>
          </div>

          <div class="h-1.5 w-full rounded-full overflow-hidden" style="background-color: var(--card-muted)">
            <div
              class="h-full rounded-full transition-all duration-300"
              style="width: {(completedCount / checklist.length) * 100}%; background-color: var(--accent)"
            ></div>
          </div>

          <div class="divide-y" style="border-color: var(--border)">
            {#each checklist as step}
              <button
                type="button"
                class="w-full flex items-center justify-between gap-3 py-3.5 px-2 -mx-2 rounded-xl text-left cursor-pointer bg-transparent border-0 transition-colors hover:bg-[var(--card-muted)]"
                onclick={() => navigate(step.href)}
              >
                <span class="flex items-center gap-3 min-w-0">
                  {#if step.done}
                    <span
                      class="inline-flex h-6 w-6 items-center justify-center rounded-full shrink-0"
                      style="background-color: var(--safe-soft); color: var(--safe)"
                      aria-hidden="true"
                    >
                      <CircleCheck size={16} strokeWidth={2.2} />
                    </span>
                  {:else}
                    <span
                      class="inline-flex h-6 w-6 rounded-full border-2 shrink-0"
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
                <ChevronRight size={16} strokeWidth={1.8} style="color: var(--ink-muted)" class="shrink-0" aria-hidden="true" />
              </button>
            {/each}
          </div>

          <div class="pt-1">
            <button
              type="button"
              class="btn btn-ghost btn-sm -ml-2"
              style="color: var(--accent)"
              onclick={() => navigate('/simulation')}
            >
              <Play size={15} strokeWidth={1.9} aria-hidden="true" />
              <span class="whitespace-normal text-left">{t(locale, 'trySimulationLink')}</span>
              <ChevronRight size={15} strokeWidth={2} class="shrink-0" aria-hidden="true" />
            </button>
          </div>
        </section>
      {/if}
    </div>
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
