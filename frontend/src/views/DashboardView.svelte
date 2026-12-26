<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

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
      feedback = msg;
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function submitEmergencyUnlock(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    try {
      await apiFetch('/auth/emergency-unlock', {
        method: 'POST',
        body: JSON.stringify({
          recovery_code: recoveryCode,
          totp_code: totpEnabled ? totpCode : undefined,
        }),
      });
      unlockDialog?.close();
      recoveryCode = '';
      totpCode = '';
      feedback = locale === 'it' ? 'Sbloccato in modalità bozza (DRAFT).' : 'Unlocked back to DRAFT.';
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  function stateColor(st: string): string {
    if (st === 'ARMED') return 'var(--safe)';
    if (st === 'DRAFT') return 'var(--ink-muted)';
    if (st === 'DELIVERED_LOCKED' || st === 'DELIVERING') return 'var(--danger)';
    return 'var(--warn)';
  }

  function daysLeft(next: number | null, serverNow: number): string {
    if (!next) return '—';
    const diff = next - serverNow;
    if (diff <= 0) return locale === 'it' ? 'Scaduto' : 'Due now';
    const d = Math.floor(diff / 86400);
    const h = Math.floor((diff % 86400) / 3600);
    return `${d}g ${h}h`;
  }
</script>

<div class="space-y-6">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'navDashboard')}</h1>
      <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'tagline')}</p>
    </div>
    <span class="inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-semibold border" style="border-color: var(--safe); color: var(--safe)">
      🛡️ {t(locale, 'pqBadge')} · X-Wing
    </span>
  </div>

  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}
  {#if feedback}
    <div role="status" class="card text-sm" style="border-color: var(--safe); color: var(--safe)">{feedback}</div>
  {/if}

  {#if !data}
    <p style="color: var(--ink-muted)">{t(locale, 'loading')}</p>
  {:else}
    {#if data.state.state === 'DELIVERED_LOCKED'}
      <div class="card flex flex-wrap items-center justify-between gap-4" style="border-color: var(--danger)">
        <p class="text-sm font-medium" style="color: var(--danger)">{t(locale, 'lockedBanner')}</p>
        <button type="button" class="btn btn-danger" onclick={() => unlockDialog?.showModal()}>
          {t(locale, 'emergencyUnlock')}
        </button>
      </div>
    {/if}

    <section class="grid gap-4 md:grid-cols-3">
      <div class="card md:col-span-2 flex flex-col justify-between gap-5">
        <div class="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'switchStatus')}</p>
            <p class="text-3xl font-bold mt-1" style="color: {stateColor(data.state.state)}">
              {data.state.state}
            </p>
          </div>
          <div class="text-right">
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'nextDeadline')}</p>
            <p class="text-2xl font-bold mt-1">{daysLeft(data.state.next_transition_at, data.server_time_utc)}</p>
            <p class="text-xs" style="color: var(--ink-muted)">{formatTimestamp(data.state.next_transition_at, locale)}</p>
          </div>
        </div>

        <div class="text-sm" style="color: var(--ink-muted)">
          {t(locale, 'lastCheckin')}: <strong style="color: var(--ink)">{formatTimestamp(data.state.last_active_checkin_at, locale)}</strong>
        </div>

        {#if data.state.state !== 'DELIVERED_LOCKED'}
          <div class="flex flex-wrap gap-3">
            <button
              type="button"
              class="btn btn-safe"
              disabled={busy}
              onclick={() => action('/switch/checkin', locale === 'it' ? 'Check-in registrato!' : 'Check-in recorded!')}
            >
              ✓ {t(locale, 'checkinNow')}
            </button>
            {#if data.state.state === 'DRAFT'}
              <button
                type="button"
                class="btn btn-primary"
                disabled={busy}
                onclick={() => action('/switch/arm', locale === 'it' ? 'Switch attivato.' : 'Switch armed.')}
              >
                {t(locale, 'armSwitch')}
              </button>
            {:else}
              <button
                type="button"
                class="btn btn-secondary"
                disabled={busy}
                onclick={() => action('/switch/disarm', locale === 'it' ? 'Riportato in bozza.' : 'Returned to draft.')}
              >
                {t(locale, 'disarmSwitch')}
              </button>
            {/if}
            <button type="button" class="btn btn-secondary" onclick={() => navigate('/simulation')}>
              {t(locale, 'navSimulation')}
            </button>
          </div>
        {/if}
      </div>

      <div class="card space-y-3 text-sm">
        <div class="flex justify-between">
          <span style="color: var(--ink-muted)">{t(locale, 'navRecipients')}</span>
          <strong>{data.summary.recipients}</strong>
        </div>
        <div class="flex justify-between">
          <span style="color: var(--ink-muted)">Guardian</span>
          <strong>{data.summary.guardians_enabled}</strong>
        </div>
        <div class="flex justify-between">
          <span style="color: var(--ink-muted)">Heartbeat Clients</span>
          <strong>{data.summary.heartbeat_clients_enabled}</strong>
        </div>
        <hr style="border-color: var(--border)" />
        <div class="flex justify-between items-center">
          <span style="color: var(--ink-muted)">{t(locale, 'smtpHealth')}</span>
          <strong style="color: {!data.summary.smtp_enabled ? 'var(--ink-muted)' : !data.summary.smtp_last_health ? 'var(--warn)' : data.summary.smtp_last_health.ok ? 'var(--safe)' : 'var(--danger)'}">
            {!data.summary.smtp_enabled
              ? t(locale, 'disabled')
              : !data.summary.smtp_last_health
                ? t(locale, 'notChecked')
                : data.summary.smtp_last_health.ok
                  ? `${t(locale, 'healthy')} (${data.summary.smtp_last_health.latency_ms ?? '?'}ms)`
                  : t(locale, 'failing')}
          </strong>
        </div>
        <div class="flex justify-between items-center">
          <span style="color: var(--ink-muted)">{t(locale, 'telegramStatus')}</span>
          <strong style="color: {data.summary.telegram_enabled ? 'var(--safe)' : 'var(--ink-muted)'}">
            {data.summary.telegram_enabled ? t(locale, 'configured') : t(locale, 'disabled')}
          </strong>
        </div>
      </div>
    </section>

    <section class="grid gap-4 md:grid-cols-2">
      <button type="button" class="card text-left hover:opacity-90 cursor-pointer" onclick={() => navigate('/recipients')}>
        <h2 class="font-semibold text-lg">{t(locale, 'recipientsTitle')} →</h2>
        <p class="text-sm mt-1" style="color: var(--ink-muted)">
          {locale === 'it'
            ? 'Crea buste componibili con lettere, video/foto cifrati e riferimenti esterni, scegliendo il livello crittografico per persona.'
            : 'Build composable envelopes with letters, encrypted media, and external references with per-recipient crypto tiers.'}
        </p>
      </button>
      <button type="button" class="card text-left hover:opacity-90 cursor-pointer" onclick={() => navigate('/heartbeats')}>
        <h2 class="font-semibold text-lg">{t(locale, 'heartbeatsTitle')} →</h2>
        <p class="text-sm mt-1" style="color: var(--ink-muted)">
          {locale === 'it'
            ? 'Collega Home Assistant, PC o scorciatoie iOS con token revocabili e tetto anti-zombie.'
            : 'Connect Home Assistant, PC scripts, or iOS Shortcuts with revocable tokens and anti-zombie caps.'}
        </p>
      </button>
    </section>
  {/if}
</div>

<dialog bind:this={unlockDialog} aria-labelledby="unlock-title">
  <h1 id="unlock-title" class="text-xl font-bold mb-2">{t(locale, 'emergencyUnlock')}</h1>
  <p class="text-sm mb-4" style="color: var(--ink-muted)">{t(locale, 'lockedBanner')}</p>
  <form class="space-y-4" onsubmit={submitEmergencyUnlock}>
    <div>
      <label for="rec-code" class="block font-medium mb-1">{t(locale, 'recoveryCode')}</label>
      <input id="rec-code" type="text" placeholder="XXXX-XXXX-XXXX" required bind:value={recoveryCode} />
    </div>
    {#if totpEnabled}
      <div>
        <label for="unlock-totp" class="block font-medium mb-1">{t(locale, 'totpCode')}</label>
        <input id="unlock-totp" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="\d{6}" maxlength="6" required bind:value={totpCode} />
      </div>
    {/if}
    <div class="flex justify-end gap-2">
      <button type="button" class="btn btn-secondary" autofocus onclick={() => unlockDialog?.close()}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-danger">{t(locale, 'unlockBtn')}</button>
    </div>
  </form>
</dialog>
