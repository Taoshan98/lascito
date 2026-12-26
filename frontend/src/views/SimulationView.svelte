<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowRight,
    CircleCheck,
    ExternalLink,
    Mail,
    Play,
    RefreshCw,
    ShieldCheck,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';
  import { formatSwitchState } from '../lib/labels';

  let { locale }: { locale: Locale } = $props();

  interface SimMessage {
    id: number;
    stage: string;
    target_email: string;
    subject: string;
    body_preview: string;
    portal_url: string | null;
    guardian_url: string | null;
    created_at: number;
  }
  interface SimState {
    active: boolean;
    simulation_email: string;
    run?: { id: string; state: string; send_emails: boolean; completed_at: number | null };
    messages: SimMessage[];
  }

  let sim = $state<SimState | null>(null);
  let sendEmails = $state(false);
  let error = $state('');
  let busy = $state(false);

  async function load() {
    try {
      sim = await apiFetch<SimState>('/simulation');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(load);

  async function start() {
    error = '';
    busy = true;
    try {
      await apiFetch('/simulation/start', { method: 'POST', body: JSON.stringify({ send_emails: sendEmails }) });
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function step() {
    error = '';
    busy = true;
    try {
      await apiFetch('/simulation/step', { method: 'POST' });
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function reset() {
    error = '';
    busy = true;
    try {
      await apiFetch('/simulation/reset', { method: 'POST' });
      await load();
    } finally {
      busy = false;
    }
  }

  let steps = $derived([
    { key: 'ARMED', label: locale === 'it' ? 'Attivo' : 'Active' },
    { key: 'REMINDER', label: locale === 'it' ? 'Promemoria' : 'Reminders' },
    { key: 'GRACE', label: locale === 'it' ? 'Attesa' : 'Grace' },
    { key: 'GUARDIAN', label: locale === 'it' ? 'Contatti fidati' : 'Trusted contacts' },
    { key: 'DELIVER', label: locale === 'it' ? 'Consegna' : 'Delivery' },
  ]);

  function stageIndex(state: string | undefined): number {
    if (!state) return -1;
    if (state === 'ARMED' || state === 'DRAFT') return 0;
    if (state.startsWith('REMINDER')) return 1;
    if (state === 'GRACE') return 2;
    if (state === 'GUARDIAN_PINGED' || state === 'PAUSED_BY_GUARDIAN') return 3;
    if (state === 'DELIVERING' || state === 'DELIVERED_LOCKED') return 4;
    return 0;
  }

  let currentIdx = $derived(stageIndex(sim?.run?.state));
</script>

<div class="space-y-6">
  <div class="page-header">
    <div class="space-y-1">
      <h1 class="page-title">{t(locale, 'simTitle')}</h1>
      <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'simSubtitle')}</p>
    </div>
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  {#if sim}
    <div class="grid gap-6 xl:grid-cols-[24rem_minmax(0,1fr)] items-start">
      <div class="space-y-4 xl:sticky xl:top-8 min-w-0">
        <div
          class="card p-4 sm:p-5 space-y-3"
          style="background-color: var(--safe-soft); border-color: color-mix(in oklab, var(--safe) 28%, transparent)"
        >
          <div class="flex items-start gap-3">
            <ShieldCheck size={20} strokeWidth={1.9} class="mt-0.5 shrink-0" style="color: var(--safe)" aria-hidden="true" />
            <p class="text-sm font-medium" style="color: var(--safe)">{t(locale, 'simSafeNote')}</p>
          </div>
          <span class="pill pill-neutral max-w-full">
            <Mail size={12} strokeWidth={2} class="shrink-0" aria-hidden="true" />
            <span class="truncate">{sim.simulation_email}</span>
          </span>
        </div>

        <div class="card space-y-5">
          {#if !sim.active}
            <label class="flex items-center gap-3 text-sm font-medium cursor-pointer">
              <input type="checkbox" bind:checked={sendEmails} />
              <span>{t(locale, 'simSendEmail')}</span>
            </label>
            <button type="button" class="btn btn-primary w-full" disabled={busy} onclick={start}>
              <Play size={17} strokeWidth={2} aria-hidden="true" />
              <span>{t(locale, 'simStart')}</span>
            </button>
          {:else}
            {const st = $derived(formatSwitchState(sim.run?.state ?? 'ARMED', locale))}
            <div class="flex items-center justify-between gap-2">
              <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'switchStatus')}</span>
              <span class="pill pill-{st.tone}">{st.label}</span>
            </div>

            <!-- Visual Stepper (grid on mobile, vertical timeline on xl) -->
            <ol class="grid grid-cols-2 sm:grid-cols-5 xl:grid-cols-1 gap-2">
              {#each steps as s, idx}
                {const done = $derived(idx < currentIdx || Boolean(sim.run?.completed_at))}
                {const current = $derived(idx === currentIdx && !sim.run?.completed_at)}
                <li
                  class="flex items-center gap-2 rounded-xl border px-3 py-2.5 text-xs font-semibold"
                  style="
                    border-color: {current ? 'var(--accent)' : done ? 'color-mix(in oklab, var(--safe) 35%, transparent)' : 'var(--border)'};
                    background-color: {current ? 'var(--accent-soft)' : done ? 'var(--safe-soft)' : 'var(--surface-elevated)'};
                    color: {current ? 'var(--accent)' : done ? 'var(--safe)' : 'var(--ink-muted)'};
                  "
                >
                  {#if done}
                    <CircleCheck size={14} strokeWidth={2.2} class="shrink-0" aria-hidden="true" />
                  {:else}
                    <span class="tabular-nums shrink-0">{idx + 1}.</span>
                  {/if}
                  <span class="truncate">{s.label}</span>
                </li>
              {/each}
            </ol>

            <div class="flex flex-col gap-2.5 pt-2 border-t" style="border-color: var(--border)">
              {#if !sim.run?.completed_at}
                <button type="button" class="btn btn-primary w-full" disabled={busy} onclick={step}>
                  <span>{t(locale, 'simStep')}</span>
                  <ArrowRight size={17} strokeWidth={2} aria-hidden="true" />
                </button>
              {/if}
              <button type="button" class="btn btn-secondary w-full" disabled={busy} onclick={reset}>
                <RefreshCw size={15} strokeWidth={1.9} aria-hidden="true" />
                <span>{t(locale, 'simReset')}</span>
              </button>
            </div>
          {/if}
        </div>
      </div>

      <div class="space-y-3 min-w-0">
        {#if !sim.active || sim.messages.length === 0}
          <div class="card empty-state py-14">
            <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'simNoMessages')}</p>
          </div>
        {:else}
          {#each sim.messages as m}
            {const stageInfo = $derived(formatSwitchState(m.stage, locale))}
            <article class="card space-y-3">
              <div class="flex flex-wrap items-start justify-between gap-2">
                <div class="space-y-1 min-w-0">
                  <h2 class="font-bold text-base">{m.subject}</h2>
                  <p class="text-xs break-all" style="color: var(--ink-muted)">{m.target_email}</p>
                </div>
                <div class="flex flex-wrap items-center gap-2 shrink-0">
                  <span class="pill pill-{stageInfo.tone}">{stageInfo.label}</span>
                  <span class="text-xs tabular-nums" style="color: var(--ink-muted)">{formatTimestamp(m.created_at, locale)}</span>
                </div>
              </div>

              <p class="whitespace-pre-line text-sm leading-relaxed" style="color: var(--ink)">{m.body_preview}</p>

              {#if m.portal_url || m.guardian_url}
                <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2 pt-2">
                  {#if m.portal_url}
                    <a href={m.portal_url} target="_blank" rel="noopener" class="btn btn-secondary btn-sm w-full sm:w-auto">
                      <span>{t(locale, 'simOpenPortal')}</span>
                      <ExternalLink size={14} strokeWidth={1.9} aria-hidden="true" />
                    </a>
                  {/if}
                  {#if m.guardian_url}
                    <a href={m.guardian_url} target="_blank" rel="noopener" class="btn btn-secondary btn-sm w-full sm:w-auto">
                      <span>{t(locale, 'simOpenGuardian')}</span>
                      <ExternalLink size={14} strokeWidth={1.9} aria-hidden="true" />
                    </a>
                  {/if}
                </div>
              {/if}
            </article>
          {/each}
        {/if}
      </div>
    </div>
  {/if}
</div>
