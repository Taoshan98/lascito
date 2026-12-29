<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ArrowRight,
    Check,
    ChevronRight,
    ExternalLink,
    Mail,
    Play,
    RefreshCw,
    ShieldCheck,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import ToggleSwitch from '../components/ToggleSwitch.svelte';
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
    { key: 'ARMED', label: t(locale, 'simStepArmed') },
    { key: 'REMINDER', label: t(locale, 'simStepReminder') },
    { key: 'GRACE', label: t(locale, 'simStepGrace') },
    { key: 'GUARDIAN', label: t(locale, 'simStepGuardian') },
    { key: 'DELIVER', label: t(locale, 'simStepDeliver') },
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
  let latestMessageStage = $derived(
    sim && sim.messages.length > 0 ? sim.messages[sim.messages.length - 1].stage : null,
  );
</script>

<div class="space-y-6">
  <div class="page-header">
    <div class="space-y-1">
      <h1 class="page-title">{t(locale, 'simTitle')}</h1>
      <p class="text-sm max-w-2xl" style="color: var(--ink-muted)">{t(locale, 'simSubtitle')}</p>
    </div>

    {#if sim}
      <div
        class="inline-flex items-center gap-2 rounded-full border px-3.5 py-1.5 text-xs font-medium max-w-full"
        style="border-color: var(--border); background-color: var(--card); color: var(--ink-muted)"
      >
        <ShieldCheck size={14} strokeWidth={1.9} style="color: var(--safe)" class="shrink-0" aria-hidden="true" />
        <span class="truncate">{sim.simulation_email}</span>
      </div>
    {/if}
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  {#if sim}
    <!-- Single Full-Width Simulation Stage Panel -->
    <section class="settings-panel">
      <div class="settings-row py-6">
        <ol class="sim-stepper" aria-label={t(locale, 'simTitle')}>
          {#each steps as s, idx}
            {const done = $derived(Boolean(sim.active) && (idx < currentIdx || Boolean(sim.run?.completed_at)))}
            {const current = $derived(Boolean(sim.active) && idx === currentIdx && !sim.run?.completed_at)}
            <li class={['sim-step', done && 'is-done', current && 'is-current']}>
              <span class="sim-step-node tabular-nums" aria-hidden="true">
                {#if done}
                  <Check size={14} strokeWidth={2.5} />
                {:else}
                  {idx + 1}
                {/if}
              </span>
              <span class="sim-step-label">{s.label}</span>
            </li>
          {/each}
        </ol>
      </div>

      <div
        class="settings-row flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        style="background-color: var(--surface-elevated)"
      >
        {#if !sim.active}
          <div class="space-y-1">
            <ToggleSwitch bind:checked={sendEmails} label={t(locale, 'simSendEmail')} />
            <p class="text-xs pl-14" style="color: var(--ink-muted)">{t(locale, 'simSafeNote')}</p>
          </div>
          <button type="button" class="btn btn-primary w-full sm:w-auto shrink-0" disabled={busy} onclick={start}>
            <Play size={16} strokeWidth={2} aria-hidden="true" />
            <span>{t(locale, 'simStart')}</span>
          </button>
        {:else}
          {const st = $derived(formatSwitchState(sim.run?.state ?? 'ARMED', locale))}
          <div class="space-y-0.5 min-w-0">
            <div class="inline-flex items-center gap-2 text-sm font-semibold">
              <span class="status-dot status-dot-{st.tone}" aria-hidden="true"></span>
              <span>{st.label}</span>
            </div>
            <p class="text-xs" style="color: var(--ink-muted)">{st.description}</p>
          </div>

          <div class="flex flex-col sm:flex-row gap-2.5 shrink-0">
            <button type="button" class="btn btn-secondary w-full sm:w-auto" disabled={busy} onclick={reset}>
              <RefreshCw size={15} strokeWidth={1.85} aria-hidden="true" />
              <span>{t(locale, 'simReset')}</span>
            </button>
            {#if !sim.run?.completed_at}
              <button type="button" class="btn btn-primary w-full sm:w-auto" disabled={busy} onclick={step}>
                <span>{t(locale, 'simStep')}</span>
                <ArrowRight size={16} strokeWidth={2} aria-hidden="true" />
              </button>
            {/if}
          </div>
        {/if}
      </div>
    </section>

    <!-- Full-Width Preview Inbox -->
    <section class="space-y-3">
      {#if !sim.active || sim.messages.length === 0}
        <div class="card empty-state py-14">
          <div
            class="inline-flex h-12 w-12 items-center justify-center rounded-2xl"
            style="background-color: var(--card-muted); color: var(--ink-muted)"
            aria-hidden="true"
          >
            <Mail size={22} strokeWidth={1.7} />
          </div>
          <p class="text-sm max-w-md leading-relaxed" style="color: var(--ink-muted)">
            {sim.active ? t(locale, 'simNoMessages') : t(locale, 'simEmptyHint')}
          </p>
        </div>
      {:else}
        <div class="space-y-2.5">
          {#each [...sim.messages].reverse() as m (m.id)}
            {const stageInfo = $derived(formatSwitchState(m.stage, locale))}
            {const isLatestStage = $derived(m.stage === latestMessageStage)}
            <details class="disclosure" open={isLatestStage}>
              <summary class="justify-between">
                <span class="flex items-center gap-2.5 min-w-0">
                  <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron shrink-0" aria-hidden="true" />
                  <span class="status-dot status-dot-{stageInfo.tone}" aria-hidden="true"></span>
                  <strong class="text-sm font-semibold truncate">{m.subject}</strong>
                  <span class="hidden sm:inline text-xs font-normal shrink-0" style="color: var(--ink-muted)">
                    · {stageInfo.label}
                  </span>
                </span>
                <span class="text-xs font-normal tabular-nums shrink-0 pl-2" style="color: var(--ink-muted)">
                  {formatTimestamp(m.created_at, locale)}
                </span>
              </summary>

              <div class="disclosure-body pt-4 space-y-3">
                <p class="text-xs flex flex-wrap items-center gap-x-2 gap-y-0.5" style="color: var(--ink-muted)">
                  <span class="break-all">{m.target_email}</span>
                  <span aria-hidden="true">·</span>
                  <span>{stageInfo.label}</span>
                </p>

                <div
                  class="rounded-xl p-4 text-sm leading-relaxed whitespace-pre-line border"
                  style="background-color: var(--card); border-color: var(--border); color: var(--ink)"
                >
                  {m.body_preview}
                </div>

                {#if m.portal_url || m.guardian_url}
                  <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2">
                    {#if m.portal_url}
                      <a href={m.portal_url} target="_blank" rel="noopener" class="btn btn-secondary btn-sm w-full sm:w-auto">
                        <span>{t(locale, 'simOpenPortal')}</span>
                        <ExternalLink size={14} strokeWidth={1.85} aria-hidden="true" />
                      </a>
                    {/if}
                    {#if m.guardian_url}
                      <a href={m.guardian_url} target="_blank" rel="noopener" class="btn btn-secondary btn-sm w-full sm:w-auto">
                        <span>{t(locale, 'simOpenGuardian')}</span>
                        <ExternalLink size={14} strokeWidth={1.85} aria-hidden="true" />
                      </a>
                    {/if}
                  </div>
                {/if}
              </div>
            </details>
          {/each}
        </div>
      {/if}
    </section>
  {/if}
</div>
