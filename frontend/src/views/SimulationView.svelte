<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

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

  async function load() {
    try {
      sim = await apiFetch<SimState>('/simulation');
    } catch (err) { error = String(err); }
  }

  onMount(load);

  async function start() {
    error = '';
    try {
      await apiFetch('/simulation/start', { method: 'POST', body: JSON.stringify({ send_emails: sendEmails }) });
      await load();
    } catch (err) { error = String(err); }
  }

  async function step() {
    error = '';
    try {
      await apiFetch('/simulation/step', { method: 'POST' });
      await load();
    } catch (err) { error = err instanceof Error ? err.message : String(err); }
  }

  async function reset() {
    error = '';
    await apiFetch('/simulation/reset', { method: 'POST' });
    await load();
  }
</script>

<div class="space-y-5">
  <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'simTitle')}</h1>

  <div class="card text-sm" style="border-color: var(--safe)">
    <strong style="color: var(--safe)">🛡️ Dry-Run:</strong> {t(locale, 'simWarn')}
    {#if sim}
      <div class="mt-1" style="color: var(--ink-muted)">Target esclusivo: <code>{sim.simulation_email}</code></div>
    {/if}
  </div>

  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}

  {#if sim}
    <div class="card space-y-4">
      {#if !sim.active}
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={sendEmails} />
          {t(locale, 'simSendEmail')}
        </label>
        <button type="button" class="btn btn-primary" onclick={start}>{t(locale, 'simStart')}</button>
      {:else}
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div>
            <span class="text-xs uppercase" style="color: var(--ink-muted)">Stato simulato</span>
            <p class="text-2xl font-bold" style="color: var(--warn)">{sim.run?.state}</p>
          </div>
          <div class="flex flex-wrap gap-2">
            {#if !sim.run?.completed_at}
              <button type="button" class="btn btn-primary" onclick={step}>{t(locale, 'simStep')}</button>
            {/if}
            <button type="button" class="btn btn-secondary" onclick={reset}>{t(locale, 'simReset')}</button>
          </div>
        </div>
      {/if}
    </div>

    {#if sim.messages.length > 0}
      <div class="space-y-3">
        {#each sim.messages as m}
          <div class="card space-y-2 text-sm">
            <div class="flex flex-wrap justify-between gap-2">
              <strong>{m.subject}</strong>
              <span class="text-xs" style="color: var(--ink-muted)">{m.stage} · {formatTimestamp(m.created_at, locale)}</span>
            </div>
            <p class="text-xs" style="color: var(--ink-muted)">To: <code>{m.target_email}</code></p>
            <p class="whitespace-pre-line">{m.body_preview}</p>
            <div class="flex flex-wrap gap-2 pt-1">
              {#if m.portal_url}
                <a href={m.portal_url} target="_blank" rel="noopener" class="btn btn-secondary">{t(locale, 'previewPortal')} ↗</a>
              {/if}
              {#if m.guardian_url}
                <a href={m.guardian_url} target="_blank" rel="noopener" class="btn btn-secondary">Guardian Page ↗</a>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</div>
