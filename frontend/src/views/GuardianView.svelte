<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api';
  import { applyHtmlLang, t, type Locale } from '../lib/i18n';

  let { token }: { token: string } = $props();

  interface GuardianInfo {
    simulation: boolean;
    owner_name: string;
    guardian_name: string;
    locale: Locale;
    switch_state: string;
    can_pause: boolean;
    pauses_remaining: number;
  }

  let info = $state<GuardianInfo | null>(null);
  let done = $state('');
  let error = $state('');

  onMount(async () => {
    try {
      info = await apiFetch<GuardianInfo>(`/guardian/${token}`);
      applyHtmlLang(info.locale);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  });

  async function pause(days: 15 | 30) {
    error = '';
    try {
      await apiFetch(`/guardian/${token}/pause`, {
        method: 'POST',
        body: JSON.stringify({ days }),
      });
      done = info?.locale === 'en'
        ? `Delivery paused for ${days} days. Thank you!`
        : `Consegna messa in pausa per ${days} giorni. Grazie!`;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }
</script>

<main class="max-w-lg mx-auto px-4 py-14">
  <div class="card space-y-5 text-center">
    {#if error}
      <div role="alert" style="color: var(--danger)">{error}</div>
    {:else if done}
      <h1 class="text-2xl font-bold" style="color: var(--safe)">✓ {done}</h1>
    {:else if !info}
      <p style="color: var(--ink-muted)">Loading…</p>
    {:else}
      {#if info.simulation}
        <p class="text-xs font-semibold" style="color: var(--warn)">SIMULATION MODE</p>
      {/if}
      <h1 class="text-2xl font-bold">
        {info.locale === 'en' ? `Hello ${info.guardian_name}` : `Ciao ${info.guardian_name}`}
      </h1>
      <p class="text-sm" style="color: var(--ink-muted)">
        {info.locale === 'en'
          ? `${info.owner_name} has not checked in recently. If you know they are safe (traveling, hospital, busy), pause delivery below:`
          : `${info.owner_name} non ha effettuato un check-in recente. Se sai che sta bene (viaggio, imprevisti, ospedale), puoi mettere in pausa la consegna:`}
      </p>
      <div class="flex flex-col gap-3">
        <button type="button" class="btn btn-safe w-full" disabled={!info.can_pause} onclick={() => pause(15)}>
          {t(info.locale, 'guardianPause15')}
        </button>
        <button type="button" class="btn btn-primary w-full" disabled={!info.can_pause} onclick={() => pause(30)}>
          {t(info.locale, 'guardianPause30')}
        </button>
      </div>
      <p class="text-xs" style="color: var(--ink-muted)">
        {info.locale === 'en' ? `Pauses remaining: ${info.pauses_remaining}` : `Pause residue disponibili: ${info.pauses_remaining}`}
      </p>
    {/if}
  </div>
</main>
