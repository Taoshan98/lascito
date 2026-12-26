<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleCheck, Feather, Pause } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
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
  let busy = $state(false);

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
    busy = true;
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
    } finally {
      busy = false;
    }
  }
</script>

<main class="min-h-dvh flex items-center justify-center px-4 py-8 sm:py-14">
  <div class="w-full max-w-lg card p-5 sm:p-9 space-y-6 text-center">
    <div class="brand-mark mx-auto w-12 h-12 rounded-2xl">
      <Feather size={22} strokeWidth={1.8} aria-hidden="true" />
    </div>

    {#if error}
      <AlertBanner kind="error" message={error} locale={info?.locale ?? 'it'} />
    {:else if done}
      <div class="space-y-3 py-2">
        <div
          class="inline-flex h-14 w-14 items-center justify-center rounded-full mx-auto"
          style="background-color: var(--safe-soft); color: var(--safe)"
          aria-hidden="true"
        >
          <CircleCheck size={30} strokeWidth={2} />
        </div>
        <h1 class="text-xl sm:text-2xl font-bold" style="color: var(--safe)">{done}</h1>
      </div>
    {:else if !info}
      <p class="text-sm" style="color: var(--ink-muted)">Loading…</p>
    {:else}
      {#if info.simulation}
        <span class="pill pill-warn mx-auto">{t(info.locale, 'portalSimNotice')}</span>
      {/if}

      <div class="space-y-2">
        <h1 class="text-2xl font-bold">
          {info.locale === 'en' ? `Hello ${info.guardian_name}` : `Ciao ${info.guardian_name}`}
        </h1>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
          {info.locale === 'en'
            ? `${info.owner_name} has not checked in recently. If you know they are safe (traveling, busy, or recovering), you can pause delivery below.`
            : `${info.owner_name} non ha confermato di recente. Se sai che sta bene (viaggio, imprevisti o ricovero), puoi mettere in pausa la consegna qui sotto.`}
        </p>
      </div>

      <div class="flex flex-col gap-3">
        <button type="button" class="btn btn-safe w-full" disabled={!info.can_pause || busy} onclick={() => pause(15)}>
          <Pause size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(info.locale, 'guardianPause15')}</span>
        </button>
        <button type="button" class="btn btn-primary w-full" disabled={!info.can_pause || busy} onclick={() => pause(30)}>
          <Pause size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(info.locale, 'guardianPause30')}</span>
        </button>
      </div>

      <p class="text-xs tabular-nums" style="color: var(--ink-muted)">
        {t(info.locale, 'guardianPausesLeft')}: <strong>{info.pauses_remaining}</strong>
      </p>
    {/if}
  </div>
</main>
