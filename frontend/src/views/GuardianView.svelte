<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleCheck, Pause } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import LascitoLogo from '../components/LascitoLogo.svelte';
  import { apiFetch } from '../lib/api';
  import { applyHtmlLang, SUPPORTED_LOCALES, t, tf, type Locale } from '../lib/i18n';

  let { token }: { token: string } = $props();

  interface GuardianInfo {
    mode?: 'confirm' | 'pause';
    simulation: boolean;
    owner_name: string;
    guardian_name: string;
    locale: Locale;
    switch_state?: string;
    already_confirmed?: boolean;
    can_pause: boolean;
    pauses_remaining: number;
  }

  let info = $state<GuardianInfo | null>(null);
  let activeLocale = $state<Locale>('en');
  let done = $state('');
  let error = $state('');
  let busy = $state(false);

  onMount(async () => {
    try {
      info = await apiFetch<GuardianInfo>(`/guardian/${token}`);
      activeLocale = info.locale;
      applyHtmlLang(activeLocale);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  });

  function switchLocale(next: Locale) {
    activeLocale = next;
    applyHtmlLang(next);
  }

  async function pause(days: 15 | 30) {
    error = '';
    busy = true;
    try {
      await apiFetch(`/guardian/${token}/pause`, {
        method: 'POST',
        body: JSON.stringify({ days }),
      });
      done = tf(activeLocale, 'guardianPausedDone', { days });
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function confirmContact() {
    error = '';
    busy = true;
    try {
      await apiFetch(`/guardian/${token}/confirm`, { method: 'POST' });
      done = t(activeLocale, 'guardianConfirmedDone');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<main class="auth-backdrop min-h-dvh flex items-center justify-center px-4 py-8 sm:py-14">
  <div class="w-full max-w-lg card p-5 sm:p-9 space-y-6 text-center">
    <div class="flex items-center justify-between gap-2">
      <div class="brand-mark w-10 h-10 rounded-2xl">
        <LascitoLogo size={22} />
      </div>
      <div class="w-32">
        <label for="guardian-lang" class="visually-hidden">{t(activeLocale, 'language')}</label>
        <select
          id="guardian-lang"
          value={activeLocale}
          onchange={(e) => switchLocale((e.currentTarget as HTMLSelectElement).value as Locale)}
        >
          {#each SUPPORTED_LOCALES as item}
            <option value={item.code}>{item.nativeName}</option>
          {/each}
        </select>
      </div>
    </div>

    {#if error}
      <AlertBanner kind="error" message={error} locale={activeLocale} />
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
      <p class="text-sm" style="color: var(--ink-muted)">{t(activeLocale, 'loading')}</p>
    {:else if info.mode === 'confirm'}
      <div class="space-y-2">
        <h1 class="text-2xl font-bold">{t(activeLocale, 'guardianConfirmTitle')}</h1>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
          {tf(activeLocale, 'guardianConfirmBody', { owner: info.owner_name })}
        </p>
      </div>

      {#if info.already_confirmed}
        <div class="card-muted flex items-center justify-center gap-2 text-sm font-medium" style="color: var(--safe)">
          <CircleCheck size={18} strokeWidth={2.2} aria-hidden="true" />
          <span>{t(activeLocale, 'guardianAlreadyConfirmed')}</span>
        </div>
      {:else}
        <button type="button" class="btn btn-safe w-full" disabled={busy} onclick={confirmContact}>
          <CircleCheck size={18} strokeWidth={2} aria-hidden="true" />
          <span>{t(activeLocale, 'guardianConfirmBtn')}</span>
        </button>
      {/if}
    {:else}
      {#if info.simulation}
        <span class="pill pill-warn mx-auto">{t(activeLocale, 'portalSimNotice')}</span>
      {/if}

      <div class="space-y-2">
        <h1 class="text-2xl font-bold">
          {tf(activeLocale, 'guardianGreeting', { name: info.guardian_name })}
        </h1>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
          {tf(activeLocale, 'guardianBody', { owner: info.owner_name })}
        </p>
      </div>

      <div class="flex flex-col gap-3">
        <button type="button" class="btn btn-safe w-full" disabled={!info.can_pause || busy} onclick={() => pause(15)}>
          <Pause size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(activeLocale, 'guardianPause15')}</span>
        </button>
        <button type="button" class="btn btn-primary w-full" disabled={!info.can_pause || busy} onclick={() => pause(30)}>
          <Pause size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(activeLocale, 'guardianPause30')}</span>
        </button>
      </div>

      <p class="text-xs tabular-nums" style="color: var(--ink-muted)">
        {t(activeLocale, 'guardianPausesLeft')}: <strong>{info.pauses_remaining}</strong>
      </p>
    {/if}
  </div>
</main>
