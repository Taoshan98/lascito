<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleCheck } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import LascitoLogo from '../components/LascitoLogo.svelte';
  import { apiFetch } from '../lib/api';
  import { applyHtmlLang, isSupportedLocale, SUPPORTED_LOCALES, t, type Locale } from '../lib/i18n';

  let { token, locale }: { token: string; locale: Locale } = $props();
  let activeLocale = $state<Locale>('en');
  let valid = $state<boolean | null>(null);
  let done = $state(false);
  let error = $state('');
  let busy = $state(false);

  $effect(() => {
    activeLocale = locale;
  });

  onMount(async () => {
    try {
      const res = await apiFetch<{ valid: boolean; locale?: string }>(`/checkin/${token}`);
      valid = res.valid;
      if (isSupportedLocale(res.locale)) {
        activeLocale = res.locale;
        applyHtmlLang(activeLocale);
      }
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  });

  function switchLocale(next: Locale) {
    activeLocale = next;
    applyHtmlLang(next);
  }

  async function confirm(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      await apiFetch(`/checkin/${token}`, { method: 'POST' });
      done = true;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<main class="auth-backdrop min-h-dvh flex items-center justify-center px-4 py-8 sm:py-14">
  <div class="w-full max-w-md card p-5 sm:p-9 space-y-5 text-center">
    <div class="flex items-center justify-between gap-2">
      <div class="brand-mark w-10 h-10 rounded-2xl">
        <LascitoLogo size={22} />
      </div>
      <div class="w-32">
        <label for="checkin-lang" class="visually-hidden">{t(activeLocale, 'language')}</label>
        <select
          id="checkin-lang"
          value={activeLocale}
          onchange={(e) => switchLocale((e.currentTarget as HTMLSelectElement).value as Locale)}
        >
          {#each SUPPORTED_LOCALES as item}
            <option value={item.code}>{item.nativeName}</option>
          {/each}
        </select>
      </div>
    </div>

    <h1 class="text-2xl font-bold">{t(activeLocale, 'checkinTitle')}</h1>

    {#if error}
      <AlertBanner kind="error" message={error} locale={activeLocale} />
    {:else if done}
      <div class="space-y-3 py-1">
        <div
          class="inline-flex h-14 w-14 items-center justify-center rounded-full mx-auto"
          style="background-color: var(--safe-soft); color: var(--safe)"
          aria-hidden="true"
        >
          <CircleCheck size={30} strokeWidth={2} />
        </div>
        <p class="font-semibold text-base" style="color: var(--safe)">{t(activeLocale, 'checkinConfirmed')}</p>
      </div>
    {:else if valid === false}
      <AlertBanner kind="error" message={t(activeLocale, 'checkinInvalid')} locale={activeLocale} />
    {:else if valid === true}
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(activeLocale, 'checkinDesc')}</p>
      <form onsubmit={confirm}>
        <button type="submit" class="btn btn-safe w-full" disabled={busy}>
          <CircleCheck size={18} strokeWidth={2} aria-hidden="true" />
          <span>{t(activeLocale, 'confirmCheckinBtn')}</span>
        </button>
      </form>
    {:else}
      <p class="text-sm" style="color: var(--ink-muted)">{t(activeLocale, 'loading')}</p>
    {/if}
  </div>
</main>
