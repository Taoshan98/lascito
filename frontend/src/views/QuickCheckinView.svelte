<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleCheck, Feather } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import { apiFetch } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

  let { token, locale }: { token: string; locale: Locale } = $props();
  let valid = $state<boolean | null>(null);
  let done = $state(false);
  let error = $state('');
  let busy = $state(false);

  onMount(async () => {
    try {
      const res = await apiFetch<{ valid: boolean }>(`/checkin/${token}`);
      valid = res.valid;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  });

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

<main class="min-h-dvh flex items-center justify-center px-4 py-8 sm:py-14">
  <div class="w-full max-w-md card p-5 sm:p-9 space-y-5 text-center">
    <div class="brand-mark mx-auto w-12 h-12 rounded-2xl">
      <Feather size={22} strokeWidth={1.8} aria-hidden="true" />
    </div>

    <h1 class="text-2xl font-bold">{t(locale, 'checkinTitle')}</h1>

    {#if error}
      <AlertBanner kind="error" message={error} {locale} />
    {:else if done}
      <div class="space-y-3 py-1">
        <div
          class="inline-flex h-14 w-14 items-center justify-center rounded-full mx-auto"
          style="background-color: var(--safe-soft); color: var(--safe)"
          aria-hidden="true"
        >
          <CircleCheck size={30} strokeWidth={2} />
        </div>
        <p class="font-semibold text-base" style="color: var(--safe)">{t(locale, 'checkinConfirmed')}</p>
      </div>
    {:else if valid === false}
      <AlertBanner kind="error" message={t(locale, 'checkinInvalid')} {locale} />
    {:else if valid === true}
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'checkinDesc')}</p>
      <form onsubmit={confirm}>
        <button type="submit" class="btn btn-safe w-full" disabled={busy}>
          <CircleCheck size={18} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'confirmCheckinBtn')}</span>
        </button>
      </form>
    {:else}
      <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'loading')}</p>
    {/if}
  </div>
</main>
