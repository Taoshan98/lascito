<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

  let { token, locale }: { token: string; locale: Locale } = $props();
  let valid = $state<boolean | null>(null);
  let done = $state(false);
  let error = $state('');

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
    try {
      await apiFetch(`/checkin/${token}`, { method: 'POST' });
      done = true;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }
</script>

<main class="max-w-md mx-auto px-4 py-14">
  <div class="card space-y-4 text-center">
    <h1 class="text-2xl font-bold">Lascito — Check-in</h1>
    {#if error}
      <p style="color: var(--danger)">{error}</p>
    {:else if done}
      <p class="font-semibold" style="color: var(--safe)">✓ {locale === 'it' ? 'Check-in confermato! Timer azzerato.' : 'Check-in confirmed! Timer reset.'}</p>
    {:else if valid === false}
      <p style="color: var(--danger)">{locale === 'it' ? 'Link scaduto o già utilizzato.' : 'Link expired or already used.'}</p>
    {:else if valid === true}
      <form onsubmit={confirm}>
        <button type="submit" class="btn btn-safe w-full">{t(locale, 'confirmCheckinBtn')}</button>
      </form>
    {/if}
  </div>
</main>
