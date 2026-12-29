<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleCheck } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import LascitoLogo from '../components/LascitoLogo.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch } from '../lib/api';
  import { generateXWingIdentity, sealXWingSeedBackup } from '../lib/crypto';
  import { applyHtmlLang, SUPPORTED_LOCALES, t, tf, type Locale } from '../lib/i18n';

  let { token }: { token: string } = $props();

  let info = $state<{ valid: boolean; owner_name: string; recipient_name: string; locale: Locale } | null>(null);
  let activeLocale = $state<Locale>('en');
  let backupPass = $state('');
  let generatedSeed = $state('');
  let error = $state('');
  let busy = $state(false);
  let done = $state(false);

  onMount(async () => {
    try {
      info = await apiFetch(`/invite/${token}`);
      if (info) {
        activeLocale = info.locale;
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

  async function accept(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const id = generateXWingIdentity();
      const backup = backupPass ? await sealXWingSeedBackup(id.seedB64, backupPass) : undefined;
      await apiFetch(`/invite/${token}/accept`, {
        method: 'POST',
        body: JSON.stringify({
          public_key: id.publicKeyB64,
          encrypted_seed_backup: backup,
        }),
      });
      generatedSeed = id.seedB64;
      done = true;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<main class="auth-backdrop min-h-dvh flex items-center justify-center px-4 py-8 sm:py-14">
  <div class="w-full max-w-lg card p-5 sm:p-9 space-y-6">
    <div class="flex items-center justify-between gap-3">
      <div class="flex items-center gap-3 min-w-0">
        <div class="brand-mark w-10 h-10 rounded-2xl">
          <LascitoLogo size={22} />
        </div>
        <h1 class="text-xl sm:text-2xl font-bold truncate">{t(activeLocale, 'inviteTitle')}</h1>
      </div>
      <div class="w-32 shrink-0">
        <label for="invite-lang" class="visually-hidden">{t(activeLocale, 'language')}</label>
        <select
          id="invite-lang"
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
      <div class="space-y-4">
        <div class="flex items-center gap-2 font-semibold" style="color: var(--safe)">
          <CircleCheck size={20} strokeWidth={2} aria-hidden="true" />
          <span>{t(activeLocale, 'inviteDoneTitle')}</span>
        </div>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(activeLocale, 'inviteDoneDesc')}</p>
        <div class="card-muted space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(activeLocale, 'personalKeyLabel')}</span>
            <CopyButton text={generatedSeed} locale={activeLocale} />
          </div>
          <div class="font-mono text-xs break-all select-all">{generatedSeed}</div>
        </div>
      </div>
    {:else if !info}
      <p class="text-sm" style="color: var(--ink-muted)">{t(activeLocale, 'loading')}</p>
    {:else if !info.valid}
      <AlertBanner kind="error" message={t(activeLocale, 'inviteInvalid')} locale={activeLocale} />
    {:else}
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
        {tf(activeLocale, 'inviteBody', { recipient: info.recipient_name, owner: info.owner_name })}
      </p>
      <form class="space-y-5" onsubmit={accept}>
        <div>
          <label for="inv-pw" class="field-label">{t(activeLocale, 'inviteBackupLabel')}</label>
          <PasswordInput id="inv-pw" locale={activeLocale} ariaDescribedby="inv-hint" bind:value={backupPass} />
          <span id="inv-hint" class="field-hint">{t(activeLocale, 'inviteBackupHint')}</span>
        </div>
        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          {busy ? t(activeLocale, 'loading') : t(activeLocale, 'inviteCreateBtn')}
        </button>
      </form>
    {/if}
  </div>
</main>
