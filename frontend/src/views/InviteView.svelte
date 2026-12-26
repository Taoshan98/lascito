<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleCheck, Feather } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch } from '../lib/api';
  import { generateXWingIdentity, sealXWingSeedBackup } from '../lib/crypto';
  import { applyHtmlLang, t, type Locale } from '../lib/i18n';

  let { token }: { token: string } = $props();

  let info = $state<{ valid: boolean; owner_name: string; recipient_name: string; locale: Locale } | null>(null);
  let backupPass = $state('');
  let generatedSeed = $state('');
  let error = $state('');
  let busy = $state(false);
  let done = $state(false);

  onMount(async () => {
    try {
      info = await apiFetch(`/invite/${token}`);
      if (info) applyHtmlLang(info.locale);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  });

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

<main class="min-h-dvh flex items-center justify-center px-4 py-8 sm:py-14">
  <div class="w-full max-w-lg card p-5 sm:p-9 space-y-6">
    <div class="flex items-center gap-3">
      <div class="brand-mark w-11 h-11 rounded-2xl">
        <Feather size={20} strokeWidth={1.8} aria-hidden="true" />
      </div>
      <h1 class="text-2xl font-bold">{t(info?.locale ?? 'it', 'inviteTitle')}</h1>
    </div>

    {#if error}
      <AlertBanner kind="error" message={error} locale={info?.locale ?? 'it'} />
    {:else if done}
      {const loc = $derived(info?.locale ?? 'it')}
      <div class="space-y-4">
        <div class="flex items-center gap-2 font-semibold" style="color: var(--safe)">
          <CircleCheck size={20} strokeWidth={2} aria-hidden="true" />
          <span>{t(loc, 'inviteDoneTitle')}</span>
        </div>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(loc, 'inviteDoneDesc')}</p>
        <div class="card-muted space-y-2.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(loc, 'personalKeyLabel')}</span>
            <CopyButton text={generatedSeed} locale={loc} />
          </div>
          <div class="font-mono text-xs break-all select-all">{generatedSeed}</div>
        </div>
      </div>
    {:else if !info}
      <p class="text-sm" style="color: var(--ink-muted)">Loading…</p>
    {:else if !info.valid}
      <AlertBanner kind="error" message={t(info.locale, 'inviteInvalid')} locale={info.locale} />
    {:else}
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
        {info.locale === 'en'
          ? `Hello ${info.recipient_name}, ${info.owner_name} is preparing a private envelope for you. Create your personal key here so you can open it in the future.`
          : `Ciao ${info.recipient_name}, ${info.owner_name} sta preparando una busta privata per te. Crea qui la tua chiave personale per poterla aprire in futuro.`}
      </p>
      <form class="space-y-5" onsubmit={accept}>
        <div>
          <label for="inv-pw" class="field-label">{t(info.locale, 'inviteBackupLabel')}</label>
          <PasswordInput id="inv-pw" locale={info.locale} ariaDescribedby="inv-hint" bind:value={backupPass} />
          <span id="inv-hint" class="field-hint">{t(info.locale, 'inviteBackupHint')}</span>
        </div>
        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          {busy ? t(info.locale, 'loading') : t(info.locale, 'inviteCreateBtn')}
        </button>
      </form>
    {/if}
  </div>
</main>
