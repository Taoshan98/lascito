<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api';
  import { generateXWingIdentity, sealXWingSeedBackup } from '../lib/crypto';
  import { applyHtmlLang, type Locale } from '../lib/i18n';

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

<main class="max-w-lg mx-auto px-4 py-12">
  <div class="card space-y-5">
    <h1 class="text-2xl font-bold">🛡️ Post-Quantum X-Wing Invite</h1>
    {#if error}
      <div role="alert" class="text-sm" style="color: var(--danger)">{error}</div>
    {:else if done}
      <p class="text-sm font-medium" style="color: var(--safe)">
        {info?.locale === 'en'
          ? 'Your Post-Quantum keypair was created locally and your public key has been sent. Save the private seed below offline:'
          : 'La tua coppia di chiavi Post-Quantum è stata generata nel browser e la chiave pubblica inviata. Conserva offline questo seed privato:'}
      </p>
      <div class="p-3 rounded-lg font-mono text-xs break-all" style="background: var(--card-muted)">{generatedSeed}</div>
    {:else if !info}
      <p style="color: var(--ink-muted)">Loading…</p>
    {:else if !info.valid}
      <p style="color: var(--danger)">Invite expired or already used.</p>
    {:else}
      <p class="text-sm" style="color: var(--ink-muted)">
        {info.locale === 'en'
          ? `Hello ${info.recipient_name}, ${info.owner_name} invited you to set up a Post-Quantum Zero-Knowledge envelope (ML-KEM-768 + X25519).`
          : `Ciao ${info.recipient_name}, ${info.owner_name} ti ha invitato a configurare una busta Zero-Knowledge Post-Quantum (ML-KEM-768 + X25519).`}
      </p>
      <form class="space-y-4" onsubmit={accept}>
        <div>
          <label for="inv-pw" class="block font-medium mb-1">
            {info.locale === 'en' ? 'Optional backup passphrase for easy recovery' : 'Passphrase opzionale per backup cifrato del seed'}
          </label>
          <input id="inv-pw" type="password" bind:value={backupPass} />
        </div>
        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          {info.locale === 'en' ? 'Generate my X-Wing keypair' : 'Genera la mia chiave X-Wing'}
        </button>
      </form>
    {/if}
  </div>
</main>
