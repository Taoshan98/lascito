<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch } from '../lib/api';
  import { randomBytes, wrapDekWithPassphrase } from '../lib/crypto';
  import { t, type Locale } from '../lib/i18n';

  let { locale, navigate }: { locale: Locale; navigate: (p: string) => void } = $props();

  interface RecipientRow {
    id: string;
    name: string;
    email: string;
    locale: 'it' | 'en';
    security_tier: string;
    delivery_delay_days: number;
    status: string;
    item_count: number;
    has_xwing_pubkey: boolean;
    has_wrapped_dek: boolean;
  }

  let rows = $state<RecipientRow[]>([]);
  let error = $state('');
  let createDialog: HTMLDialogElement | undefined = $state();
  let splitDialog: HTMLDialogElement | undefined = $state();

  let newName = $state('');
  let newEmail = $state('');
  let newLocale = $state<Locale>('it');
  let newTier = $state('silent_link');
  let newDelay = $state(0);
  let newPin = $state('');
  let newPartBHint = $state('');
  let newPassphrase = $state('');
  let newPassHint = $state('');
  let busy = $state(false);

  let issuedSplitA = $state('');
  let issuedSplitB = $state('');

  async function load() {
    try {
      const res = await apiFetch<{ recipients: RecipientRow[] }>('/recipients');
      rows = res.recipients;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(load);

  async function handleCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      const id = crypto.randomUUID();
      let key_envelope: unknown = undefined;
      if (newTier === 'e2ee_passphrase') {
        const dek = randomBytes(32);
        key_envelope = await wrapDekWithPassphrase(newPassphrase, id, dek, newPassHint || undefined);
      }
      const res = await apiFetch<{ id: string; split_part_a?: string; split_part_b?: string }>('/recipients', {
        method: 'POST',
        body: JSON.stringify({
          id,
          name: newName,
          email: newEmail,
          locale: newLocale,
          security_tier: newTier,
          delivery_delay_days: Number(newDelay) || 0,
          soft_pin: newTier === 'silent_link' && newPin ? newPin : undefined,
          part_b_hint: newTier === 'split_channel' && newPartBHint ? newPartBHint : undefined,
          key_envelope,
        }),
      });
      createDialog?.close();
      newName = '';
      newEmail = '';
      newPin = '';
      newPartBHint = '';
      newPassphrase = '';
      newPassHint = '';
      await load();

      if (res.split_part_a && res.split_part_b) {
        issuedSplitA = res.split_part_a;
        issuedSplitB = res.split_part_b;
        splitDialog?.showModal();
      } else {
        navigate(`/recipients/${res.id}`);
      }
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  function tierLabel(tier: string): string {
    switch (tier) {
      case 'silent_link': return 'Tier 1 · Discreto';
      case 'split_channel': return 'Tier 2 · Doppio Canale';
      case 'e2ee_passphrase': return 'Tier 3a · E2EE Passphrase';
      case 'e2ee_invite_xwing': return 'Tier 3b · PQ X-Wing';
      default: return tier;
    }
  }
</script>

<div class="space-y-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'recipientsTitle')}</h1>
    <button type="button" class="btn btn-primary" onclick={() => createDialog?.showModal()}>
      + {t(locale, 'newRecipient')}
    </button>
  </div>

  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}

  {#if rows.length === 0}
    <div class="card text-center py-10 space-y-2">
      <p class="font-medium">{locale === 'it' ? 'Nessun destinatario ancora.' : 'No recipients yet.'}</p>
      <p class="text-sm" style="color: var(--ink-muted)">
        {locale === 'it'
          ? 'Aggiungi la prima persona per preparare la sua busta digitale.'
          : 'Add your first recipient to prepare their digital envelope.'}
      </p>
    </div>
  {:else}
    <div class="grid gap-4 md:grid-cols-2">
      {#each rows as r}
        <button type="button" class="card text-left hover:opacity-95 cursor-pointer space-y-2" onclick={() => navigate(`/recipients/${r.id}`)}>
          <div class="flex items-start justify-between gap-2">
            <div>
              <h2 class="font-bold text-lg">{r.name}</h2>
              <p class="text-sm" style="color: var(--ink-muted)">{r.email}</p>
            </div>
            <span class="rounded-full px-2.5 py-0.5 text-xs font-semibold border" style="border-color: var(--border)">
              {r.locale.toUpperCase()}
            </span>
          </div>
          <div class="flex flex-wrap gap-2 text-xs pt-1">
            <span class="rounded-md px-2 py-1 font-medium" style="background: var(--card-muted)">{tierLabel(r.security_tier)}</span>
            <span class="rounded-md px-2 py-1" style="background: var(--card-muted)">{r.item_count} {locale === 'it' ? 'elementi' : 'items'}</span>
            <span class="rounded-md px-2 py-1" style="background: var(--card-muted)">+{r.delivery_delay_days}g</span>
            <span class="rounded-md px-2 py-1 font-medium" style="color: {r.status === 'active' ? 'var(--safe)' : 'var(--warn)'}; background: var(--card-muted)">
              {r.status}
            </span>
          </div>
        </button>
      {/each}
    </div>
  {/if}
</div>

<dialog bind:this={createDialog} aria-labelledby="new-rec-title">
  <h1 id="new-rec-title" class="text-xl font-bold mb-4">{t(locale, 'newRecipient')}</h1>
  <form class="space-y-4" onsubmit={handleCreate}>
    <div class="grid gap-3 sm:grid-cols-2">
      <div>
        <label for="nr-name" class="block font-medium mb-1">{t(locale, 'recipientName')}</label>
        <input id="nr-name" type="text" required bind:value={newName} />
      </div>
      <div>
        <label for="nr-email" class="block font-medium mb-1">Email</label>
        <input id="nr-email" type="email" required bind:value={newEmail} />
      </div>
    </div>

    <div class="grid gap-3 sm:grid-cols-2">
      <div>
        <label for="nr-locale" class="block font-medium mb-1">{t(locale, 'language')}</label>
        <select id="nr-locale" bind:value={newLocale}>
          <option value="it">Italiano</option>
          <option value="en">English</option>
        </select>
      </div>
      <div>
        <label for="nr-delay" class="block font-medium mb-1">{t(locale, 'deliveryDelay')}</label>
        <input id="nr-delay" type="number" min="0" max="365" bind:value={newDelay} />
      </div>
    </div>

    <fieldset class="space-y-2">
      <legend class="font-medium mb-1">{t(locale, 'securityTier')}</legend>
      {#each [
        { val: 'silent_link', title: t(locale, 'tier1Name'), desc: t(locale, 'tier1Desc') },
        { val: 'split_channel', title: t(locale, 'tier2Name'), desc: t(locale, 'tier2Desc') },
        { val: 'e2ee_passphrase', title: t(locale, 'tier3aName'), desc: t(locale, 'tier3aDesc') },
        { val: 'e2ee_invite_xwing', title: t(locale, 'tier3bName'), desc: t(locale, 'tier3bDesc') },
      ] as opt}
        <label class="flex items-start gap-3 p-3 rounded-lg border cursor-pointer" style="border-color: {newTier === opt.val ? 'var(--accent)' : 'var(--border)'}">
          <input type="radio" name="tier" value={opt.val} bind:group={newTier} class="mt-1" />
          <span>
            <strong class="block text-sm">{opt.title}</strong>
            <span class="block text-xs" style="color: var(--ink-muted)">{opt.desc}</span>
          </span>
        </label>
      {/each}
    </fieldset>

    {#if newTier === 'silent_link'}
      <div>
        <label for="nr-pin" class="block font-medium mb-1">{t(locale, 'softPin')}</label>
        <input id="nr-pin" type="text" placeholder="es. 1995" bind:value={newPin} />
      </div>
    {:else if newTier === 'split_channel'}
      <div>
        <label for="nr-hint" class="block font-medium mb-1">{t(locale, 'partBHint')}</label>
        <input id="nr-hint" type="text" placeholder="es. Biglietto nel portafoglio / Telegram" bind:value={newPartBHint} />
      </div>
    {:else if newTier === 'e2ee_passphrase'}
      <div>
        <label for="nr-pass" class="block font-medium mb-1">{t(locale, 'passphrase')}</label>
        <input id="nr-pass" type="password" minlength="8" required bind:value={newPassphrase} />
      </div>
      <div>
        <label for="nr-phint" class="block font-medium mb-1">{t(locale, 'passphraseHint')}</label>
        <input id="nr-phint" type="text" bind:value={newPassHint} />
      </div>
    {/if}

    <div class="flex justify-end gap-2 pt-2">
      <button type="button" class="btn btn-secondary" onclick={() => createDialog?.close()}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>
        {busy ? t(locale, 'loading') : t(locale, 'save')}
      </button>
    </div>
  </form>
</dialog>

<dialog bind:this={splitDialog} aria-labelledby="split-title">
  <h1 id="split-title" class="text-xl font-bold mb-2">
    {locale === 'it' ? 'Salva subito la Metà B (non verrà mostrata di nuovo)' : 'Save Half B now (it will never be shown again)'}
  </h1>
  <p class="text-sm mb-3" style="color: var(--ink-muted)">
    {locale === 'it'
      ? 'Il server conserva cifrata solo la Metà A per inserirla nel #frammento del link email. Custodisci la Metà B sul secondo canale scelto.'
      : 'The server only stores Half A encrypted for the email link #fragment. Keep Half B on your chosen secondary channel.'}
  </p>
  <div class="space-y-3 text-xs font-mono">
    <div class="p-3 rounded-lg break-all" style="background: var(--card-muted)">
      <div class="font-sans font-semibold mb-1">Half A (email #fragment):</div>
      {issuedSplitA}
    </div>
    <div class="p-3 rounded-lg break-all border" style="background: var(--card-muted); border-color: var(--warn)">
      <div class="font-sans font-semibold mb-1" style="color: var(--warn)">Half B (second channel — COPY NOW):</div>
      {issuedSplitB}
    </div>
  </div>
  <div class="flex justify-end mt-4">
    <button type="button" class="btn btn-primary" onclick={() => { splitDialog?.close(); }}>{t(locale, 'close')}</button>
  </div>
</dialog>
