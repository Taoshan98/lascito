<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, formatBytes } from '../lib/api';
  import {
    decryptItemField,
    encryptItemField,
    encryptLsct,
    randomBytes,
    unwrapDekWithPassphrase,
    wrapDekWithXWing,
    type E2eePassphraseEnvelope,
    type E2eeXWingEnvelope,
  } from '../lib/crypto';
  import { renderSafeMarkdown } from '../lib/sanitize';
  import { t, type Locale } from '../lib/i18n';

  let {
    locale,
    recipientId,
    navigate,
  }: { locale: Locale; recipientId: string; navigate: (p: string) => void } = $props();

  interface Item {
    id: string;
    item_type: 'letter' | 'managed_media' | 'external_ref';
    sort_order: number;
    title: string | unknown;
    payload: Record<string, unknown> | string;
    content_type?: string | null;
    plaintext_size?: number | null;
    is_client_encrypted: boolean;
  }

  interface RecipientDetail {
    id: string;
    name: string;
    email: string;
    locale: Locale;
    security_tier: string;
    delivery_mode: string;
    delivery_delay_days: number;
    status: string;
    key_envelope: Record<string, unknown>;
  }

  let rec = $state<RecipientDetail | null>(null);
  let items = $state<Item[]>([]);
  let error = $state('');
  let feedback = $state('');
  let busy = $state(false);

  // Transient client-side unlocking material (never persisted on server!)
  let e2eePassphrase = $state('');
  let unlockedDek = $state<Uint8Array | null>(null);
  let splitPartB = $state('');

  // Invite link state (Tier 3b Post-Quantum X-Wing)
  let inviteUrl = $state('');

  // Composable item editor dialogs
  let letterDialog: HTMLDialogElement | undefined = $state();
  let refDialog: HTMLDialogElement | undefined = $state();
  let letterTitle = $state('');
  let letterMarkdown = $state('');
  let letterPreviewEl: HTMLElement | undefined = $state();
  let refTitle = $state('');
  let refUrl = $state('');
  let refNotes = $state('');
  let refSecret = $state('');
  let refIncludeEmail = $state(false);

  $effect(() => {
    if (letterPreviewEl) {
      void renderSafeMarkdown(letterPreviewEl, letterMarkdown);
    }
  });

  async function load() {
    try {
      const res = await apiFetch<{ recipient: RecipientDetail; items: Item[] }>(`/recipients/${recipientId}`);
      rec = res.recipient;
      items = res.items;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(load);

  async function unlockE2eeForEditing(e: SubmitEvent) {
    e.preventDefault();
    if (!rec) return;
    error = '';
    try {
      const env = rec.key_envelope as unknown as E2eePassphraseEnvelope;
      unlockedDek = await unwrapDekWithPassphrase(e2eePassphrase, rec.id, env);
      feedback = locale === 'it' ? 'Chiave E2EE sbloccata in memoria.' : 'E2EE key unlocked in browser memory.';
    } catch (err) {
      error = locale === 'it' ? 'Passphrase non valida.' : 'Invalid passphrase.';
    }
  }

  async function sealXWingEnvelope() {
    if (!rec) return;
    const env = rec.key_envelope as unknown as E2eeXWingEnvelope;
    if (!env.public_key) {
      error = locale === 'it' ? 'In attesa che il destinatario accetti l’invito X-Wing.' : 'Waiting for recipient to accept X-Wing invite.';
      return;
    }
    busy = true;
    error = '';
    try {
      const dek = randomBytes(32);
      const sealed = wrapDekWithXWing(env.public_key, rec.id, dek, env.encrypted_seed_backup);
      await apiFetch(`/recipients/${rec.id}`, {
        method: 'PUT',
        body: JSON.stringify({ key_envelope: sealed }),
      });
      unlockedDek = dek;
      feedback = locale === 'it' ? 'Busta Post-Quantum X-Wing sigillata! Puoi ora aggiungere contenuti cifrati.' : 'Post-Quantum X-Wing envelope sealed! You can now add encrypted items.';
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function createInviteLink() {
    if (!rec) return;
    error = '';
    try {
      const res = await apiFetch<{ invite_url: string }>(`/recipients/${rec.id}/invite`, { method: 'POST' });
      inviteUrl = res.invite_url;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function saveLetter(e: SubmitEvent) {
    e.preventDefault();
    if (!rec) return;
    busy = true;
    error = '';
    try {
      const itemId = crypto.randomUUID();
      const payloadObj = { markdown: letterMarkdown };
      const isE2ee = rec.security_tier === 'e2ee_passphrase' || rec.security_tier === 'e2ee_invite_xwing';
      let title: string = letterTitle;
      let payload: unknown = payloadObj;

      if (isE2ee) {
        if (!unlockedDek) throw new Error(locale === 'it' ? 'Sblocca prima la chiave E2EE.' : 'Unlock the E2EE key first.');
        title = encryptItemField(unlockedDek, rec.id, `${itemId}:title`, letterTitle);
        payload = encryptItemField(unlockedDek, rec.id, itemId, JSON.stringify(payloadObj));
      }

      await apiFetch(`/recipients/${rec.id}/items`, {
        method: 'POST',
        body: JSON.stringify({
          id: itemId,
          item_type: 'letter',
          title,
          payload,
          include_in_email: rec.security_tier === 'silent_link' ? refIncludeEmail : false,
          split_part_b: rec.security_tier === 'split_channel' ? splitPartB : undefined,
        }),
      });
      letterDialog?.close();
      letterTitle = '';
      letterMarkdown = '';
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function saveExternalRef(e: SubmitEvent) {
    e.preventDefault();
    if (!rec) return;
    busy = true;
    error = '';
    try {
      const itemId = crypto.randomUUID();
      const payloadObj = { url: refUrl, notes: refNotes, secret: refSecret };
      const isE2ee = rec.security_tier === 'e2ee_passphrase' || rec.security_tier === 'e2ee_invite_xwing';
      let title: string = refTitle;
      let payload: unknown = payloadObj;

      if (isE2ee) {
        if (!unlockedDek) throw new Error(locale === 'it' ? 'Sblocca prima la chiave E2EE.' : 'Unlock the E2EE key first.');
        title = encryptItemField(unlockedDek, rec.id, `${itemId}:title`, refTitle);
        payload = encryptItemField(unlockedDek, rec.id, itemId, JSON.stringify(payloadObj));
      }

      await apiFetch(`/recipients/${rec.id}/items`, {
        method: 'POST',
        body: JSON.stringify({
          id: itemId,
          item_type: 'external_ref',
          title,
          payload,
          include_in_email: rec.security_tier === 'silent_link' ? refIncludeEmail : false,
          split_part_b: rec.security_tier === 'split_channel' ? splitPartB : undefined,
        }),
      });
      refDialog?.close();
      refTitle = '';
      refUrl = '';
      refNotes = '';
      refSecret = '';
      refIncludeEmail = false;
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function handleFileUpload(e: Event) {
    const input = e.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file || !rec) return;
    busy = true;
    error = '';
    try {
      const itemId = crypto.randomUUID();
      const isE2ee = rec.security_tier === 'e2ee_passphrase' || rec.security_tier === 'e2ee_invite_xwing';
      const fd = new FormData();
      fd.append('item_id', itemId);
      fd.append('original_name', file.name);
      fd.append('content_type', file.type || 'application/octet-stream');

      if (isE2ee) {
        if (!unlockedDek) throw new Error(locale === 'it' ? 'Sblocca prima la chiave E2EE.' : 'Unlock the E2EE key first.');
        const pt = new Uint8Array(await file.arrayBuffer());
        const encrypted = encryptLsct(unlockedDek, rec.id, itemId, pt);
        fd.append('client_encrypted', 'true');
        fd.append('title', encryptItemField(unlockedDek, rec.id, `${itemId}:title`, file.name));
        fd.append('file', new Blob([encrypted.buffer as ArrayBuffer]), file.name);
      } else {
        fd.append('title', file.name);
        if (rec.security_tier === 'split_channel') {
          fd.append('split_part_b', splitPartB);
        }
        fd.append('file', file);
      }

      await apiFetch(`/recipients/${rec.id}/media`, { method: 'POST', body: fd });
      feedback = locale === 'it' ? 'File cifrato e salvato.' : 'File encrypted and stored.';
      input.value = '';
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function removeItem(itemId: string) {
    if (!rec) return;
    await apiFetch(`/recipients/${rec.id}/items/${itemId}`, { method: 'DELETE' });
    await load();
  }

  async function moveItem(index: number, delta: number) {
    if (!rec) return;
    const target = index + delta;
    if (target < 0 || target >= items.length) return;
    const copy = [...items];
    [copy[index], copy[target]] = [copy[target], copy[index]];
    items = copy;
    await apiFetch(`/recipients/${rec.id}/items/reorder`, {
      method: 'POST',
      body: JSON.stringify({ item_ids: items.map((i) => i.id) }),
    });
  }

  async function openPreview() {
    if (!rec) return;
    const res = await apiFetch<{ token: string }>(`/recipients/${rec.id}/preview-token`, { method: 'POST' });
    window.open(`/p/${res.token}`, '_blank', 'noopener');
  }

  async function deleteRecipient() {
    if (!rec || !confirm(locale === 'it' ? `Eliminare ${rec.name} e tutti i suoi file cifrati?` : `Delete ${rec.name} and all encrypted files?`)) return;
    await apiFetch(`/recipients/${rec.id}`, { method: 'DELETE' });
    navigate('/recipients');
  }

  function displayItemTitle(item: Item): string {
    if (!item.is_client_encrypted) return String(item.title);
    if (unlockedDek && rec && typeof item.title === 'string') {
      try {
        return decryptItemField(unlockedDek, rec.id, `${item.id}:title`, item.title);
      } catch {
        return '🔒 (Encrypted)';
      }
    }
    return '🔒 (Zero-Knowledge E2EE)';
  }
</script>

<div class="space-y-5">
  <button type="button" class="btn btn-secondary" onclick={() => navigate('/recipients')}>
    ← {t(locale, 'navRecipients')}
  </button>

  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}
  {#if feedback}
    <div role="status" class="card text-sm" style="border-color: var(--safe); color: var(--safe)">{feedback}</div>
  {/if}

  {#if !rec}
    <p style="color: var(--ink-muted)">{t(locale, 'loading')}</p>
  {:else}
    <div class="card flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-2xl font-bold">{rec.name}</h1>
        <p class="text-sm" style="color: var(--ink-muted)">{rec.email} · <strong>{rec.security_tier}</strong> · +{rec.delivery_delay_days}g</p>
      </div>
      <div class="flex flex-wrap gap-2">
        <button type="button" class="btn btn-secondary" onclick={openPreview}>👁 {t(locale, 'previewPortal')}</button>
        <button type="button" class="btn btn-danger" onclick={deleteRecipient}>{t(locale, 'delete')}</button>
      </div>
    </div>

    {#if rec.security_tier === 'split_channel'}
      <div class="card space-y-2">
        <label for="t2-b" class="block font-medium text-sm">
          {locale === 'it'
            ? 'Inserisci temporaneamente la Metà B per aggiungere o cifrare nuovi elementi (non viene mai salvata sul server):'
            : 'Temporarily enter Half B to add/encrypt new items (never stored on server):'}
        </label>
        <input id="t2-b" type="password" bind:value={splitPartB} placeholder="Half B base64url…" />
      </div>
    {/if}

    {#if rec.security_tier === 'e2ee_passphrase' && !unlockedDek}
      <form class="card space-y-3" onsubmit={unlockE2eeForEditing}>
        <p class="text-sm font-medium">🔒 {locale === 'it' ? 'Sblocca in locale nel browser per aggiungere elementi E2EE:' : 'Unlock locally in browser to add E2EE items:'}</p>
        <div class="flex flex-wrap gap-2">
          <input type="password" class="flex-1 min-w-48" aria-label={t(locale, 'passphrase')} placeholder={t(locale, 'passphrase')} bind:value={e2eePassphrase} required />
          <button type="submit" class="btn btn-primary">{locale === 'it' ? 'Sblocca in memoria' : 'Unlock in memory'}</button>
        </div>
      </form>
    {/if}

    {#if rec.security_tier === 'e2ee_invite_xwing'}
      <div class="card space-y-3">
        <h2 class="font-semibold">🛡️ Post-Quantum Hybrid X-Wing (ML-KEM-768 + X25519)</h2>
        {#if !rec.key_envelope.public_key}
          <p class="text-sm" style="color: var(--ink-muted)">
            {locale === 'it'
              ? 'Genera un link d’invito monouso e invialo al destinatario: il suo browser genererà una coppia di chiavi ibride Post-Quantum.'
              : 'Generate a one-time invite link so the recipient browser generates a Post-Quantum hybrid keypair.'}
          </p>
          <button type="button" class="btn btn-primary" onclick={createInviteLink}>{t(locale, 'createInvite')}</button>
          {#if inviteUrl}
            <div class="p-3 rounded-lg font-mono text-xs break-all" style="background: var(--card-muted)">{inviteUrl}</div>
          {/if}
        {:else if !rec.key_envelope.wrapped_dek}
          <p class="text-sm" style="color: var(--safe)">
            {locale === 'it' ? '✓ Chiave pubblica X-Wing ricevuta! Sigilla la busta per iniziare a caricare contenuti.' : '✓ X-Wing public key received! Seal the envelope to start adding encrypted items.'}
          </p>
          <button type="button" class="btn btn-primary" disabled={busy} onclick={sealXWingEnvelope}>
            {locale === 'it' ? 'Sigilla busta Post-Quantum' : 'Seal Post-Quantum envelope'}
          </button>
        {:else}
          <p class="text-sm" style="color: var(--safe)">✓ {locale === 'it' ? 'Busta X-Wing sigillata (Zero-Knowledge attivo).' : 'X-Wing envelope sealed (Zero-Knowledge active).'}</p>
        {/if}
      </div>
    {/if}

    <div class="flex flex-wrap gap-3">
      <button type="button" class="btn btn-primary" onclick={() => letterDialog?.showModal()}>+ {t(locale, 'addLetter')}</button>
      <button type="button" class="btn btn-secondary" onclick={() => refDialog?.showModal()}>+ {t(locale, 'addExternalRef')}</button>
      <label class="btn btn-secondary cursor-pointer">
        + {t(locale, 'uploadMedia')}
        <input type="file" class="visually-hidden" onchange={handleFileUpload} />
      </label>
    </div>

    <div class="space-y-3">
      {#if items.length === 0}
        <p class="text-sm" style="color: var(--ink-muted)">{locale === 'it' ? 'La busta è ancora vuota.' : 'This envelope is empty.'}</p>
      {:else}
        {#each items as item, idx}
          <div class="card flex flex-wrap items-center justify-between gap-3">
            <div>
              <span class="text-xs uppercase font-semibold tracking-wide" style="color: var(--ink-muted)">
                {item.item_type} {item.is_client_encrypted ? '· 🔒 E2EE' : ''}
              </span>
              <h3 class="font-semibold">{displayItemTitle(item)}</h3>
              {#if item.item_type === 'managed_media'}
                <p class="text-xs" style="color: var(--ink-muted)">{item.content_type} · {formatBytes(item.plaintext_size)}</p>
              {/if}
            </div>
            <div class="flex gap-2">
              <button type="button" class="btn btn-secondary" aria-label="Move up" disabled={idx === 0} onclick={() => moveItem(idx, -1)}>↑</button>
              <button type="button" class="btn btn-secondary" aria-label="Move down" disabled={idx === items.length - 1} onclick={() => moveItem(idx, 1)}>↓</button>
              <button type="button" class="btn btn-danger" onclick={() => removeItem(item.id)}>{t(locale, 'delete')}</button>
            </div>
          </div>
        {/each}
      {/if}
    </div>
  {/if}
</div>

<dialog bind:this={letterDialog} aria-labelledby="letter-dlg-title">
  <h1 id="letter-dlg-title" class="text-xl font-bold mb-3">{t(locale, 'addLetter')}</h1>
  <form class="space-y-4" onsubmit={saveLetter}>
    <div>
      <label for="lt-title" class="block font-medium mb-1">{locale === 'it' ? 'Titolo' : 'Title'}</label>
      <input id="lt-title" type="text" required bind:value={letterTitle} />
    </div>
    <div>
      <label for="lt-md" class="block font-medium mb-1">Markdown</label>
      <textarea id="lt-md" rows="6" required bind:value={letterMarkdown}></textarea>
    </div>
    <div class="p-3 rounded-lg border text-sm prose-letter" style="border-color: var(--border); background: var(--surface)" bind:this={letterPreviewEl}></div>
    <div class="flex justify-end gap-2">
      <button type="button" class="btn btn-secondary" onclick={() => letterDialog?.close()}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{t(locale, 'save')}</button>
    </div>
  </form>
</dialog>

<dialog bind:this={refDialog} aria-labelledby="ref-dlg-title">
  <h1 id="ref-dlg-title" class="text-xl font-bold mb-3">{t(locale, 'addExternalRef')}</h1>
  <form class="space-y-3" onsubmit={saveExternalRef}>
    <div>
      <label for="rf-title" class="block font-medium mb-1">{locale === 'it' ? 'Titolo' : 'Title'}</label>
      <input id="rf-title" type="text" required bind:value={refTitle} placeholder="es. Foto su ownCloud / Chiavetta cassaforte" />
    </div>
    <div>
      <label for="rf-url" class="block font-medium mb-1">URL (opzionale)</label>
      <input id="rf-url" type="url" bind:value={refUrl} placeholder="https://..." />
    </div>
    <div>
      <label for="rf-notes" class="block font-medium mb-1">{locale === 'it' ? 'Istruzioni' : 'Instructions'}</label>
      <textarea id="rf-notes" rows="3" bind:value={refNotes}></textarea>
    </div>
    <div>
      <label for="rf-sec" class="block font-medium mb-1">{locale === 'it' ? 'Credenziale / codice (cifrato)' : 'Credential / code (encrypted)'}</label>
      <input id="rf-sec" type="text" bind:value={refSecret} />
    </div>
    {#if rec?.security_tier === 'silent_link'}
      <label class="flex items-center gap-2 text-sm">
        <input type="checkbox" bind:checked={refIncludeEmail} />
        {locale === 'it' ? 'Includi nel corpo email (solo Tier 1 — valuta i rischi)' : 'Include in email body (Tier 1 only — review risks)'}
      </label>
    {/if}
    <div class="flex justify-end gap-2 pt-2">
      <button type="button" class="btn btn-secondary" onclick={() => refDialog?.close()}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary" disabled={busy}>{t(locale, 'save')}</button>
    </div>
  </form>
</dialog>
