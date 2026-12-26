<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, formatBytes } from '../lib/api';
  import {
    decryptItemField,
    decryptLsct,
    openXWingSeedBackup,
    unwrapDekWithPassphrase,
    unwrapDekWithXWingSeed,
    type E2eePassphraseEnvelope,
    type E2eeXWingEnvelope,
  } from '../lib/crypto';
  import { renderSafeMarkdown } from '../lib/sanitize';
  import { applyHtmlLang, t, type Locale } from '../lib/i18n';

  let { token }: { token: string } = $props();

  interface PortalItem {
    id: string;
    item_type: 'letter' | 'managed_media' | 'external_ref';
    title: string;
    payload: Record<string, unknown> | string;
    content_type?: string | null;
    plaintext_size?: number | null;
    is_client_encrypted: boolean;
  }

  interface PortalResp {
    locked: boolean;
    reason?: string;
    client_decrypt_required?: boolean;
    preview: boolean;
    simulation: boolean;
    owner_name: string;
    recipient_id: string;
    recipient_name: string;
    locale: Locale;
    security_tier: string;
    key_envelope: Record<string, unknown>;
    intro_message?: string | null;
    items?: PortalItem[];
  }

  let data = $state<PortalResp | null>(null);
  let error = $state('');
  let pin = $state('');
  let partA = $state('');
  let partB = $state('');
  let passphrase = $state('');
  let xwingSeed = $state('');
  let backupPass = $state('');
  let unlockedDek = $state<Uint8Array | null>(null);
  let decryptedMediaUrls = $state<Record<string, string>>({});
  let busy = $state(false);
  let lightboxUrl = $state('');
  let lightboxDialog: HTMLDialogElement | undefined = $state();

  async function loadInitial() {
    if (typeof window !== 'undefined' && window.location.hash.length > 1) {
      partA = window.location.hash.slice(1);
    }
    try {
      data = await apiFetch<PortalResp>(`/portal/${token}`);
      applyHtmlLang(data.locale);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(loadInitial);

  async function unlockServerSide(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    error = '';
    try {
      data = await apiFetch<PortalResp>(`/portal/${token}/unlock`, {
        method: 'POST',
        body: JSON.stringify({
          pin: data?.reason === 'pin_required' ? pin : undefined,
          part_a: data?.reason === 'split_channel_required' ? partA : undefined,
          part_b: data?.reason === 'split_channel_required' ? partB : undefined,
        }),
      });
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function unlockClientE2ee(e: SubmitEvent) {
    e.preventDefault();
    if (!data) return;
    busy = true;
    error = '';
    try {
      if (data.security_tier === 'e2ee_passphrase') {
        unlockedDek = await unwrapDekWithPassphrase(
          passphrase,
          data.recipient_id,
          data.key_envelope as unknown as E2eePassphraseEnvelope,
        );
      } else if (data.security_tier === 'e2ee_invite_xwing') {
        const env = data.key_envelope as unknown as E2eeXWingEnvelope;
        let seed = xwingSeed.trim();
        if (!seed && env.encrypted_seed_backup && backupPass) {
          seed = await openXWingSeedBackup(env.encrypted_seed_backup, backupPass);
        }
        unlockedDek = unwrapDekWithXWingSeed(seed, data.recipient_id, env);
      }
    } catch (err) {
      error = data.locale === 'it' ? 'Chiave o passphrase non valida.' : 'Invalid key or passphrase.';
    } finally {
      busy = false;
    }
  }

  function resolveTitle(item: PortalItem): string {
    if (!item.is_client_encrypted) return item.title;
    if (!unlockedDek || !data) return '🔒';
    return decryptItemField(unlockedDek, data.recipient_id, `${item.id}:title`, item.title);
  }

  function resolvePayload(item: PortalItem): Record<string, unknown> {
    if (!item.is_client_encrypted) return (item.payload as Record<string, unknown>) || {};
    if (!unlockedDek || !data || typeof item.payload !== 'string') return {};
    return JSON.parse(decryptItemField(unlockedDek, data.recipient_id, item.id, item.payload));
  }

  function markdownAction(node: HTMLElement, text: string) {
    void renderSafeMarkdown(node, text);
    return {
      update(next: string) {
        void renderSafeMarkdown(node, next);
      },
    };
  }

  async function decryptMediaBlob(item: PortalItem) {
    if (!data || !unlockedDek || decryptedMediaUrls[item.id]) return;
    const resp = await fetch(`/api/v1/portal/${token}/media/${item.id}`);
    const enc = new Uint8Array(await resp.arrayBuffer());
    const pt = decryptLsct(unlockedDek, data.recipient_id, item.id, enc);
    const url = URL.createObjectURL(
      new Blob([pt.buffer as ArrayBuffer], { type: item.content_type || 'application/octet-stream' }),
    );
    decryptedMediaUrls = { ...decryptedMediaUrls, [item.id]: url };
  }

  function mediaUrl(item: PortalItem): string {
    return item.is_client_encrypted
      ? decryptedMediaUrls[item.id] || ''
      : `/api/v1/portal/${token}/media/${item.id}`;
  }

  async function copySecret(text: string) {
    await navigator.clipboard.writeText(text);
  }
</script>

<main class="max-w-3xl mx-auto px-4 py-10 space-y-6">
  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}

  {#if !data}
    <p class="text-center" style="color: var(--ink-muted)">Loading…</p>
  {:else}
    {#if data.preview}
      <div class="card text-xs font-medium text-center" style="border-color: var(--warn); color: var(--warn)">
        {data.simulation ? 'SIMULATION PREVIEW' : 'OWNER PREVIEW'} — {data.locale === 'it' ? 'Vista esatta del destinatario' : 'Exact recipient view'}
      </div>
    {/if}

    <header class="text-center space-y-2 py-4">
      <h1 class="text-3xl font-bold tracking-tight">{t(data.locale, 'portalTitle')}</h1>
      <p style="color: var(--ink-muted)">
        {data.locale === 'it'
          ? `Caro/a ${data.recipient_name}, ${data.owner_name} ha preparato questa busta privata per te.`
          : `Dear ${data.recipient_name}, ${data.owner_name} prepared this private envelope for you.`}
      </p>
    </header>

    {#if data.locked}
      <form class="card max-w-md mx-auto space-y-4" onsubmit={unlockServerSide}>
        {#if data.reason === 'pin_required'}
          <div>
            <label for="p-pin" class="block font-medium mb-1">PIN</label>
            <input id="p-pin" type="password" required bind:value={pin} />
          </div>
        {:else if data.reason === 'split_channel_required'}
          <div>
            <label for="p-a" class="block font-medium mb-1">Half A (from link)</label>
            <input id="p-a" type="text" required bind:value={partA} />
          </div>
          <div>
            <label for="p-b" class="block font-medium mb-1">
              Half B {data.key_envelope.part_b_hint ? `(${data.key_envelope.part_b_hint})` : ''}
            </label>
            <input id="p-b" type="password" required bind:value={partB} />
          </div>
        {/if}
        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          {data.locale === 'it' ? 'Apri la busta' : 'Open envelope'}
        </button>
      </form>
    {:else if data.client_decrypt_required && !unlockedDek}
      <form class="card max-w-md mx-auto space-y-4" onsubmit={unlockClientE2ee}>
        <p class="text-sm" style="color: var(--ink-muted)">
          🔒 {data.locale === 'it'
            ? 'Decifrazione 100% locale nel tuo browser: la chiave non lascia mai questo dispositivo.'
            : '100% local decryption in your browser: your key never leaves this device.'}
        </p>
        {#if data.security_tier === 'e2ee_passphrase'}
          <div>
            <label for="zk-pw" class="block font-medium mb-1">
              Passphrase {data.key_envelope.passphrase_hint ? `(${data.key_envelope.passphrase_hint})` : ''}
            </label>
            <input id="zk-pw" type="password" required bind:value={passphrase} />
          </div>
        {:else}
          <p class="text-xs font-semibold">🛡️ Post-Quantum Hybrid X-Wing (ML-KEM-768 + X25519)</p>
          <div>
            <label for="zk-seed" class="block font-medium mb-1">X-Wing Seed (base64url)</label>
            <input id="zk-seed" type="password" bind:value={xwingSeed} placeholder="Leave blank if using encrypted backup below" />
          </div>
          {#if data.key_envelope.encrypted_seed_backup}
            <div>
              <label for="zk-bpw" class="block font-medium mb-1">{data.locale === 'it' ? 'Oppure passphrase del backup chiave' : 'Or key backup passphrase'}</label>
              <input id="zk-bpw" type="password" bind:value={backupPass} />
            </div>
          {/if}
        {/if}
        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          {busy ? t(data.locale, 'loading') : data.locale === 'it' ? 'Decifra in locale' : 'Decrypt locally'}
        </button>
      </form>
    {:else}
      {#if !data.client_decrypt_required}
        <div class="flex justify-end">
          <a href="/api/v1/portal/{token}/download.zip" class="btn btn-secondary">
            ↓ {t(data.locale, 'portalDownloadZip')}
          </a>
        </div>
      {/if}

      <div class="space-y-5">
        {#each data.items ?? [] as item}
          {@const payload = resolvePayload(item)}
          <article class="card space-y-3">
            <h2 class="text-xl font-bold">{resolveTitle(item)}</h2>

            {#if item.item_type === 'letter'}
              <div class="prose-letter" use:markdownAction={String(payload.markdown ?? '')}></div>
            {:else if item.item_type === 'external_ref'}
              {#if payload.notes}
                <p class="whitespace-pre-line text-sm">{String(payload.notes)}</p>
              {/if}
              {#if payload.url}
                <a href={String(payload.url)} target="_blank" rel="noopener noreferrer" class="underline text-sm break-all" style="color: var(--accent)">
                  {String(payload.url)} ↗
                </a>
              {/if}
              {#if payload.secret}
                <div class="flex items-center justify-between gap-2 p-3 rounded-lg font-mono text-sm" style="background: var(--card-muted)">
                  <span class="break-all">{String(payload.secret)}</span>
                  <button type="button" class="btn btn-secondary shrink-0" onclick={() => copySecret(String(payload.secret))}>
                    {t(data!.locale, 'copy')}
                  </button>
                </div>
              {/if}
            {:else if item.item_type === 'managed_media'}
              {#if item.is_client_encrypted && !decryptedMediaUrls[item.id]}
                <button type="button" class="btn btn-secondary" onclick={() => decryptMediaBlob(item)}>
                  🔓 {data.locale === 'it' ? 'Decifra e apri file' : 'Decrypt & open file'} ({formatBytes(item.plaintext_size)})
                </button>
              {:else if item.content_type?.startsWith('image/')}
                <button
                  type="button"
                  class="block w-full cursor-pointer"
                  onclick={() => {
                    lightboxUrl = mediaUrl(item);
                    lightboxDialog?.showModal();
                  }}
                >
                  <img src={mediaUrl(item)} alt={resolveTitle(item)} class="rounded-lg max-h-96 mx-auto" />
                </button>
              {:else if item.content_type?.startsWith('video/')}
                <!-- svelte-ignore a11y_media_has_caption -->
                <video controls preload="metadata" src={mediaUrl(item)} class="w-full rounded-lg"></video>
              {:else if item.content_type?.startsWith('audio/')}
                <audio controls src={mediaUrl(item)} class="w-full"></audio>
              {:else}
                <a href={mediaUrl(item)} download={resolveTitle(item)} class="btn btn-secondary">
                  ↓ Download ({formatBytes(item.plaintext_size)})
                </a>
              {/if}
            {/if}
          </article>
        {/each}
      </div>
    {/if}
  {/if}
</main>

<dialog bind:this={lightboxDialog} aria-label="Media preview">
  {#if lightboxUrl}
    <img src={lightboxUrl} alt="" class="w-full rounded-lg" />
  {/if}
  <div class="flex justify-end mt-3">
    <button type="button" class="btn btn-secondary" onclick={() => lightboxDialog?.close()}>Close</button>
  </div>
</dialog>
