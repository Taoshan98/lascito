<script lang="ts">
  import { onMount } from 'svelte';
  import type { Attachment } from 'svelte/attachments';
  import {
    ChevronRight,
    Download,
    ExternalLink,
    Lock,
    LockOpen,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import LascitoLogo from '../components/LascitoLogo.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch, formatBytes } from '../lib/api';
  import {
    decryptItemField,
    decryptLsct,
    deriveXWingKeypairFromSeed,
    isXWingWrappedPayload,
    openXWingSeedBackup,
    unwrapDekWithPassphrase,
    unwrapDekWithXWingSeed,
    unwrapItemDekWithXWing,
    type E2eePassphraseEnvelope,
    type E2eeXWingEnvelope,
  } from '../lib/crypto';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { applyHtmlLang, SUPPORTED_LOCALES, t, tf, type Locale } from '../lib/i18n';
  import { renderSafeMarkdown } from '../lib/sanitize';
  import { combineShares, parseShare, SHAMIR_KEY_CHECK_VALUE, type ShamirThresholdEnvelope } from '../lib/shamir';
  import { buildDecryptedZip, sanitizeZipFilename, type ZipInputEntry } from '../lib/zip';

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
  let activeLocale = $state<Locale>('en');
  let error = $state('');
  let pin = $state('');
  let partA = $state('');
  let hasHashPartA = $state(false);
  let partB = $state('');
  let passphrase = $state('');
  let xwingSeed = $state('');
  let backupPass = $state('');
  let shamirInputs = $state<string[]>(['', '']);
  let unlockedDek = $state<Uint8Array | null>(null);
  let unlockedXWingSecret = $state<Uint8Array | null>(null);
  let itemDekCache = new Map<string, Uint8Array>();
  let decryptedMediaUrls = $state<Record<string, string>>({});
  let decryptedMediaBytes = new Map<string, Uint8Array>();
  let zipping = $state(false);
  let zipProgress = $state('');
  let busy = $state(false);
  let lightboxUrl = $state('');
  let lightboxAlt = $state('');
  let lightboxDialog: HTMLDialogElement | undefined = $state();

  let isUnlockedClient = $derived(Boolean(unlockedDek || unlockedXWingSecret));
  let shamirEnv = $derived(
    data?.security_tier === 'shamir_threshold'
      ? (data.key_envelope as unknown as ShamirThresholdEnvelope)
      : null,
  );

  function switchLocale(next: Locale) {
    activeLocale = next;
    applyHtmlLang(next);
  }

  function shareStatus(raw: string, idx: number): { ok: boolean; label: string } | null {
    const trimmed = raw.trim();
    if (!trimmed || !shamirEnv) return null;
    try {
      const parsed = parseShare(trimmed);
      if (parsed.threshold !== shamirEnv.threshold) {
        return { ok: false, label: tf(activeLocale, 'shamirNeedKBadge', { k: shamirEnv.threshold }) };
      }
      const dup = shamirInputs.some((other, j) => {
        if (j === idx || !other.trim()) return false;
        try {
          return parseShare(other).index === parsed.index;
        } catch {
          return false;
        }
      });
      if (dup) return { ok: false, label: t(activeLocale, 'shamirDuplicateBadge') };
      return { ok: true, label: tf(activeLocale, 'shamirValidBadge', { idx: parsed.index }) };
    } catch {
      return { ok: false, label: t(activeLocale, 'shamirInvalidBadge') };
    }
  }

  let validShamirCount = $derived.by(() => {
    if (!shamirEnv) return 0;
    const seen = new Set<number>();
    for (const raw of shamirInputs) {
      if (!raw.trim()) continue;
      try {
        const p = parseShare(raw);
        if (p.threshold === shamirEnv.threshold) seen.add(p.index);
      } catch {
        // ignore invalid share
      }
    }
    return seen.size;
  });

  async function loadInitial() {
    if (typeof window !== 'undefined' && window.location.hash.length > 1) {
      partA = window.location.hash.slice(1);
      hasHashPartA = true;
    }
    try {
      data = await apiFetch<PortalResp>(`/portal/${token}`);
      activeLocale = data.locale;
      applyHtmlLang(activeLocale);
      if (data.security_tier === 'shamir_threshold') {
        const env = data.key_envelope as unknown as ShamirThresholdEnvelope;
        const k = Math.max(2, Number(env?.threshold) || 2);
        shamirInputs = Array.from({ length: k }, () => '');
      }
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
    itemDekCache.clear();
    try {
      if (data.security_tier === 'e2ee_passphrase') {
        unlockedDek = await unwrapDekWithPassphrase(
          passphrase,
          data.recipient_id,
          data.key_envelope as unknown as E2eePassphraseEnvelope,
        );
      } else if (data.security_tier === 'shamir_threshold' && shamirEnv) {
        const dek = combineShares(shamirInputs);
        if (shamirEnv.key_check) {
          const check = decryptItemField(dek, data.recipient_id, 'shamir:verify', shamirEnv.key_check);
          if (check !== SHAMIR_KEY_CHECK_VALUE) {
            throw new Error('key_check mismatch');
          }
        }
        unlockedDek = dek;
      } else if (data.security_tier === 'e2ee_invite_xwing') {
        const env = data.key_envelope as unknown as E2eeXWingEnvelope;
        let seed = xwingSeed.trim();
        if (!seed && env.encrypted_seed_backup && backupPass) {
          seed = await openXWingSeedBackup(env.encrypted_seed_backup, backupPass);
        }
        const pair = deriveXWingKeypairFromSeed(seed);
        if (env.public_key && pair.publicKeyB64 !== env.public_key) {
          throw new Error('Public key mismatch');
        }
        unlockedXWingSecret = pair.secretKey;
        // Backwards compatibility for legacy recipient-level sealed X-Wing envelopes
        if (env.wrapped_dek && env.kem_ciphertext) {
          unlockedDek = unwrapDekWithXWingSeed(seed, data.recipient_id, env);
        }
      }
    } catch {
      error = t(data.locale, 'wrongKeyOrPhrase');
    } finally {
      busy = false;
    }
  }

  function parseXWingPayload(raw: unknown): { xwing_key: Parameters<typeof unwrapItemDekWithXWing>[3]; data?: string } | null {
    if (typeof raw !== 'string') return null;
    try {
      const parsed = JSON.parse(raw) as unknown;
      return isXWingWrappedPayload(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  function resolveItemDek(item: PortalItem): Uint8Array | null {
    if (!data) return null;
    const cached = itemDekCache.get(item.id);
    if (cached) return cached;

    if (item.is_client_encrypted && unlockedXWingSecret) {
      const wrapped = parseXWingPayload(item.payload);
      if (wrapped) {
        const dek = unwrapItemDekWithXWing(unlockedXWingSecret, data.recipient_id, item.id, wrapped.xwing_key);
        itemDekCache.set(item.id, dek);
        return dek;
      }
    }
    return unlockedDek;
  }

  function resolveIntro(): string | null {
    if (!data?.intro_message) return null;
    if (!data.client_decrypt_required) return data.intro_message;
    try {
      const wrapped = parseXWingPayload(data.intro_message);
      if (wrapped && unlockedXWingSecret && wrapped.data) {
        const introDek = unwrapItemDekWithXWing(
          unlockedXWingSecret,
          data.recipient_id,
          'intro',
          wrapped.xwing_key,
        );
        return decryptItemField(introDek, data.recipient_id, 'intro', wrapped.data);
      }
      if (unlockedDek) {
        return decryptItemField(unlockedDek, data.recipient_id, 'intro', data.intro_message);
      }
    } catch {
      return null;
    }
    return null;
  }

  function resolveTitle(item: PortalItem): string {
    if (!item.is_client_encrypted) return item.title;
    if (!data) return t('it', 'protectedContent');
    const dek = resolveItemDek(item);
    if (!dek) return t(data.locale, 'protectedContent');
    try {
      return decryptItemField(dek, data.recipient_id, `${item.id}:title`, item.title);
    } catch {
      return t(data.locale, 'protectedContent');
    }
  }

  function resolvePayload(item: PortalItem): Record<string, unknown> {
    if (!item.is_client_encrypted) return (item.payload as Record<string, unknown>) || {};
    if (!data || typeof item.payload !== 'string') return {};
    const dek = resolveItemDek(item);
    if (!dek) return {};
    try {
      const wrapped = parseXWingPayload(item.payload);
      if (wrapped) {
        return wrapped.data
          ? (JSON.parse(decryptItemField(dek, data.recipient_id, item.id, wrapped.data)) as Record<string, unknown>)
          : {};
      }
      return JSON.parse(decryptItemField(dek, data.recipient_id, item.id, item.payload)) as Record<string, unknown>;
    } catch {
      return {};
    }
  }

  function renderMarkdown(text: string): Attachment<HTMLElement> {
    return (node) => {
      void renderSafeMarkdown(node, text);
    };
  }

  async function decryptMediaBytes(item: PortalItem): Promise<Uint8Array | null> {
    if (!data) return null;
    const existing = decryptedMediaBytes.get(item.id);
    if (existing) return existing;
    const dek = resolveItemDek(item);
    if (!dek) return null;
    const resp = await fetch(`/api/v1/portal/${token}/media/${item.id}`);
    if (!resp.ok) throw new Error('Download failed');
    const enc = new Uint8Array(await resp.arrayBuffer());
    const pt = decryptLsct(dek, data.recipient_id, item.id, enc);
    decryptedMediaBytes.set(item.id, pt);
    return pt;
  }

  async function decryptMediaBlob(item: PortalItem) {
    if (!data || decryptedMediaUrls[item.id]) return;
    try {
      const pt = await decryptMediaBytes(item);
      if (!pt) return;
      const url = URL.createObjectURL(
        new Blob([pt.buffer as ArrayBuffer], { type: item.content_type || 'application/octet-stream' }),
      );
      decryptedMediaUrls = { ...decryptedMediaUrls, [item.id]: url };
    } catch {
      error = t(data.locale, 'wrongKeyOrPhrase');
    }
  }

  async function downloadClientZip() {
    if (!data?.items || zipping) return;
    zipping = true;
    error = '';
    const encText = new TextEncoder();
    const entries: ZipInputEntry[] = [];
    try {
      const total = data.items.length;
      for (let i = 0; i < total; i++) {
        const item = data.items[i];
        zipProgress = `${i + 1}/${total}`;
        const safeTitle = sanitizeZipFilename(resolveTitle(item));
        const idxPrefix = String(i + 1).padStart(2, '0');

        if (item.item_type === 'letter') {
          const payload = resolvePayload(item);
          const md = String(payload.markdown ?? '');
          entries.push({ path: `${idxPrefix}-${safeTitle}.md`, data: encText.encode(md) });
        } else if (item.item_type === 'external_ref') {
          const payload = resolvePayload(item);
          entries.push({
            path: `${idxPrefix}-${safeTitle}-reference.json`,
            data: encText.encode(JSON.stringify(payload, null, 2)),
          });
        } else if (item.item_type === 'managed_media') {
          const pt = await decryptMediaBytes(item);
          if (pt) {
            entries.push({ path: `media/${idxPrefix}-${safeTitle}`, data: pt, store: true });
          }
        }
      }
      const blob = await buildDecryptedZip(entries);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `lascito-${sanitizeZipFilename(data.recipient_name)}.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      zipping = false;
      zipProgress = '';
    }
  }

  function mediaUrl(item: PortalItem): string {
    return item.is_client_encrypted
      ? decryptedMediaUrls[item.id] || ''
      : `/api/v1/portal/${token}/media/${item.id}`;
  }
</script>

<main class="max-w-3xl mx-auto px-4 py-8 sm:py-16 space-y-6 sm:space-y-8">
  <div class="flex justify-end">
    <div class="w-36">
      <label for="portal-lang" class="visually-hidden">{t(activeLocale, 'language')}</label>
      <select
        id="portal-lang"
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
    <AlertBanner kind="error" message={error} locale={activeLocale} onDismiss={() => (error = '')} />
  {/if}

  {#if !data}
    <div class="text-center py-20 space-y-3">
      <div class="brand-mark mx-auto w-11 h-11 rounded-2xl">
        <LascitoLogo size={24} />
      </div>
      <p class="text-sm" style="color: var(--ink-muted)">{t(activeLocale, 'loading')}</p>
    </div>
  {:else}
    {#if data.preview}
      <AlertBanner
        kind="warning"
        locale={activeLocale}
        message={`${data.simulation ? t(activeLocale, 'portalSimNotice') : t(activeLocale, 'portalPreviewNotice')}`}
      />
    {/if}

    <header class="text-center space-y-3 pt-2">
      <div class="brand-mark mx-auto w-12 h-12 rounded-2xl">
        <LascitoLogo size={26} />
      </div>
      <h1 class="text-3xl sm:text-4xl font-bold tracking-tight">{t(activeLocale, 'portalTitle')}</h1>
      <p class="text-base max-w-lg mx-auto leading-relaxed" style="color: var(--ink-muted)">
        {tf(activeLocale, 'portalGreeting', { recipient: data.recipient_name, owner: data.owner_name })}
      </p>
    </header>

    {#if data.locked}
      <form class="card max-w-md mx-auto p-5 sm:p-7 space-y-5" onsubmit={unlockServerSide}>
        <div class="flex items-center gap-2 text-sm font-medium" style="color: var(--ink-muted)">
          <Lock size={16} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
          <span>
            {data.reason === 'pin_required'
              ? t(activeLocale, 'enterPinPrompt')
              : t(activeLocale, 'enterSplitPrompt')}
          </span>
        </div>

        {#if data.reason === 'pin_required'}
          <div>
            <label for="p-pin" class="field-label">PIN</label>
            <PasswordInput id="p-pin" locale={activeLocale} required bind:value={pin} />
          </div>
        {:else if data.reason === 'split_channel_required'}
          <div>
            <label for="p-b" class="field-label">
              {t(activeLocale, 'personalCodeLabel')}
            </label>
            <PasswordInput id="p-b" locale={activeLocale} required bind:value={partB} />
            {#if data.key_envelope.part_b_hint}
              <span class="field-hint">{String(data.key_envelope.part_b_hint)}</span>
            {/if}
          </div>

          {#if hasHashPartA}
            <details class="disclosure">
              <summary>
                <ChevronRight size={15} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
                <span>{t(activeLocale, 'linkCodeAuto')}</span>
              </summary>
              <div class="disclosure-body pt-3">
                <label for="p-a" class="visually-hidden">{t(activeLocale, 'linkCodeLabel')}</label>
                <input id="p-a" type="text" required bind:value={partA} />
              </div>
            </details>
          {:else}
            <div>
              <label for="p-a-req" class="field-label">{t(activeLocale, 'linkCodeLabel')}</label>
              <input id="p-a-req" type="text" required bind:value={partA} />
            </div>
          {/if}
        {/if}

        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          <LockOpen size={17} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(activeLocale, 'openEnvelope')}</span>
        </button>
      </form>
    {:else if data.client_decrypt_required && !isUnlockedClient}
      <form
        class="card {shamirEnv ? 'max-w-2xl' : 'max-w-md'} mx-auto p-5 sm:p-7 space-y-5"
        onsubmit={unlockClientE2ee}
      >
        <div class="flex flex-wrap items-center justify-between gap-2 text-sm" style="color: var(--ink-muted)">
          <div class="flex items-start gap-2.5">
            <Lock size={16} strokeWidth={1.9} class="mt-0.5 shrink-0" style="color: var(--accent)" aria-hidden="true" />
            <span>
              {#if data.security_tier === 'e2ee_passphrase'}
                {t(activeLocale, 'enterPhrasePrompt')}
              {:else if shamirEnv}
                {tf(activeLocale, 'shamirUnlockPrompt', { k: shamirEnv.threshold, n: shamirEnv.total_shares })}
              {:else}
                {t(activeLocale, 'enterPersonalKeyPrompt')}
              {/if}
            </span>
          </div>
          {#if shamirEnv}
            <span class="pill pill-neutral tabular-nums">
              {tf(activeLocale, 'shamirProgress', { valid: validShamirCount, k: shamirEnv.threshold })}
            </span>
          {/if}
        </div>

        {#if data.security_tier === 'e2ee_passphrase'}
          <div>
            <label for="zk-pw" class="field-label">{t(activeLocale, 'secretPhrase')}</label>
            <PasswordInput id="zk-pw" locale={activeLocale} required bind:value={passphrase} />
            {#if data.key_envelope.passphrase_hint}
              <span class="field-hint">{String(data.key_envelope.passphrase_hint)}</span>
            {/if}
          </div>
        {:else if shamirEnv}
          <div class="grid gap-3 sm:grid-cols-2">
            {#each shamirInputs as _, i}
              {const st = $derived(shareStatus(shamirInputs[i], i))}
              <div class="card-muted space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                  <label for="p-sh-{i}" class="field-label mb-0 text-xs">
                    {tf(activeLocale, 'shamirShareCardTitle', { i: i + 1, n: shamirEnv.total_shares })}
                    {#if shamirEnv.share_hints?.[i]}
                      — {shamirEnv.share_hints[i]}
                    {/if}
                  </label>
                  {#if st}
                    <span class="pill {st.ok ? 'pill-safe' : 'pill-danger'} py-0 px-2 text-[0.7rem]">{st.label}</span>
                  {/if}
                </div>
                <textarea
                  id="p-sh-{i}"
                  rows="2"
                  class="font-mono text-xs"
                  placeholder="LSCT-S1-{shamirEnv.threshold}-…"
                  bind:value={shamirInputs[i]}
                ></textarea>
              </div>
            {/each}
          </div>
          {#if shamirInputs.length < shamirEnv.total_shares}
            <button
              type="button"
              class="btn btn-secondary btn-sm"
              onclick={() => (shamirInputs = [...shamirInputs, ''])}
            >
              {t(activeLocale, 'shamirAddShareBtn')}
            </button>
          {/if}
        {:else}
          <div>
            <label for="zk-seed" class="field-label">{t(activeLocale, 'personalKeyLabel')}</label>
            <PasswordInput
              id="zk-seed"
              locale={activeLocale}
              bind:value={xwingSeed}
              placeholder={data.key_envelope.encrypted_seed_backup ? t(activeLocale, 'optional') : undefined}
            />
          </div>
          {#if data.key_envelope.encrypted_seed_backup}
            <div>
              <label for="zk-bpw" class="field-label">{t(activeLocale, 'backupPhraseAlt')}</label>
              <PasswordInput id="zk-bpw" locale={activeLocale} bind:value={backupPass} />
            </div>
          {/if}
        {/if}

        <button type="submit" class="btn btn-primary w-full" disabled={busy}>
          {busy ? t(activeLocale, 'loading') : shamirEnv ? t(activeLocale, 'shamirReconstructBtn') : t(activeLocale, 'openEnvelope')}
        </button>
      </form>
    {:else}
      {const openingMessage = $derived(resolveIntro())}
      {#if openingMessage}
        <div
          class="card p-5 sm:p-7 border-l-4"
          style="border-inline-start-color: var(--accent); background-color: var(--surface-elevated)"
        >
          <p class="whitespace-pre-line prose-editorial text-base leading-relaxed">{openingMessage}</p>
        </div>
      {/if}

      {#if (data.items?.length ?? 0) > 0}
        <div class="flex justify-end">
          {#if !data.client_decrypt_required}
            <a href="/api/v1/portal/{token}/download.zip" class="btn btn-secondary btn-sm">
              <Download size={16} strokeWidth={1.9} aria-hidden="true" />
              <span>{t(activeLocale, 'portalDownloadZip')}</span>
            </a>
          {:else}
            <button type="button" class="btn btn-secondary btn-sm" disabled={zipping} onclick={downloadClientZip}>
              <Download size={16} strokeWidth={1.9} aria-hidden="true" />
              <span>{zipping ? `${t(activeLocale, 'preparingZip')} ${zipProgress}` : t(activeLocale, 'portalDownloadZip')}</span>
            </button>
          {/if}
        </div>
      {/if}

      <div class="space-y-6">
        {#each data.items ?? [] as item}
          {const payload = $derived(resolvePayload(item))}
          <article class="card p-5 sm:p-8 space-y-4">
            <h2 class="text-xl sm:text-2xl font-bold">{resolveTitle(item)}</h2>

            {#if item.item_type === 'letter'}
              <div class="prose-letter prose-editorial" {@attach renderMarkdown(String(payload.markdown ?? ''))}></div>
            {:else if item.item_type === 'external_ref'}
              {#if payload.notes}
                <p class="whitespace-pre-line text-sm leading-relaxed">{String(payload.notes)}</p>
              {/if}
              {#if payload.url}
                <div>
                  <a
                    href={String(payload.url)}
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex items-center gap-1.5 underline text-sm break-all"
                    style="color: var(--accent)"
                  >
                    <span>{String(payload.url)}</span>
                    <ExternalLink size={14} strokeWidth={1.9} class="shrink-0" aria-hidden="true" />
                  </a>
                </div>
              {/if}
              {#if payload.secret}
                <div class="card-muted flex items-center justify-between gap-3">
                  <span class="font-mono text-sm break-all select-all">{String(payload.secret)}</span>
                  <CopyButton text={String(payload.secret)} locale={activeLocale} />
                </div>
              {/if}
            {:else if item.item_type === 'managed_media'}
              {#if item.is_client_encrypted && !decryptedMediaUrls[item.id]}
                <button type="button" class="btn btn-secondary" onclick={() => decryptMediaBlob(item)}>
                  <LockOpen size={16} strokeWidth={1.9} aria-hidden="true" />
                  <span>{t(activeLocale, 'decryptAndOpen')} ({formatBytes(item.plaintext_size)})</span>
                </button>
              {:else if item.content_type?.startsWith('image/')}
                <button
                  type="button"
                  class="block w-full cursor-pointer bg-transparent border-0 p-0 rounded-2xl overflow-hidden"
                  onclick={() => {
                    lightboxUrl = mediaUrl(item);
                    lightboxAlt = resolveTitle(item);
                    lightboxDialog?.showModal();
                  }}
                >
                  <img src={mediaUrl(item)} alt={resolveTitle(item)} class="rounded-2xl max-h-[28rem] mx-auto" />
                </button>
              {:else if item.content_type?.startsWith('video/')}
                <!-- svelte-ignore a11y_media_has_caption -->
                <video controls preload="metadata" src={mediaUrl(item)} class="w-full rounded-2xl"></video>
              {:else if item.content_type?.startsWith('audio/')}
                <audio controls src={mediaUrl(item)} class="w-full"></audio>
              {:else}
                <a href={mediaUrl(item)} download={resolveTitle(item)} class="btn btn-secondary">
                  <Download size={16} strokeWidth={1.9} aria-hidden="true" />
                  <span>{t(activeLocale, 'downloadFile')} ({formatBytes(item.plaintext_size)})</span>
                </a>
              {/if}
            {/if}

            {#if Array.isArray(payload.co_recipients) && payload.co_recipients.length > 0}
              <p class="text-xs pt-3 border-t" style="border-color: var(--border); color: var(--ink-muted)">
                {t(activeLocale, 'sharedCoRecipientsLabel')}: {payload.co_recipients.join(', ')}
              </p>
            {/if}
          </article>
        {/each}
      </div>
    {/if}

    <footer class="pt-6 text-center text-xs" style="color: var(--ink-muted)">
      {t(activeLocale, 'brand')}
    </footer>
  {/if}
</main>

<dialog bind:this={lightboxDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="lightbox-title">
  <div class="dialog-header">
    <h1 id="lightbox-title" class="text-base sm:text-lg font-bold truncate">{lightboxAlt || 'Media'}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(activeLocale, 'close')}
      onclick={() => closeDialog(lightboxDialog)}
    >
      <X size={20} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>
  <div class="dialog-body flex items-center justify-center">
    {#if lightboxUrl}
      <img src={lightboxUrl} alt={lightboxAlt} class="rounded-xl max-h-[70dvh] w-auto max-w-full object-contain mx-auto" />
    {/if}
  </div>
  <div class="dialog-footer">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(lightboxDialog)}>
      {t(activeLocale, 'close')}
    </button>
  </div>
</dialog>
