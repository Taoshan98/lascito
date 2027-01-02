<script lang="ts">
  import { onDestroy, onMount } from 'svelte';
  import { ArrowLeft, LayoutTemplate, Lock, Save, Share2, X } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import MarkdownEditor from '../components/MarkdownEditor.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import ShareItemModal from '../components/ShareItemModal.svelte';
  import Skeleton from '../components/Skeleton.svelte';
  import ToggleSwitch from '../components/ToggleSwitch.svelte';
  import { apiFetch } from '../lib/api';
  import {
    decryptItemField,
    encryptItemField,
    randomBytes,
    unwrapDekWithPassphrase,
    wrapItemDekWithXWing,
    type E2eePassphraseEnvelope,
  } from '../lib/crypto';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, tf, type Locale } from '../lib/i18n';
  import {
    getSessionDek,
    getSessionPartB,
    setSessionDek,
    setSessionPartB,
  } from '../lib/sessionKeys';
  import {
    combineShares,
    parseShare,
    SHAMIR_KEY_CHECK_VALUE,
    type ShamirThresholdEnvelope,
  } from '../lib/shamir';
  import { getEnvelopeTemplates, type EnvelopeTemplate } from '../lib/templates';
  import {
    applyCoRecipientsToPayload,
    buildCoRecipientNames,
    classifyRecipientForWrite,
    isWriteReady,
    upsertItemForRecipient,
    type SharedGroupMeta,
    type SharedGroupView,
    type SharingRecipientSummary,
  } from '../lib/sharing';
  import { toast } from '../lib/toast';

  let {
    locale,
    recipientId,
    itemId = null,
    initialTemplateId = null,
    navigate,
  }: {
    locale: Locale;
    recipientId: string;
    itemId?: string | null;
    initialTemplateId?: string | null;
    navigate: (p: string) => void;
  } = $props();

  interface Item {
    id: string;
    item_type: 'letter' | 'managed_media' | 'external_ref';
    title: string | unknown;
    payload: Record<string, unknown> | string;
    include_in_email?: boolean;
    is_client_encrypted: boolean;
    shared_group?: SharedGroupMeta | null;
  }

  interface RecipientDetail {
    id: string;
    name: string;
    email?: string;
    status: string;
    security_tier: string;
    tier2_unlocked?: boolean;
    key_envelope: Record<string, unknown>;
  }

  let rec = $state<RecipientDetail | null>(null);
  let items = $state<Item[]>([]);
  let sharedGroup = $state<SharedGroupView | null>(null);
  let shareModal: { open: (r: SharingRecipientSummary, item: { id: string; item_type: 'letter' | 'managed_media' | 'external_ref'; title: string; payload?: Record<string, unknown> | string; include_in_email?: boolean; is_client_encrypted?: boolean; shared_group?: SharedGroupMeta | null }) => Promise<void> } | undefined = $state();
  let loading = $state(true);
  let error = $state('');
  let saving = $state(false);

  // Editor state
  let mode = $state<'write' | 'preview' | 'split'>('split');
  let title = $state('');
  let markdown = $state('');
  let includeInEmail = $state(false);
  let savedTitle = $state('');
  let savedMarkdown = $state('');
  let savedIncludeInEmail = $state(false);
  let hydrated = $state(false);

  // Transient unlock state (synced to RAM-only sessionKeys.ts)
  let unlockedDek = $state<Uint8Array | null>(null);
  let splitPartB = $state('');
  let tier2Unlocked = $state(false);
  let e2eePassphrase = $state('');
  let shamirInputs = $state<string[]>(['', '']);

  // Dialog refs
  let templateDialog: HTMLDialogElement | undefined = $state();
  let discardDialog: HTMLDialogElement | undefined = $state();

  let templatesList = $derived(getEnvelopeTemplates(locale));
  let isE2eePass = $derived(Boolean(rec && rec.security_tier === 'e2ee_passphrase'));
  let isShamir = $derived(Boolean(rec && rec.security_tier === 'shamir_threshold'));
  let isDekE2ee = $derived(isE2eePass || isShamir);
  let isXWing = $derived(Boolean(rec && rec.security_tier === 'e2ee_invite_xwing'));
  let shamirEnv = $derived(
    isShamir && rec ? (rec.key_envelope as unknown as ShamirThresholdEnvelope) : null,
  );
  let xwingPubkey = $derived(
    rec && typeof rec.key_envelope?.public_key === 'string' && rec.key_envelope.public_key.length > 0
      ? rec.key_envelope.public_key
      : '',
  );

  let needsUnlock = $derived.by(() => {
    if (!rec) return false;
    if (rec.security_tier === 'split_channel') return !tier2Unlocked;
    if (isDekE2ee) return !unlockedDek;
    return false;
  });

  let xwingCannotEdit = $derived(Boolean(isXWing && itemId));

  let isDirty = $derived(
    hydrated &&
      (title !== savedTitle || markdown !== savedMarkdown || includeInEmail !== savedIncludeInEmail),
  );

  function hydrateFromState() {
    if (hydrated || !rec || needsUnlock) return;
    if (itemId) {
      const target = items.find((i) => i.id === itemId && i.item_type === 'letter');
      if (!target) {
        error = t(locale, 'protectedContent');
        hydrated = true;
        return;
      }
      if (!target.is_client_encrypted) {
        title = String(target.title ?? '');
        const p = typeof target.payload === 'object' && target.payload !== null ? target.payload : {};
        markdown = String((p as Record<string, unknown>).markdown ?? '');
        includeInEmail = Boolean(target.include_in_email);
      } else if (isDekE2ee && unlockedDek && typeof target.title === 'string' && typeof target.payload === 'string') {
        try {
          title = decryptItemField(unlockedDek, rec.id, `${target.id}:title`, target.title);
          const decoded = JSON.parse(decryptItemField(unlockedDek, rec.id, target.id, target.payload)) as Record<string, unknown>;
          markdown = String(decoded.markdown ?? '');
          includeInEmail = false;
        } catch {
          error = t(locale, 'invalidSecretPhrase');
        }
      }
      savedTitle = title;
      savedMarkdown = markdown;
      savedIncludeInEmail = includeInEmail;
    } else if (initialTemplateId) {
      const tpl = templatesList.find((x) => x.id === initialTemplateId);
      if (tpl) {
        title = tpl.title;
        markdown = tpl.markdown;
      }
      savedTitle = '';
      savedMarkdown = '';
      savedIncludeInEmail = false;
    }
    hydrated = true;
  }

  async function load(withPartB?: string) {
    try {
      const cachedPartB = (withPartB ?? getSessionPartB(recipientId) ?? '').trim();
      const headers: Record<string, string> = {};
      if (cachedPartB) {
        headers['X-Part-B'] = cachedPartB;
        if (!splitPartB) splitPartB = cachedPartB;
      }
      const [res, gRes] = await Promise.all([
        apiFetch<{ recipient: RecipientDetail; items: Item[] }>(
          `/recipients/${recipientId}`,
          { headers },
        ),
        apiFetch<{ groups: SharedGroupView[] }>('/shared-groups'),
      ]);
      rec = res.recipient;
      items = res.items;
      sharedGroup = itemId
        ? gRes.groups.find((g) =>
            g.assignments.some((a) => a.recipient_id === recipientId && a.item_id === itemId),
          ) ?? null
        : null;
      tier2Unlocked = Boolean(res.recipient.tier2_unlocked);
      if (tier2Unlocked && cachedPartB) {
        setSessionPartB(res.recipient.id, cachedPartB);
      }
      if (res.recipient.security_tier === 'e2ee_passphrase' || res.recipient.security_tier === 'shamir_threshold') {
        const cached = getSessionDek(res.recipient.id);
        if (cached && !unlockedDek) unlockedDek = cached;
      }
      if (res.recipient.security_tier === 'shamir_threshold') {
        const env = res.recipient.key_envelope as unknown as ShamirThresholdEnvelope;
        const k = Math.max(2, Number(env?.threshold) || 2);
        if (shamirInputs.length < k) {
          shamirInputs = Array.from({ length: k }, (_, i) => shamirInputs[i] ?? '');
        }
      }
      hydrateFromState();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      loading = false;
    }
  }

  function handleBeforeUnload(e: BeforeUnloadEvent) {
    if (isDirty) {
      e.preventDefault();
    }
  }

  function handleGlobalKeydown(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
      if (!needsUnlock && !xwingCannotEdit && rec) {
        e.preventDefault();
        void saveLetter();
      }
    }
  }

  onMount(() => {
    void load();
    window.addEventListener('beforeunload', handleBeforeUnload);
    window.addEventListener('keydown', handleGlobalKeydown);
  });

  onDestroy(() => {
    if (typeof window !== 'undefined') {
      window.removeEventListener('beforeunload', handleBeforeUnload);
      window.removeEventListener('keydown', handleGlobalKeydown);
    }
  });

  async function unlockTier2(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    const trimmed = splitPartB.trim();
    if (!trimmed) return;
    await load(trimmed);
    if (tier2Unlocked) {
      setSessionPartB(recipientId, trimmed);
      toast.success(t(locale, 'envelopeUnlocked'));
    } else {
      error = t(locale, 'invalidSecretPhrase');
    }
  }

  async function unlockE2ee(e: SubmitEvent) {
    e.preventDefault();
    if (!rec) return;
    error = '';
    try {
      const env = rec.key_envelope as unknown as E2eePassphraseEnvelope;
      const dek = await unwrapDekWithPassphrase(e2eePassphrase, rec.id, env);
      unlockedDek = dek;
      setSessionDek(rec.id, dek);
      e2eePassphrase = '';
      hydrateFromState();
      toast.success(t(locale, 'envelopeUnlocked'));
    } catch {
      error = t(locale, 'invalidSecretPhrase');
    }
  }

  function unlockShamir(e: SubmitEvent) {
    e.preventDefault();
    if (!rec || !shamirEnv) return;
    error = '';
    try {
      const dek = combineShares(shamirInputs);
      if (shamirEnv.key_check) {
        const check = decryptItemField(dek, rec.id, 'shamir:verify', shamirEnv.key_check);
        if (check !== SHAMIR_KEY_CHECK_VALUE) {
          throw new Error('key_check mismatch');
        }
      }
      unlockedDek = dek;
      setSessionDek(rec.id, dek);
      hydrateFromState();
      toast.success(t(locale, 'envelopeUnlocked'));
    } catch (err) {
      error = err instanceof Error ? err.message : t(locale, 'wrongKeyOrPhrase');
    }
  }

  function shareStatus(raw: string, idx: number): { ok: boolean; label: string } | null {
    const trimmed = raw.trim();
    if (!trimmed || !shamirEnv) return null;
    try {
      const parsed = parseShare(trimmed);
      if (parsed.threshold !== shamirEnv.threshold) {
        return { ok: false, label: tf(locale, 'shamirNeedKBadge', { k: shamirEnv.threshold }) };
      }
      const dup = shamirInputs.some((other, j) => {
        if (j === idx || !other.trim()) return false;
        try {
          return parseShare(other).index === parsed.index;
        } catch {
          return false;
        }
      });
      if (dup) return { ok: false, label: t(locale, 'shamirDuplicateBadge') };
      return { ok: true, label: tf(locale, 'shamirValidBadge', { idx: parsed.index }) };
    } catch {
      return { ok: false, label: t(locale, 'shamirInvalidBadge') };
    }
  }

  function templateCategoryLabel(cat: EnvelopeTemplate['category']): string {
    switch (cat) {
      case 'finance':
        return t(locale, 'tplCatFinance');
      case 'digital':
        return t(locale, 'tplCatDigital');
      case 'legal':
        return t(locale, 'tplCatLegal');
      case 'personal':
        return t(locale, 'tplCatPersonal');
    }
  }

  async function applyTemplate(tpl: EnvelopeTemplate) {
    await closeDialog(templateDialog);
    title = tpl.title;
    markdown = tpl.markdown;
    hydrated = true;
  }

  function requestBack() {
    if (isDirty) {
      discardDialog?.showModal();
      return;
    }
    navigate(`/recipients/${recipientId}`);
  }

  async function confirmDiscardAndLeave() {
    await closeDialog(discardDialog);
    navigate(`/recipients/${recipientId}`);
  }

  async function saveLetter(e?: SubmitEvent) {
    e?.preventDefault();
    if (!rec || saving || needsUnlock || xwingCannotEdit) return;
    if (!title.trim() || !markdown.trim()) return;
    saving = true;
    error = '';
    try {
      const targetId = itemId ?? crypto.randomUUID();
      const basePayload: Record<string, unknown> = { markdown };
      const memberList = sharedGroup
        ? sharedGroup.assignments.map((a) => ({ id: a.recipient_id, name: a.recipient_name }))
        : [];
      const payloadObj = sharedGroup
        ? applyCoRecipientsToPayload(
            basePayload,
            sharedGroup.show_co_recipients,
            buildCoRecipientNames(memberList, rec.id),
          )
        : basePayload;
      let outTitle: string = title.trim();
      let outPayload: unknown = payloadObj;

      if (isXWing) {
        if (!xwingPubkey) throw new Error(t(locale, 'inviteCardDesc'));
        const itemDek = randomBytes(32);
        const xwing_key = wrapItemDekWithXWing(xwingPubkey, rec.id, targetId, itemDek);
        outTitle = encryptItemField(itemDek, rec.id, `${targetId}:title`, outTitle);
        const data = encryptItemField(itemDek, rec.id, targetId, JSON.stringify(payloadObj));
        outPayload = JSON.stringify({ v: 1, xwing_key, data });
      } else if (isDekE2ee) {
        if (!unlockedDek) throw new Error(t(locale, 'unlockToEdit'));
        outTitle = encryptItemField(unlockedDek, rec.id, `${targetId}:title`, outTitle);
        outPayload = encryptItemField(unlockedDek, rec.id, targetId, JSON.stringify(payloadObj));
      }

      if (itemId) {
        await apiFetch(`/recipients/${rec.id}/items/${targetId}`, {
          method: 'PUT',
          body: JSON.stringify({
            title: outTitle,
            payload: outPayload,
            include_in_email: rec.security_tier === 'silent_link' ? includeInEmail : false,
            split_part_b: rec.security_tier === 'split_channel' ? splitPartB : undefined,
          }),
        });
      } else {
        await apiFetch(`/recipients/${rec.id}/items`, {
          method: 'POST',
          body: JSON.stringify({
            id: targetId,
            item_type: 'letter',
            title: outTitle,
            payload: outPayload,
            include_in_email: rec.security_tier === 'silent_link' ? includeInEmail : false,
            split_part_b: rec.security_tier === 'split_channel' ? splitPartB : undefined,
          }),
        });
      }

      // If this letter belongs to a shared group, bump revision & sync ready siblings
      if (sharedGroup) {
        const nextRev = sharedGroup.current_revision + 1;
        const upserts: Array<{ recipient_id: string; item_id: string | null; synced_revision: number }> = [
          { recipient_id: rec.id, item_id: targetId, synced_revision: nextRev },
        ];
        const allRes = await apiFetch<{ recipients: SharingRecipientSummary[] }>('/recipients');
        for (const a of sharedGroup.assignments) {
          if (a.recipient_id === rec.id) continue;
          const summary = allRes.recipients.find((r) => r.id === a.recipient_id);
          if (!summary) continue;
          const wState = classifyRecipientForWrite(summary);
          if (wState === 'delivered' || wState === 'disabled') continue;
          if (!isWriteReady(wState)) {
            upserts.push({
              recipient_id: a.recipient_id,
              item_id: a.item_id,
              synced_revision: a.synced_revision,
            });
            continue;
          }
          let fullTarget = summary;
          if (summary.security_tier === 'e2ee_invite_xwing') {
            const det = await apiFetch<{ recipient: SharingRecipientSummary }>(`/recipients/${summary.id}`);
            fullTarget = det.recipient;
          }
          const siblingPayload = applyCoRecipientsToPayload(
            basePayload,
            sharedGroup.show_co_recipients,
            buildCoRecipientNames(memberList, fullTarget.id),
          );
          const savedId = await upsertItemForRecipient(
            fullTarget,
            'letter',
            title.trim(),
            siblingPayload,
            {
              existingItemId: a.item_id,
              includeInEmail: fullTarget.security_tier === 'silent_link' ? includeInEmail : false,
            },
          );
          upserts.push({
            recipient_id: a.recipient_id,
            item_id: savedId,
            synced_revision: nextRev,
          });
        }
        await apiFetch(`/shared-groups/${sharedGroup.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ bump_revision: true, upsert_assignments: upserts }),
        });
      }

      savedTitle = title;
      savedMarkdown = markdown;
      savedIncludeInEmail = includeInEmail;
      toast.success(t(locale, 'savedLabel'));
      navigate(`/recipients/${rec.id}`);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      saving = false;
    }
  }
</script>

<div class="w-full space-y-5">
  <!-- Clean Writing Room Top Bar -->
  <div class="flex flex-wrap items-center justify-between gap-3">
    <button type="button" class="btn btn-ghost btn-sm -ml-2" onclick={requestBack}>
      <ArrowLeft size={16} strokeWidth={1.85} aria-hidden="true" />
      <span>
        {rec ? tf(locale, 'backToEnvelope', { name: rec.name }) : t(locale, 'navRecipients')}
      </span>
    </button>

    {#if rec && !needsUnlock && !xwingCannotEdit}
      <div class="flex flex-wrap items-center gap-2">
        {#if itemId}
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            onclick={() =>
              rec &&
              void shareModal?.open(rec, {
                id: itemId,
                item_type: 'letter',
                title: title.trim(),
                shared_group: items.find((x) => x.id === itemId)?.shared_group ?? null,
              })}
          >
            <Share2 size={15} strokeWidth={1.85} aria-hidden="true" />
            <span>
              {sharedGroup && sharedGroup.assignments.length > 1
                ? tf(locale, 'sharedWithBadge', { n: sharedGroup.assignments.length - 1 })
                : t(locale, 'copyToBtn')}
            </span>
          </button>
        {/if}

        <button type="button" class="btn btn-secondary btn-sm" onclick={() => templateDialog?.showModal()}>
          <LayoutTemplate size={15} strokeWidth={1.85} aria-hidden="true" />
          <span>{t(locale, 'useTemplateBtn')}</span>
        </button>

        {#if isDirty}
          <span class="text-xs px-2" style="color: var(--warn)">{t(locale, 'unsavedChanges')}</span>
        {/if}

        <button
          type="button"
          class="btn btn-primary btn-sm"
          disabled={saving || !title.trim() || !markdown.trim()}
          onclick={() => void saveLetter()}
        >
          <Save size={15} strokeWidth={1.85} aria-hidden="true" />
          <span>{saving ? t(locale, 'saving') : t(locale, 'save')}</span>
        </button>
      </div>
    {/if}
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  {#if loading}
    <Skeleton variant="cards" lines={3} />
  {:else if !rec}
    <div class="card empty-state py-10">
      <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'loading')}</p>
    </div>
  {:else if xwingCannotEdit}
    <div class="card space-y-3" style="background-color: var(--surface-elevated)">
      <div class="flex items-center gap-2 font-semibold">
        <Lock size={16} strokeWidth={1.85} style="color: var(--accent)" aria-hidden="true" />
        <h1 class="text-base font-semibold">{t(locale, 'editLetter')}</h1>
      </div>
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'xwingEditReadOnlyNote')}</p>
      <div>
        <button type="button" class="btn btn-secondary btn-sm" onclick={requestBack}>{t(locale, 'back')}</button>
      </div>
    </div>
  {:else if needsUnlock}
    <!-- Gentle inline unlock after page reload (F5) -->
    <div class="card space-y-5 p-6 sm:p-8" style="background-color: var(--surface-elevated)">
      <div class="space-y-1.5">
        <div class="flex items-center gap-2">
          <Lock size={18} strokeWidth={1.85} style="color: var(--accent)" aria-hidden="true" />
          <h1 class="text-lg font-semibold">{t(locale, 'unlockBeforeWritingTitle')}</h1>
        </div>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
          {t(locale, 'unlockBeforeWritingDesc')}
        </p>
      </div>

      {#if rec.security_tier === 'split_channel'}
        <form class="flex flex-col sm:flex-row gap-2.5" onsubmit={unlockTier2}>
          <div class="flex-1">
            <PasswordInput id="le-t2-b" required {locale} bind:value={splitPartB} placeholder={t(locale, 'personalCodeLabel')} />
          </div>
          <button type="submit" class="btn btn-primary shrink-0">{t(locale, 'unlockEnvelope')}</button>
        </form>
      {:else if isE2eePass}
        <form class="flex flex-col sm:flex-row gap-2.5" onsubmit={unlockE2ee}>
          <div class="flex-1">
            <PasswordInput id="le-phrase" required {locale} bind:value={e2eePassphrase} placeholder={t(locale, 'secretPhrase')} />
          </div>
          <button type="submit" class="btn btn-primary shrink-0">{t(locale, 'unlockEnvelope')}</button>
        </form>
      {:else if isShamir && shamirEnv}
        <form class="space-y-4" onsubmit={unlockShamir}>
          <p class="text-sm font-medium">
            {tf(locale, 'shamirUnlockPrompt', { k: shamirEnv.threshold, n: shamirEnv.total_shares })}
          </p>
          <div class="grid gap-3 sm:grid-cols-2">
            {#each shamirInputs as _, i}
              {const st = $derived(shareStatus(shamirInputs[i], i))}
              <div class="card-muted space-y-1.5">
                <div class="flex items-center justify-between gap-2">
                  <label for="le-sh-{i}" class="field-label mb-0 text-xs">
                    {tf(locale, 'shamirShareCardTitle', { i: i + 1, n: shamirEnv.total_shares })}
                    {#if shamirEnv.share_hints?.[i]}
                      — {shamirEnv.share_hints[i]}
                    {/if}
                  </label>
                  {#if st}
                    <span class="text-xs font-medium" style="color: {st.ok ? 'var(--safe)' : 'var(--danger)'}">{st.label}</span>
                  {/if}
                </div>
                <textarea
                  id="le-sh-{i}"
                  rows="2"
                  class="font-mono text-xs"
                  placeholder="LSCT-S1-{shamirEnv.threshold}-…"
                  bind:value={shamirInputs[i]}
                ></textarea>
              </div>
            {/each}
          </div>
          <div class="flex flex-wrap gap-2">
            <button type="submit" class="btn btn-primary">{t(locale, 'shamirReconstructBtn')}</button>
            {#if shamirInputs.length < shamirEnv.total_shares}
              <button type="button" class="btn btn-secondary btn-sm" onclick={() => (shamirInputs = [...shamirInputs, ''])}>
                {t(locale, 'shamirAddShareBtn')}
              </button>
            {/if}
          </div>
        </form>
      {/if}
    </div>
  {:else}
    <!-- Serene Writing Room -->
    <form class="card p-6 sm:p-8 space-y-5" onsubmit={saveLetter}>
      <div class="space-y-3">
        <div>
          <label for="le-title" class="visually-hidden">{t(locale, 'title')}</label>
          <input
            id="le-title"
            type="text"
            class="writing-title-input"
            placeholder={t(locale, 'letterTitlePlaceholder')}
            required
            bind:value={title}
          />
        </div>

        <div class="flex flex-wrap items-center justify-between gap-3">
          <p class="text-xs m-0" style="color: var(--ink-muted)">
            {t(locale, 'letterEditorialHint')}
          </p>
          {#if rec.security_tier === 'silent_link'}
            <ToggleSwitch
              bind:checked={includeInEmail}
              label={t(locale, 'includeInEmailLabel')}
            />
          {/if}
        </div>
      </div>

      <MarkdownEditor
        {locale}
        id="le-md"
        fullHeight
        bind:mode
        placeholder={t(locale, 'letterPlaceholder')}
        required
        bind:value={markdown}
      />
    </form>
  {/if}
</div>

<!-- Guided Templates Gallery Dialog -->
<dialog bind:this={templateDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="le-tpl-dlg-title">
  <div class="dialog-header">
    <div>
      <h1 id="le-tpl-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'templatesModalTitle')}</h1>
      <p class="text-xs mt-0.5" style="color: var(--ink-muted)">{t(locale, 'templatesModalDesc')}</p>
    </div>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(templateDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body">
    <div class="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
      {#each templatesList as tpl}
        <button
          type="button"
          class="card-interactive text-left space-y-2.5 flex flex-col justify-between"
          onclick={() => applyTemplate(tpl)}
        >
          <div class="space-y-2">
            <span class="pill pill-accent text-[0.72rem]">{templateCategoryLabel(tpl.category)}</span>
            <h2 class="text-base font-bold leading-snug">{tpl.title}</h2>
            <p class="text-xs leading-relaxed" style="color: var(--ink-muted)">{tpl.summary}</p>
          </div>
        </button>
      {/each}
    </div>
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(templateDialog)}>{t(locale, 'close')}</button>
  </div>
</dialog>

<!-- Discard Unsaved Draft Confirmation Dialog -->
<dialog bind:this={discardDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="le-discard-title">
  <div class="dialog-header">
    <h1 id="le-discard-title" class="text-lg font-bold">{t(locale, 'discardDraftTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(discardDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body">
    <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'discardDraftBody')}</p>
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(discardDialog)}>
      {t(locale, 'keepWritingBtn')}
    </button>
    <button type="button" class="btn btn-danger w-full sm:w-auto" onclick={confirmDiscardAndLeave}>
      {t(locale, 'discardAndLeaveBtn')}
    </button>
  </div>
</dialog>

<ShareItemModal bind:this={shareModal} {locale} onChanged={load} />
