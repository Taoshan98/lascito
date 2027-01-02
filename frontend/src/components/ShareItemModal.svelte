<script lang="ts">
  import {
    Check,
    HardDrive,
    Lock,
    RefreshCw,
    Share2,
    Trash2,
    Unlink,
    X,
  } from '@lucide/svelte';
  import AlertBanner from './AlertBanner.svelte';
  import PasswordInput from './PasswordInput.svelte';
  import ToggleSwitch from './ToggleSwitch.svelte';
  import { apiFetch, formatBytes } from '../lib/api';
  import {
    decryptItemField,
    decryptLsct,
    unwrapDekWithPassphrase,
    type E2eePassphraseEnvelope,
  } from '../lib/crypto';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, tf, type Locale } from '../lib/i18n';
  import { formatTier } from '../lib/labels';
  import {
    getSessionDek,
    getSessionPartB,
    setSessionDek,
    setSessionPartB,
  } from '../lib/sessionKeys';
  import {
    applyCoRecipientsToPayload,
    buildCoRecipientNames,
    classifyRecipientForRead,
    classifyRecipientForWrite,
    encryptMediaBlobForRecipient,
    estimateCopyStorageBytes,
    fetchItemBlobBytes,
    findSyncSource,
    isWriteReady,
    uploadPreparedMedia,
    upsertItemForRecipient,
    type SharedGroupMeta,
    type SharedGroupView,
    type SharingRecipientSummary,
  } from '../lib/sharing';
  import { combineShares, SHAMIR_KEY_CHECK_VALUE, type ShamirThresholdEnvelope } from '../lib/shamir';
  import { toast } from '../lib/toast';

  export interface ShareableItemRef {
    id: string;
    item_type: 'letter' | 'managed_media' | 'external_ref';
    title: string;
    payload?: Record<string, unknown> | string;
    content_type?: string | null;
    plaintext_size?: number | null;
    include_in_email?: boolean;
    is_client_encrypted?: boolean;
    shared_group?: SharedGroupMeta | null;
  }

  let {
    locale,
    onChanged,
  }: {
    locale: Locale;
    onChanged: () => void | Promise<void>;
  } = $props();

  let dialog: HTMLDialogElement | undefined = $state();
  let unlinkDialog: HTMLDialogElement | undefined = $state();

  let sourceRec = $state<SharingRecipientSummary | null>(null);
  let sourceItem = $state<ShareableItemRef | null>(null);
  let allRecipients = $state<SharingRecipientSummary[]>([]);
  let group = $state<SharedGroupView | null>(null);

  let selectedIds = $state<Record<string, boolean>>({});
  let linkAsShared = $state(true);
  let showCoRecipients = $state(false);
  let busy = $state(false);
  let error = $state('');

  // Reactive counter to refresh RAM-key readiness checks after inline unlock
  let keyVersion = $state(0);

  // Inline unlock state
  let unlockTargetId = $state<string | null>(null);
  let unlockSecret = $state('');
  let unlockShares = $state<string[]>(['', '']);
  let unlockError = $state('');

  // Pending unlink vs remove confirmation
  let unlinkTarget = $state<{ id: string; name: string } | null>(null);

  let isSourceWriteOnly = $derived(sourceRec?.security_tier === 'e2ee_invite_xwing');
  let isAlreadyShared = $derived(Boolean(group));

  let otherRecipients = $derived(
    allRecipients.filter((r) => r.id !== sourceRec?.id),
  );

  let selectedTargets = $derived(
    otherRecipients.filter((r) => Boolean(selectedIds[r.id])),
  );

  let newCopyTargets = $derived(
    selectedTargets.filter((r) => !group?.assignments.some((a) => a.recipient_id === r.id)),
  );

  let estimatedExtraBytes = $derived.by(() => {
    if (!sourceItem || sourceItem.item_type !== 'managed_media') return 0;
    const sz = Number(sourceItem.plaintext_size ?? 0);
    return estimateCopyStorageBytes(sz, newCopyTargets.length);
  });

  function readiness(rec: SharingRecipientSummary) {
    void keyVersion;
    return classifyRecipientForWrite(rec, { getDek: getSessionDek, getPartB: getSessionPartB });
  }

  function assignmentFor(recId: string) {
    return group?.assignments.find((a) => a.recipient_id === recId) ?? null;
  }

  export async function open(
    rec: SharingRecipientSummary,
    item: ShareableItemRef,
  ) {
    error = '';
    unlockError = '';
    unlockTargetId = null;
    sourceRec = rec;
    sourceItem = item;
    selectedIds = {};
    group = null;
    linkAsShared = true;
    showCoRecipients = false;

    try {
      const [rRes, gRes] = await Promise.all([
        apiFetch<{ recipients: SharingRecipientSummary[] }>('/recipients'),
        apiFetch<{ groups: SharedGroupView[] }>('/shared-groups'),
      ]);
      allRecipients = rRes.recipients;

      const existingGroup =
        (item.shared_group?.id
          ? gRes.groups.find((g) => g.id === item.shared_group?.id)
          : gRes.groups.find((g) =>
              g.assignments.some((a) => a.recipient_id === rec.id && a.item_id === item.id),
            )) ?? null;
      group = existingGroup;

      if (existingGroup) {
        linkAsShared = true;
        showCoRecipients = existingGroup.show_co_recipients;
        const initSel: Record<string, boolean> = {};
        for (const a of existingGroup.assignments) {
          initSel[a.recipient_id] = true;
        }
        selectedIds = initSel;
      }
      keyVersion++;
      dialog?.showModal();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    }
  }

  async function ensureRecipientEnvelope(rec: SharingRecipientSummary): Promise<SharingRecipientSummary> {
    if (rec.key_envelope) return rec;
    const detail = await apiFetch<{ recipient: SharingRecipientSummary }>(`/recipients/${rec.id}`);
    allRecipients = allRecipients.map((r) => (r.id === rec.id ? { ...r, ...detail.recipient } : r));
    return { ...rec, ...detail.recipient };
  }

  async function startInlineUnlock(rec: SharingRecipientSummary) {
    unlockError = '';
    unlockSecret = '';
    const full = await ensureRecipientEnvelope(rec);
    if (full.security_tier === 'shamir_threshold') {
      const env = full.key_envelope as unknown as ShamirThresholdEnvelope;
      const k = Math.max(2, Number(env?.threshold) || 2);
      unlockShares = Array.from({ length: k }, () => '');
    }
    unlockTargetId = rec.id;
  }

  async function submitInlineUnlock(e: SubmitEvent, rec: SharingRecipientSummary) {
    e.preventDefault();
    unlockError = '';
    try {
      const full = await ensureRecipientEnvelope(rec);
      if (full.security_tier === 'split_channel') {
        const pb = unlockSecret.trim();
        const res = await apiFetch<{ recipient: { tier2_unlocked?: boolean } }>(`/recipients/${full.id}`, {
          headers: { 'X-Part-B': pb },
        });
        if (!res.recipient.tier2_unlocked) throw new Error(t(locale, 'invalidSecretPhrase'));
        setSessionPartB(full.id, pb);
      } else if (full.security_tier === 'e2ee_passphrase') {
        const env = full.key_envelope as unknown as E2eePassphraseEnvelope;
        const dek = await unwrapDekWithPassphrase(unlockSecret, full.id, env);
        setSessionDek(full.id, dek);
      } else if (full.security_tier === 'shamir_threshold') {
        const env = full.key_envelope as unknown as ShamirThresholdEnvelope;
        const dek = combineShares(unlockShares);
        if (env.key_check) {
          const check = decryptItemField(dek, full.id, 'shamir:verify', env.key_check);
          if (check !== SHAMIR_KEY_CHECK_VALUE) throw new Error(t(locale, 'wrongKeyOrPhrase'));
        }
        setSessionDek(full.id, dek);
      }
      unlockTargetId = null;
      unlockSecret = '';
      keyVersion++;
      toast.success(t(locale, 'envelopeUnlocked'));
    } catch (err) {
      unlockError = err instanceof Error ? err.message : t(locale, 'invalidSecretPhrase');
    }
  }

  async function loadDecryptedSource(
    fromRec?: SharingRecipientSummary,
    fromItemId?: string,
  ): Promise<{
    title: string;
    payloadObj: Record<string, unknown>;
    mediaBytes?: Uint8Array;
    filename?: string;
    contentType?: string;
    includeInEmail: boolean;
  }> {
    const activeRec = fromRec ?? sourceRec;
    const activeItemId = fromItemId ?? sourceItem?.id;
    if (!activeRec || !activeItemId) throw new Error('Missing source item');
    const pb = getSessionPartB(activeRec.id);
    const headers: Record<string, string> = {};
    if (pb) headers['X-Part-B'] = pb;
    const detail = await apiFetch<{
      recipient: SharingRecipientSummary;
      items: Array<{
        id: string;
        item_type: 'letter' | 'managed_media' | 'external_ref';
        title: unknown;
        payload: unknown;
        content_type?: string | null;
        include_in_email?: boolean;
        is_client_encrypted: boolean;
      }>;
    }>(`/recipients/${activeRec.id}`, { headers });
    const raw = detail.items.find((i) => i.id === activeItemId);
    if (!raw) throw new Error(t(locale, 'protectedContent'));

    let title = '';
    let payloadObj: Record<string, unknown> = {};
    if (!raw.is_client_encrypted) {
      title = String(raw.title ?? '');
      payloadObj =
        typeof raw.payload === 'object' && raw.payload !== null
          ? { ...(raw.payload as Record<string, unknown>) }
          : {};
    } else if (activeRec.security_tier === 'e2ee_passphrase' || activeRec.security_tier === 'shamir_threshold') {
      const dek = getSessionDek(activeRec.id);
      if (!dek) throw new Error(t(locale, 'unlockToEdit'));
      title = decryptItemField(dek, activeRec.id, `${raw.id}:title`, String(raw.title));
      payloadObj = JSON.parse(decryptItemField(dek, activeRec.id, raw.id, String(raw.payload))) as Record<string, unknown>;
    } else {
      throw new Error(t(locale, 'shareSourceReadOnlyNotice'));
    }

    if (raw.item_type === 'managed_media') {
      const blobRes = await fetchItemBlobBytes(activeRec.id, raw.id, pb);
      let mediaBytes = blobRes.bytes;
      if (blobRes.isClientEncrypted) {
        const dek = getSessionDek(activeRec.id);
        if (!dek) throw new Error(t(locale, 'unlockToEdit'));
        mediaBytes = decryptLsct(dek, activeRec.id, raw.id, blobRes.bytes);
      }
      const filename = String(payloadObj.filename ?? title ?? 'file.bin');
      const contentType = String(payloadObj.content_type ?? raw.content_type ?? blobRes.contentType ?? 'application/octet-stream');
      return { title, payloadObj, mediaBytes, filename, contentType, includeInEmail: false };
    }

    return {
      title,
      payloadObj,
      includeInEmail: Boolean(raw.include_in_email),
    };
  }

  function handleToggleRecipient(rec: SharingRecipientSummary, checked: boolean) {
    const existing = assignmentFor(rec.id);
    if (!checked && existing && group && rec.id !== sourceRec?.id) {
      unlinkTarget = { id: rec.id, name: rec.name };
      unlinkDialog?.showModal();
      return;
    }
    selectedIds = { ...selectedIds, [rec.id]: checked };
  }

  async function confirmUnlinkChoice(mode: 'unlink' | 'remove') {
    if (!group || !unlinkTarget) return;
    busy = true;
    error = '';
    try {
      const target = unlinkTarget;
      const res = await apiFetch<{ group_deleted: boolean }>(
        `/shared-groups/${group.id}/assignments/${target.id}?mode=${mode}`,
        { method: 'DELETE' },
      );
      await closeDialog(unlinkDialog);
      unlinkTarget = null;
      selectedIds = { ...selectedIds, [target.id]: false };
      if (res.group_deleted) {
        group = null;
      } else {
        group = {
          ...group,
          assignments: group.assignments.filter((a) => a.recipient_id !== target.id),
        };
      }
      toast.success(t(locale, 'savedLabel'));
      await onChanged();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function handleSubmit() {
    if (!sourceRec || !sourceItem || busy) return;
    error = '';
    busy = true;
    try {
      const activeSourceRead = classifyRecipientForRead(sourceRec, {
        getDek: getSessionDek,
        getPartB: getSessionPartB,
      });
      if (activeSourceRead === 'write_only') {
        throw new Error(t(locale, 'shareSourceReadOnlyNotice'));
      }
      if (activeSourceRead === 'needs_unlock') {
        throw new Error(t(locale, 'shareNeedSiblingUnlock'));
      }

      const targets = selectedTargets;
      if (!group && targets.length === 0) {
        await closeDialog(dialog);
        return;
      }

      // Build members list (source + selected targets) for optional co_recipients names-only embedding
      const memberList = [
        { id: sourceRec.id, name: sourceRec.name },
        ...targets.map((r) => ({ id: r.id, name: r.name })),
      ];

      // Fast server-side path when source & all targets are Tier 1 and not linking as shared group
      const allTier1 =
        sourceRec.security_tier === 'silent_link' &&
        targets.every((r) => r.security_tier === 'silent_link');

      let copiedOrSynced = 0;

      if (!linkAsShared && !group && allTier1) {
        const coNamesMap: Record<string, string[]> = {};
        if (showCoRecipients) {
          for (const tr of targets) {
            coNamesMap[tr.id] = buildCoRecipientNames(memberList, tr.id);
          }
        }
        const res = await apiFetch<{ copied: Array<{ recipient_id: string; item_id: string }> }>(
          `/recipients/${sourceRec.id}/items/${sourceItem.id}/copy`,
          {
            method: 'POST',
            body: JSON.stringify({
              target_recipient_ids: targets.map((r) => r.id),
              show_co_recipients: showCoRecipients,
              co_recipient_names: showCoRecipients ? coNamesMap : undefined,
            }),
          },
        );
        copiedOrSynced = res.copied.length;
        await closeDialog(dialog);
        toast.success(tf(locale, 'shareCopyDone', { n: copiedOrSynced }));
        await onChanged();
        return;
      }

      // Full multi-tier path (supports Tier 1, 2, 3a, 3b X-Wing write-only target, 4 Shamir)
      const decrypted = await loadDecryptedSource();

      // Update group first if toggling show_co_recipients or already linked
      let activeGroupId = group?.id ?? null;
      let targetRev = group?.current_revision ?? 1;
      const showCoChanged = group ? group.show_co_recipients !== showCoRecipients : false;

      const assignmentsToSave: Array<{
        recipient_id: string;
        item_id: string | null;
        synced_revision: number;
      }> = [];

      // If co-recipient display toggled ON/OFF, re-encrypt source too
      if (group && showCoChanged) {
        targetRev = group.current_revision + 1;
        const srcCoNames = buildCoRecipientNames(memberList, sourceRec.id);
        if (sourceItem.item_type === 'managed_media' && decrypted.mediaBytes) {
          const prepSrc = encryptMediaBlobForRecipient(
            sourceRec,
            sourceItem.id,
            decrypted.title,
            decrypted.filename ?? decrypted.title,
            decrypted.contentType ?? 'application/octet-stream',
            decrypted.mediaBytes,
            showCoRecipients ? srcCoNames : undefined,
          );
          await uploadPreparedMedia(
            sourceRec.id,
            sourceItem.id,
            decrypted.filename ?? decrypted.title,
            decrypted.contentType ?? 'application/octet-stream',
            prepSrc,
            sourceItem.id,
          );
        } else if (sourceItem.item_type !== 'managed_media') {
          const p = applyCoRecipientsToPayload(decrypted.payloadObj, showCoRecipients, srcCoNames);
          await upsertItemForRecipient(sourceRec, sourceItem.item_type, decrypted.title, p, {
            existingItemId: sourceItem.id,
            includeInEmail: decrypted.includeInEmail,
          });
        }
        assignmentsToSave.push({
          recipient_id: sourceRec.id,
          item_id: sourceItem.id,
          synced_revision: targetRev,
        });
      }

      for (const rawTarget of targets) {
        const existingA = assignmentFor(rawTarget.id);
        const wState = readiness(rawTarget);
        if (wState === 'delivered' || wState === 'disabled') continue;

        if (!isWriteReady(wState)) {
          // Record pending assignment (NO placeholder row in envelope_items!)
          if (linkAsShared || group) {
            assignmentsToSave.push({
              recipient_id: rawTarget.id,
              item_id: existingA?.item_id ?? null,
              synced_revision: existingA?.synced_revision ?? 0,
            });
          }
          continue;
        }

        // Only re-copy existing assignment when show_co_recipients changed or it was lagging
        if (existingA && existingA.item_id && existingA.synced_revision >= targetRev && !showCoChanged) {
          continue;
        }

        const fullTarget = await ensureRecipientEnvelope(rawTarget);
        const coNames = buildCoRecipientNames(memberList, fullTarget.id);
        const newItemId = existingA?.item_id ?? crypto.randomUUID();

        if (sourceItem.item_type === 'managed_media' && decrypted.mediaBytes) {
          const prep = encryptMediaBlobForRecipient(
            fullTarget,
            newItemId,
            decrypted.title,
            decrypted.filename ?? decrypted.title,
            decrypted.contentType ?? 'application/octet-stream',
            decrypted.mediaBytes,
            showCoRecipients ? coNames : undefined,
          );
          const uploaded = await uploadPreparedMedia(
            fullTarget.id,
            newItemId,
            decrypted.filename ?? decrypted.title,
            decrypted.contentType ?? 'application/octet-stream',
            prep,
            existingA?.item_id ?? null,
          );
          assignmentsToSave.push({
            recipient_id: fullTarget.id,
            item_id: uploaded.item_id,
            synced_revision: targetRev,
          });
        } else if (sourceItem.item_type !== 'managed_media') {
          const targetPayload = applyCoRecipientsToPayload(
            decrypted.payloadObj,
            showCoRecipients,
            coNames,
          );
          const savedId = await upsertItemForRecipient(
            fullTarget,
            sourceItem.item_type,
            decrypted.title,
            targetPayload,
            {
              existingItemId: existingA?.item_id ?? null,
              includeInEmail: fullTarget.security_tier === 'silent_link' ? decrypted.includeInEmail : false,
            },
          );
          assignmentsToSave.push({
            recipient_id: fullTarget.id,
            item_id: savedId,
            synced_revision: targetRev,
          });
        }
        copiedOrSynced++;
      }

      if (linkAsShared || activeGroupId) {
        if (!activeGroupId) {
          const created = await apiFetch<{ id: string }>('/shared-groups', {
            method: 'POST',
            body: JSON.stringify({
              source_recipient_id: sourceRec.id,
              source_item_id: sourceItem.id,
              show_co_recipients: showCoRecipients,
              assignments: assignmentsToSave,
            }),
          });
          activeGroupId = created.id;
        } else {
          await apiFetch(`/shared-groups/${activeGroupId}`, {
            method: 'PATCH',
            body: JSON.stringify({
              show_co_recipients: showCoRecipients,
              upsert_assignments: assignmentsToSave,
            }),
          });
        }
      }

      await closeDialog(dialog);
      toast.success(
        copiedOrSynced > 0
          ? tf(locale, 'shareCopyDone', { n: copiedOrSynced })
          : t(locale, 'savedLabel'),
      );
      await onChanged();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function syncSinglePending(rec: SharingRecipientSummary) {
    if (!group || !sourceRec || !sourceItem) return;
    error = '';
    busy = true;
    try {
      const src = findSyncSource(group, rec.id, {
        getDek: getSessionDek,
        getPartB: getSessionPartB,
      });
      if (src.kind === 'all_write_only') throw new Error(t(locale, 'shareAllWriteOnlyErr'));
      if (src.kind === 'needs_unlock') throw new Error(t(locale, 'shareNeedSiblingUnlock'));
      if (src.kind !== 'ready') throw new Error(t(locale, 'shareNeedSiblingUnlock'));

      // Fast Tier 1 -> Tier 1 sync when chosen up-to-date sibling is Tier 1
      if (rec.security_tier === 'silent_link' && src.via === 'server') {
        await apiFetch(`/shared-groups/${group.id}/assignments/${rec.id}/sync`, {
          method: 'POST',
          body: JSON.stringify({ source_recipient_id: src.assignment.recipient_id }),
        });
      } else {
        const fullTarget = await ensureRecipientEnvelope(rec);
        if (!isWriteReady(readiness(fullTarget))) {
          await startInlineUnlock(fullTarget);
          busy = false;
          return;
        }

        const siblingRec: SharingRecipientSummary = allRecipients.find(
          (r) => r.id === src.assignment.recipient_id,
        ) ?? {
          id: src.assignment.recipient_id,
          name: src.assignment.recipient_name,
          security_tier: src.assignment.security_tier,
          status: src.assignment.recipient_status,
          has_xwing_pubkey: src.assignment.has_xwing_pubkey,
        };
        const decrypted = await loadDecryptedSource(
          siblingRec,
          src.assignment.item_id ?? undefined,
        );
        const existingA = assignmentFor(fullTarget.id);
        const coNames = buildCoRecipientNames(
          group.assignments.map((a) => ({ id: a.recipient_id, name: a.recipient_name })),
          fullTarget.id,
        );
        const newItemId = existingA?.item_id ?? crypto.randomUUID();
        let savedId = newItemId;
        if (sourceItem.item_type === 'managed_media' && decrypted.mediaBytes) {
          const prep = encryptMediaBlobForRecipient(
            fullTarget,
            newItemId,
            decrypted.title,
            decrypted.filename ?? decrypted.title,
            decrypted.contentType ?? 'application/octet-stream',
            decrypted.mediaBytes,
            group.show_co_recipients ? coNames : undefined,
          );
          const up = await uploadPreparedMedia(
            fullTarget.id,
            newItemId,
            decrypted.filename ?? decrypted.title,
            decrypted.contentType ?? 'application/octet-stream',
            prep,
            existingA?.item_id ?? null,
          );
          savedId = up.item_id;
        } else if (sourceItem.item_type !== 'managed_media') {
          const p = applyCoRecipientsToPayload(
            decrypted.payloadObj,
            group.show_co_recipients,
            coNames,
          );
          savedId = await upsertItemForRecipient(
            fullTarget,
            sourceItem.item_type,
            decrypted.title,
            p,
            {
              existingItemId: existingA?.item_id ?? null,
              includeInEmail: fullTarget.security_tier === 'silent_link' ? decrypted.includeInEmail : false,
            },
          );
        }
        await apiFetch(`/shared-groups/${group.id}`, {
          method: 'PATCH',
          body: JSON.stringify({
            upsert_assignments: [
              {
                recipient_id: fullTarget.id,
                item_id: savedId,
                synced_revision: group.current_revision,
              },
            ],
          }),
        });
      }

      const gRes = await apiFetch<{ groups: SharedGroupView[] }>('/shared-groups');
      group = gRes.groups.find((g) => g.id === group?.id) ?? null;
      toast.success(t(locale, 'shareSyncDone'));
      await onChanged();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<dialog bind:this={dialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="share-dlg-title">
  <div class="dialog-header">
    <div class="flex items-center gap-3 min-w-0">
      <span
        class="inline-flex h-9 w-9 items-center justify-center rounded-xl shrink-0"
        style="background-color: var(--accent-soft); color: var(--accent)"
        aria-hidden="true"
      >
        <Share2 size={17} strokeWidth={1.85} />
      </span>
      <div class="min-w-0">
        <h1 id="share-dlg-title" class="text-base sm:text-lg font-semibold leading-tight truncate">
          {t(locale, 'shareModalTitle')}
        </h1>
        {#if sourceItem}
          <p class="text-xs truncate mt-0.5" style="color: var(--ink-muted)">{sourceItem.title}</p>
        {/if}
      </div>
    </div>
    <button type="button" class="btn btn-ghost btn-icon shrink-0" aria-label={t(locale, 'close')} onclick={() => closeDialog(dialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body space-y-5">
    <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'shareModalDesc')}</p>

    {#if isSourceWriteOnly}
      <AlertBanner kind="warning" message={t(locale, 'shareSourceReadOnlyNotice')} {locale} />
    {/if}

    {#if error}
      <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
    {/if}

    {#if otherRecipients.length === 0}
      <p class="text-sm py-6 text-center" style="color: var(--ink-muted)">{t(locale, 'shareNoOtherRecipients')}</p>
    {:else}
      <div class="space-y-3">
        <h2 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--ink-muted)">
          {t(locale, 'shareSelectTargets')}
        </h2>
        <div class="rounded-xl border divide-y divide-[var(--border)] overflow-hidden" style="border-color: var(--border); background-color: var(--card)">
          {#each otherRecipients as r (r.id)}
            {const wState = $derived(readiness(r))}
            {const assign = $derived(assignmentFor(r.id))}
            {const tierInfo = $derived(formatTier(r.security_tier, locale))}
            {const checked = $derived(Boolean(selectedIds[r.id]))}
            <div class="p-3.5 sm:px-4 space-y-2.5">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <label class="flex items-start gap-3 min-w-0 flex-1 cursor-pointer">
                  <input
                    type="checkbox"
                    class="mt-1 h-4 w-4 accent-[var(--accent)]"
                    checked={checked}
                    disabled={wState === 'delivered' || (isSourceWriteOnly && !checked)}
                    onchange={(e) => handleToggleRecipient(r, (e.currentTarget as HTMLInputElement).checked)}
                  />
                  <span class="min-w-0 space-y-0.5">
                    <span class="block text-sm font-semibold truncate">{r.name}</span>
                    <span class="block text-xs" style="color: var(--ink-muted)">
                      {tierInfo.name}
                      {#if wState === 'delivered'} · {t(locale, 'shareDeliveredNote')}
                      {:else if wState === 'disabled'} · {t(locale, 'shareDisabledNote')}
                      {:else if wState === 'pending_invite'} · {t(locale, 'sharePendingInviteNote')}
                      {:else if wState === 'needs_unlock'} · {t(locale, 'shareLockedNote')}
                      {:else if wState === 'ready_xwing'} · {t(locale, 'shareWriteOnlyNote')}
                      {/if}
                    </span>
                  </span>
                </label>

                <div class="flex items-center gap-2 shrink-0">
                  {#if assign?.pending && !isSourceWriteOnly}
                    <button
                      type="button"
                      class="btn btn-secondary btn-sm"
                      disabled={busy}
                      onclick={() => void syncSinglePending(r)}
                    >
                      <RefreshCw size={13} strokeWidth={1.9} aria-hidden="true" />
                      <span>{t(locale, 'shareSyncNowBtn')}</span>
                    </button>
                  {:else if assign && !assign.pending}
                    <span class="inline-flex items-center gap-1 text-xs font-medium" style="color: var(--safe)">
                      <Check size={13} strokeWidth={2.2} aria-hidden="true" />
                      <span>v{assign.synced_revision}</span>
                    </span>
                  {/if}

                  {#if wState === 'needs_unlock' && unlockTargetId !== r.id}
                    <button type="button" class="btn btn-ghost btn-sm" onclick={() => void startInlineUnlock(r)}>
                      <Lock size={13} strokeWidth={1.9} aria-hidden="true" />
                      <span>{t(locale, 'shareUnlockInlineBtn')}</span>
                    </button>
                  {/if}
                </div>
              </div>

              {#if unlockTargetId === r.id}
                <form
                  class="rounded-xl p-3 space-y-2.5"
                  style="background-color: var(--card-muted)"
                  onsubmit={(e) => void submitInlineUnlock(e, r)}
                >
                  {#if unlockError}
                    <p class="text-xs font-medium" style="color: var(--danger)">{unlockError}</p>
                  {/if}
                  {#if r.security_tier === 'shamir_threshold'}
                    <div class="grid gap-2 sm:grid-cols-2">
                      {#each unlockShares as _, idx}
                        <textarea
                          rows="2"
                          class="font-mono text-xs"
                          placeholder="LSCT-S1-…"
                          bind:value={unlockShares[idx]}
                        ></textarea>
                      {/each}
                    </div>
                  {:else}
                    <PasswordInput
                      id="sh-unlk-{r.id}"
                      required
                      {locale}
                      placeholder={r.security_tier === 'split_channel' ? t(locale, 'personalCodeLabel') : t(locale, 'secretPhrase')}
                      bind:value={unlockSecret}
                    />
                  {/if}
                  <div class="flex justify-end gap-2">
                    <button type="button" class="btn btn-ghost btn-sm" onclick={() => (unlockTargetId = null)}>
                      {t(locale, 'cancel')}
                    </button>
                    <button type="submit" class="btn btn-primary btn-sm">{t(locale, 'shareUnlockInlineBtn')}</button>
                  </div>
                </form>
              {/if}
            </div>
          {/each}
        </div>
      </div>

      <div class="space-y-3 pt-1">
        {#if !isAlreadyShared}
          <ToggleSwitch
            bind:checked={linkAsShared}
            label={t(locale, 'shareModeLabel')}
            hint={t(locale, 'shareModeHint')}
          />
        {/if}
        <ToggleSwitch
          bind:checked={showCoRecipients}
          label={t(locale, 'showCoRecipientsLabel')}
          hint={t(locale, 'showCoRecipientsHint')}
        />
      </div>

      {#if sourceItem?.item_type === 'managed_media' && estimatedExtraBytes > 0}
        <div
          class="rounded-xl p-3.5 flex items-start gap-2.5 text-xs leading-relaxed"
          style="background-color: var(--warn-soft); color: var(--warn); border: 1px solid color-mix(in oklab, var(--warn) 24%, transparent)"
        >
          <HardDrive size={15} strokeWidth={1.9} class="shrink-0 mt-0.5" aria-hidden="true" />
          <span>
            {tf(locale, 'shareStorageWarning', {
              size: formatBytes(sourceItem.plaintext_size ?? 0),
              n: newCopyTargets.length,
              total: formatBytes(estimatedExtraBytes),
            })}
          </span>
        </div>
      {/if}
    {/if}
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(dialog)}>
      {t(locale, 'cancel')}
    </button>
    {#if otherRecipients.length > 0 && !isSourceWriteOnly}
      <button
        type="button"
        class="btn btn-primary w-full sm:w-auto"
        disabled={busy || (!group && selectedTargets.length === 0)}
        onclick={() => void handleSubmit()}
      >
        <Share2 size={15} strokeWidth={1.9} aria-hidden="true" />
        <span>{busy ? t(locale, 'saving') : group || linkAsShared ? t(locale, 'shareApplyBtn') : t(locale, 'shareCopySubmitBtn')}</span>
      </button>
    {/if}
  </div>
</dialog>

<!-- Explicit Unlink vs Remove confirmation dialog -->
<dialog bind:this={unlinkDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="unlink-dlg-title">
  <div class="dialog-header">
    <h1 id="unlink-dlg-title" class="text-lg font-bold">{t(locale, 'shareUnlinkTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(unlinkDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>
  <div class="dialog-body space-y-4">
    <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
      {tf(locale, 'shareUnlinkDesc', { name: unlinkTarget?.name ?? '' })}
    </p>
    <div class="grid gap-2.5">
      <!-- svelte-ignore a11y_autofocus -->
      <button
        type="button"
        class="card-interactive text-left flex items-start gap-3 p-3.5"
        autofocus
        disabled={busy}
        onclick={() => void confirmUnlinkChoice('unlink')}
      >
        <Unlink size={17} strokeWidth={1.85} class="mt-0.5 shrink-0" style="color: var(--accent)" aria-hidden="true" />
        <span class="space-y-0.5">
          <span class="block text-sm font-semibold">{t(locale, 'shareUnlinkOnlyBtn')}</span>
          <span class="block text-xs" style="color: var(--ink-muted)">{t(locale, 'shareUnlinkOnlyHint')}</span>
        </span>
      </button>
      <button
        type="button"
        class="card-interactive text-left flex items-start gap-3 p-3.5"
        style="border-color: color-mix(in oklab, var(--danger) 35%, transparent)"
        disabled={busy}
        onclick={() => void confirmUnlinkChoice('remove')}
      >
        <Trash2 size={17} strokeWidth={1.85} class="mt-0.5 shrink-0" style="color: var(--danger)" aria-hidden="true" />
        <span class="space-y-0.5">
          <span class="block text-sm font-semibold" style="color: var(--danger)">{t(locale, 'shareRemoveCopyBtn')}</span>
          <span class="block text-xs" style="color: var(--ink-muted)">{t(locale, 'shareRemoveCopyHint')}</span>
        </span>
      </button>
    </div>
  </div>
  <div class="dialog-footer">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(unlinkDialog)}>
      {t(locale, 'cancel')}
    </button>
  </div>
</dialog>
