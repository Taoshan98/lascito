<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Archive,
    ArrowDown,
    ArrowLeft,
    ArrowUp,
    CircleAlert,
    CircleCheck,
    Clock,
    Eye,
    FileText,
    Image,
    LayoutTemplate,
    Link2,
    LoaderCircle,
    Lock,
    Mail,
    Mic,
    Pencil,
    Plus,
    RefreshCw,
    Search,
    Share2,
    Trash2,
    Upload,
    User,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import MediaRecorderModal from '../components/MediaRecorderModal.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import ShareItemModal from '../components/ShareItemModal.svelte';
  import Skeleton from '../components/Skeleton.svelte';
  import ToggleSwitch from '../components/ToggleSwitch.svelte';
  import { apiFetch, formatBytes, uploadFormDataWithProgress } from '../lib/api';
  import { toast } from '../lib/toast';
  import {
    decryptItemField,
    encryptItemField,
    encryptLsct,
    randomBytes,
    unwrapDekWithPassphrase,
    wrapItemDekWithXWing,
    type E2eePassphraseEnvelope,
  } from '../lib/crypto';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { SUPPORTED_LOCALES, t, tf, type Locale } from '../lib/i18n';
  import { formatItemType, formatRecipientStatus, formatTier, initials } from '../lib/labels';
  import {
    getSessionDek,
    getSessionPartB,
    setSessionDek,
    setSessionPartB,
  } from '../lib/sessionKeys';
  import { combineShares, parseShare, SHAMIR_KEY_CHECK_VALUE, type ShamirThresholdEnvelope } from '../lib/shamir';
  import { getEnvelopeTemplates, type EnvelopeTemplate } from '../lib/templates';
  import {
    applyCoRecipientsToPayload,
    buildCoRecipientNames,
    classifyRecipientForWrite,
    findSyncSource,
    isWriteReady,
    upsertItemForRecipient,
    type SharedGroupMeta,
    type SharedGroupView,
    type SharingRecipientSummary,
  } from '../lib/sharing';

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
    include_in_email?: boolean;
    is_client_encrypted: boolean;
    shared_group?: SharedGroupMeta | null;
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
    has_pin?: boolean;
    tier2_unlocked?: boolean;
    active_portal_tokens?: number;
    intro_message?: string | null;
    key_envelope: Record<string, unknown>;
  }

  let rec = $state<RecipientDetail | null>(null);
  let items = $state<Item[]>([]);
  let sharedGroups = $state<SharedGroupView[]>([]);
  let itemSearch = $state('');
  let itemTypeFilter = $state('all');
  let error = $state('');
  let feedback = $state('');
  let busy = $state(false);
  interface UploadQueueItem {
    id: string;
    name: string;
    file: Blob;
    contentType: string;
    size: number;
    status: 'pending' | 'encrypting' | 'uploading' | 'done' | 'error' | 'cancelled';
    percent: number;
    loaded: number;
    total: number;
    error?: string;
  }

  let uploading = $state(false);
  let uploadQueue = $state<UploadQueueItem[]>([]);
  let uploadCurrentIndex = $state(0);
  let uploadAbort: AbortController | null = null;
  let uploadCancelRequested = false;
  let dragDepth = $state(0);
  let isDragging = $derived(dragDepth > 0);

  // Transient client-side unlocking material (never persisted on server!)
  let e2eePassphrase = $state('');
  let unlockedDek = $state<Uint8Array | null>(null);
  let splitPartB = $state('');
  let tier2Unlocked = $state(false);
  let inviteUrl = $state('');
  let shamirInputs = $state<string[]>(['', '']);

  // Dialog refs
  let refDialog: HTMLDialogElement | undefined = $state();
  let editRecDialog: HTMLDialogElement | undefined = $state();
  let deleteRecDialog: HTMLDialogElement | undefined = $state();
  let templateDialog: HTMLDialogElement | undefined = $state();
  let recorderModal: { open: () => Promise<void> } | undefined = $state();
  let shareModal: { open: (r: SharingRecipientSummary, item: { id: string; item_type: 'letter' | 'managed_media' | 'external_ref'; title: string; payload?: Record<string, unknown> | string; content_type?: string | null; plaintext_size?: number | null; include_in_email?: boolean; is_client_encrypted?: boolean; shared_group?: SharedGroupMeta | null }) => Promise<void> } | undefined = $state();

  let templatesList = $derived(getEnvelopeTemplates(locale));

  // Note / link state (create & edit)
  let editingRefId = $state<string | null>(null);
  let refTitle = $state('');
  let refUrl = $state('');
  let refNotes = $state('');
  let refSecret = $state('');
  let refIncludeEmail = $state(false);

  // Edit recipient state
  let editRecTab = $state<'general' | 'delivery'>('general');
  let editName = $state('');
  let editEmail = $state('');
  let editLocale = $state<Locale>('it');
  let editDeliveryMode = $state<'portal' | 'email_direct'>('portal');
  let editDelay = $state(0);
  let editIntro = $state('');
  let editPin = $state('');
  let removePinFlag = $state(false);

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
  let hasDeliveryTab = $derived(
    Boolean(rec && (rec.security_tier === 'silent_link' || (rec.active_portal_tokens ?? 0) > 0)),
  );
  let canEditIntro = $derived.by(() => {
    if (!rec) return false;
    if (rec.security_tier === 'silent_link') return true;
    if (rec.security_tier === 'split_channel') return tier2Unlocked;
    if (isDekE2ee) return Boolean(unlockedDek);
    if (isXWing) return Boolean(xwingPubkey);
    return false;
  });

  async function load(withPartB?: string) {
    try {
      const headers: Record<string, string> = {};
      const pb = (withPartB ?? getSessionPartB(recipientId) ?? (tier2Unlocked ? splitPartB : '')).trim();
      if (pb) {
        headers['X-Part-B'] = pb;
        if (!splitPartB) splitPartB = pb;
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
      sharedGroups = gRes.groups;
      tier2Unlocked = Boolean(res.recipient.tier2_unlocked);
      if (tier2Unlocked && pb) {
        setSessionPartB(res.recipient.id, pb);
      }
      if (
        res.recipient.security_tier === 'e2ee_passphrase' ||
        res.recipient.security_tier === 'shamir_threshold'
      ) {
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
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(() => void load());

  async function unlockTier2(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    feedback = '';
    const trimmed = splitPartB.trim();
    await load(trimmed);
    if (tier2Unlocked) {
      setSessionPartB(recipientId, trimmed);
      feedback = t(locale, 'envelopeUnlocked');
    } else {
      error = t(locale, 'invalidSecretPhrase');
    }
  }

  async function unlockE2eeForEditing(e: SubmitEvent) {
    e.preventDefault();
    if (!rec) return;
    error = '';
    feedback = '';
    try {
      const env = rec.key_envelope as unknown as E2eePassphraseEnvelope;
      const dek = await unwrapDekWithPassphrase(e2eePassphrase, rec.id, env);
      unlockedDek = dek;
      setSessionDek(rec.id, dek);
      e2eePassphrase = '';
      feedback = t(locale, 'envelopeUnlocked');
    } catch {
      error = t(locale, 'invalidSecretPhrase');
    }
  }

  function unlockShamirForEditing(e: SubmitEvent) {
    e.preventDefault();
    if (!rec || !shamirEnv) return;
    error = '';
    feedback = '';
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
      feedback = t(locale, 'envelopeUnlocked');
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

  function decodeItem(item: Item): { title: string; payload: Record<string, unknown> } | null {
    if (!rec) return null;
    if (!item.is_client_encrypted) {
      if (rec.security_tier === 'split_channel' && !tier2Unlocked) return null;
      return {
        title: String(item.title ?? ''),
        payload: typeof item.payload === 'object' && item.payload !== null ? item.payload : {},
      };
    }
    if (!isDekE2ee || !unlockedDek || typeof item.title !== 'string' || typeof item.payload !== 'string') return null;
    try {
      const title = decryptItemField(unlockedDek, rec.id, `${item.id}:title`, item.title);
      const payload = JSON.parse(decryptItemField(unlockedDek, rec.id, item.id, item.payload)) as Record<string, unknown>;
      return { title, payload };
    } catch {
      return null;
    }
  }

  function canEditItem(item: Item): boolean {
    if (!rec || item.item_type === 'managed_media') return false;
    if (rec.security_tier === 'silent_link') return true;
    if (rec.security_tier === 'split_channel') return tier2Unlocked;
    return isDekE2ee && Boolean(unlockedDek);
  }

  function openNewLetter() {
    if (!rec) return;
    navigate(`/recipients/${rec.id}/letter/new`);
  }

  async function applyTemplate(tpl: EnvelopeTemplate) {
    if (!rec) return;
    await closeDialog(templateDialog);
    navigate(`/recipients/${rec.id}/letter/new?template=${encodeURIComponent(tpl.id)}`);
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

  function openEditLetter(item: Item) {
    if (!rec) return;
    navigate(`/recipients/${rec.id}/letter/${item.id}`);
  }

  function openNewRef() {
    editingRefId = null;
    refTitle = '';
    refUrl = '';
    refNotes = '';
    refSecret = '';
    refIncludeEmail = false;
    refDialog?.showModal();
  }

  function openEditRef(item: Item) {
    const decoded = decodeItem(item);
    if (!decoded) return;
    editingRefId = item.id;
    refTitle = decoded.title;
    refUrl = String(decoded.payload.url ?? '');
    refNotes = String(decoded.payload.notes ?? '');
    refSecret = String(decoded.payload.secret ?? '');
    refIncludeEmail = Boolean(item.include_in_email);
    refDialog?.showModal();
  }

  function openEditRecipient() {
    if (!rec) return;
    editRecTab = 'general';
    editName = rec.name;
    editEmail = rec.email;
    editLocale = rec.locale;
    editDeliveryMode = rec.delivery_mode === 'email_direct' ? 'email_direct' : 'portal';
    editDelay = rec.delivery_delay_days;
    editPin = '';
    removePinFlag = false;
    if (rec.security_tier === 'silent_link' || (rec.security_tier === 'split_channel' && tier2Unlocked)) {
      editIntro = rec.intro_message ?? '';
    } else if (isDekE2ee && unlockedDek && rec.intro_message) {
      try {
        editIntro = decryptItemField(unlockedDek, rec.id, 'intro', rec.intro_message);
      } catch {
        editIntro = '';
      }
    } else {
      editIntro = '';
    }
    editRecDialog?.showModal();
  }

  async function saveRecipientDetails(e: SubmitEvent) {
    e.preventDefault();
    if (!rec) return;
    if (!editName.trim() || !editEmail.trim()) {
      editRecTab = 'general';
      return;
    }
    busy = true;
    error = '';
    try {
      const body: Record<string, unknown> = {
        name: editName,
        email: editEmail,
        locale: editLocale,
        delivery_delay_days: Number(editDelay) || 0,
      };
      if (rec.security_tier === 'silent_link') {
        body.delivery_mode = editDeliveryMode;
        if (removePinFlag) {
          body.soft_pin = '';
        } else if (editPin.trim()) {
          body.soft_pin = editPin.trim();
        }
      }
      if (canEditIntro) {
        const trimmed = editIntro.trim();
        if (!trimmed) {
          // For X-Wing where we cannot read existing intro without recipient's private key,
          // only clear when explicitly editing a readable intro.
          if (!isXWing) body.intro_message = '';
        } else if (rec.security_tier === 'silent_link') {
          body.intro_message = trimmed;
        } else if (rec.security_tier === 'split_channel') {
          body.intro_message = trimmed;
          body.split_part_b = splitPartB;
        } else if (isDekE2ee && unlockedDek) {
          body.intro_message = encryptItemField(unlockedDek, rec.id, 'intro', trimmed);
        } else if (isXWing && xwingPubkey) {
          const introDek = randomBytes(32);
          const xwing_key = wrapItemDekWithXWing(xwingPubkey, rec.id, 'intro', introDek);
          const data = encryptItemField(introDek, rec.id, 'intro', trimmed);
          body.intro_message = JSON.stringify({ v: 1, xwing_key, data });
        }
      }
      await apiFetch(`/recipients/${rec.id}`, {
        method: 'PUT',
        body: JSON.stringify(body),
      });
      await closeDialog(editRecDialog);
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function revokePortalLinks() {
    if (!rec) return;
    error = '';
    feedback = '';
    try {
      await apiFetch(`/recipients/${rec.id}/revoke-tokens`, { method: 'POST' });
      feedback = t(locale, 'revokeLinksDone');
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  function encryptClientItemPayload(
    itemId: string,
    plainTitle: string,
    payloadObj: Record<string, unknown>,
  ): { title: string; payload: string } {
    if (!rec) throw new Error('Missing recipient');
    if (isXWing) {
      if (!xwingPubkey) throw new Error(t(locale, 'inviteCardDesc'));
      const itemDek = randomBytes(32);
      const xwing_key = wrapItemDekWithXWing(xwingPubkey, rec.id, itemId, itemDek);
      const title = encryptItemField(itemDek, rec.id, `${itemId}:title`, plainTitle);
      const data = encryptItemField(itemDek, rec.id, itemId, JSON.stringify(payloadObj));
      return { title, payload: JSON.stringify({ v: 1, xwing_key, data }) };
    }
    if (!unlockedDek) throw new Error(t(locale, 'unlockToEdit'));
    return {
      title: encryptItemField(unlockedDek, rec.id, `${itemId}:title`, plainTitle),
      payload: encryptItemField(unlockedDek, rec.id, itemId, JSON.stringify(payloadObj)),
    };
  }

  let incomingPendingGroups = $derived.by(() => {
    if (!rec) return [] as SharedGroupView[];
    return sharedGroups.filter((g) =>
      g.assignments.some((a) => a.recipient_id === rec?.id && a.pending),
    );
  });

  async function syncIncomingGroup(g: SharedGroupView) {
    if (!rec) return;
    error = '';
    busy = true;
    try {
      const src = findSyncSource(g, rec.id, { getDek: getSessionDek, getPartB: getSessionPartB });
      if (src.kind === 'all_write_only') {
        throw new Error(t(locale, 'shareAllWriteOnlyErr'));
      }
      if (src.kind === 'needs_unlock') {
        throw new Error(t(locale, 'shareNeedSiblingUnlock'));
      }
      if (src.kind !== 'ready') {
        throw new Error(t(locale, 'shareNeedSiblingUnlock'));
      }
      if (rec.security_tier === 'silent_link' && src.via === 'server') {
        await apiFetch(`/shared-groups/${g.id}/assignments/${rec.id}/sync`, {
          method: 'POST',
          body: JSON.stringify({ source_recipient_id: src.assignment.recipient_id }),
        });
        toast.success(t(locale, 'shareSyncDone'));
        await load();
        return;
      }
      // Open share modal on the sibling source item so full client-side crypto flow runs cleanly
      const srcDetail = await apiFetch<{ recipient: SharingRecipientSummary; items: Item[] }>(
        `/recipients/${src.assignment.recipient_id}`,
        {
          headers: getSessionPartB(src.assignment.recipient_id)
            ? { 'X-Part-B': getSessionPartB(src.assignment.recipient_id)! }
            : {},
        },
      );
      const srcItem = srcDetail.items.find((x) => x.id === src.assignment.item_id);
      if (srcItem && shareModal) {
        await shareModal.open(srcDetail.recipient, {
          ...srcItem,
          title: typeof srcItem.title === 'string' ? srcItem.title : '',
        });
      }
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
      const existingItem = editingRefId ? items.find((x) => x.id === editingRefId) : null;
      const existingGroup = existingItem?.shared_group?.id
        ? sharedGroups.find((g) => g.id === existingItem.shared_group?.id) ?? null
        : null;
      const itemId = editingRefId ?? crypto.randomUUID();
      const basePayload: Record<string, unknown> = { url: refUrl, notes: refNotes, secret: refSecret };
      const memberList = existingGroup
        ? existingGroup.assignments.map((a) => ({ id: a.recipient_id, name: a.recipient_name }))
        : [];
      const payloadObj = existingGroup
        ? applyCoRecipientsToPayload(
            basePayload,
            existingGroup.show_co_recipients,
            buildCoRecipientNames(memberList, rec.id),
          )
        : basePayload;
      let title: string = refTitle;
      let payload: unknown = payloadObj;

      if (isDekE2ee || isXWing) {
        const enc = encryptClientItemPayload(itemId, refTitle, payloadObj);
        title = enc.title;
        payload = enc.payload;
      }

      if (editingRefId) {
        await apiFetch(`/recipients/${rec.id}/items/${itemId}`, {
          method: 'PUT',
          body: JSON.stringify({
            title,
            payload,
            include_in_email: rec.security_tier === 'silent_link' ? refIncludeEmail : false,
            split_part_b: rec.security_tier === 'split_channel' ? splitPartB : undefined,
          }),
        });
      } else {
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
      }

      if (existingGroup) {
        const nextRev = existingGroup.current_revision + 1;
        const upserts: Array<{ recipient_id: string; item_id: string | null; synced_revision: number }> = [
          { recipient_id: rec.id, item_id: itemId, synced_revision: nextRev },
        ];
        const allRes = await apiFetch<{ recipients: SharingRecipientSummary[] }>('/recipients');
        for (const a of existingGroup.assignments) {
          if (a.recipient_id === rec.id) continue;
          const summary = allRes.recipients.find((r) => r.id === a.recipient_id);
          if (!summary) continue;
          const wState = classifyRecipientForWrite(summary);
          if (wState === 'delivered' || wState === 'disabled') continue;
          if (!isWriteReady(wState)) {
            upserts.push({ recipient_id: a.recipient_id, item_id: a.item_id, synced_revision: a.synced_revision });
            continue;
          }
          let fullTarget = summary;
          if (summary.security_tier === 'e2ee_invite_xwing') {
            const det = await apiFetch<{ recipient: SharingRecipientSummary }>(`/recipients/${summary.id}`);
            fullTarget = det.recipient;
          }
          const siblingPayload = applyCoRecipientsToPayload(
            basePayload,
            existingGroup.show_co_recipients,
            buildCoRecipientNames(memberList, fullTarget.id),
          );
          const savedId = await upsertItemForRecipient(
            fullTarget,
            'external_ref',
            refTitle,
            siblingPayload,
            {
              existingItemId: a.item_id,
              includeInEmail: fullTarget.security_tier === 'silent_link' ? refIncludeEmail : false,
            },
          );
          upserts.push({ recipient_id: a.recipient_id, item_id: savedId, synced_revision: nextRev });
        }
        await apiFetch(`/shared-groups/${existingGroup.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ bump_revision: true, upsert_assignments: upserts }),
        });
      }

      await closeDialog(refDialog);
      editingRefId = null;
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

  function cancelUpload() {
    uploadCancelRequested = true;
    uploadAbort?.abort();
  }

  function clearFinishedQueue() {
    if (!uploading) uploadQueue = [];
  }

  function handleDragEnter(e: DragEvent) {
    e.preventDefault();
    dragDepth += 1;
  }

  function handleDragOver(e: DragEvent) {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
  }

  function handleDragLeave(e: DragEvent) {
    e.preventDefault();
    dragDepth = Math.max(0, dragDepth - 1);
  }

  function handleDrop(e: DragEvent) {
    e.preventDefault();
    dragDepth = 0;
    if (uploading || !e.dataTransfer?.files?.length) return;
    const files = Array.from(e.dataTransfer.files).filter((f) => f.size > 0);
    if (files.length > 0) {
      void enqueueFiles(files);
    }
  }

  async function handleFileUpload(e: Event) {
    const input = e.target as HTMLInputElement;
    const files = input.files ? Array.from(input.files).filter((f) => f.size > 0) : [];
    input.value = '';
    if (files.length === 0 || !rec) return;
    await enqueueFiles(files);
  }

  async function enqueueFiles(files: File[]) {
    if (!rec || uploading || files.length === 0) return;
    await processUploadEntries(
      files.map((file) => ({
        id: crypto.randomUUID(),
        name: file.name,
        file,
        contentType: file.type || 'application/octet-stream',
        size: file.size,
        status: 'pending' as const,
        percent: 0,
        loaded: 0,
        total: file.size,
      })),
    );
  }

  async function uploadSingleEntry(entry: UploadQueueItem): Promise<void> {
    if (!rec) throw new Error('Missing recipient');
    const itemId = crypto.randomUUID();
    const fd = new FormData();
    // Metadata fields MUST precede `file` for constant-RAM streaming upload.
    fd.append('item_id', itemId);
    fd.append('original_name', entry.name);
    fd.append('content_type', entry.contentType || 'application/octet-stream');

    const headers: Record<string, string> = {};
    if (isXWing) {
      if (!xwingPubkey) throw new Error(t(locale, 'inviteCardDesc'));
      entry.status = 'encrypting';
      const itemDek = randomBytes(32);
      const xwing_key = wrapItemDekWithXWing(xwingPubkey, rec.id, itemId, itemDek);
      const pt = new Uint8Array(await entry.file.arrayBuffer());
      const encrypted = encryptLsct(itemDek, rec.id, itemId, pt);
      fd.append('client_encrypted', 'true');
      fd.append('title', encryptItemField(itemDek, rec.id, `${itemId}:title`, entry.name));
      fd.append('payload', JSON.stringify({ v: 1, xwing_key }));
      fd.append('file', new Blob([encrypted.buffer as ArrayBuffer]), entry.name);
    } else if (isDekE2ee) {
      if (!unlockedDek) throw new Error(t(locale, 'unlockToEdit'));
      entry.status = 'encrypting';
      const pt = new Uint8Array(await entry.file.arrayBuffer());
      const encrypted = encryptLsct(unlockedDek, rec.id, itemId, pt);
      fd.append('client_encrypted', 'true');
      fd.append('title', encryptItemField(unlockedDek, rec.id, `${itemId}:title`, entry.name));
      fd.append('file', new Blob([encrypted.buffer as ArrayBuffer]), entry.name);
    } else {
      fd.append('title', entry.name);
      if (rec.security_tier === 'split_channel') {
        headers['X-Part-B'] = splitPartB.trim();
      }
      fd.append('file', entry.file, entry.name);
    }

    if (uploadCancelRequested) {
      throw new DOMException('Aborted', 'AbortError');
    }

    entry.status = 'uploading';
    await uploadFormDataWithProgress(`/recipients/${rec.id}/media`, fd, {
      headers,
      signal: uploadAbort?.signal,
      onProgress: (info) => {
        entry.percent = info.percent;
        entry.loaded = info.loaded;
        entry.total = info.total;
      },
    });
  }

  async function processUploadEntries(entries: UploadQueueItem[]) {
    if (!rec || uploading || entries.length === 0) return;
    uploading = true;
    uploadCancelRequested = false;
    uploadQueue = entries;
    uploadCurrentIndex = 0;
    error = '';
    feedback = '';

    let doneCount = 0;
    let failCount = 0;
    let cancelled = false;

    for (let i = 0; i < uploadQueue.length; i++) {
      if (uploadCancelRequested) {
        uploadQueue[i].status = 'cancelled';
        cancelled = true;
        continue;
      }
      uploadCurrentIndex = i;
      uploadAbort = new AbortController();
      try {
        await uploadSingleEntry(uploadQueue[i]);
        uploadQueue[i].status = 'done';
        uploadQueue[i].percent = 100;
        uploadQueue[i].loaded = uploadQueue[i].total;
        doneCount += 1;
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') {
          uploadQueue[i].status = 'cancelled';
          cancelled = true;
          uploadCancelRequested = true;
        } else {
          const msg = err instanceof Error ? err.message : String(err);
          uploadQueue[i].status = 'error';
          uploadQueue[i].error = msg;
          failCount += 1;
        }
      } finally {
        uploadAbort = null;
      }
    }

    uploading = false;
    await load();

    if (cancelled) {
      toast.info(tf(locale, 'uploadSummaryCancelled', { ok: doneCount }));
    } else if (failCount === 0) {
      if (uploadQueue.length === 1) {
        toast.success(t(locale, 'fileSaved'));
      } else {
        toast.success(tf(locale, 'uploadSummaryAllOk', { count: doneCount }));
      }
      uploadQueue = [];
    } else {
      toast.warning(
        tf(locale, 'uploadSummaryPartial', {
          ok: doneCount,
          total: uploadQueue.length,
          failed: failCount,
        }),
      );
    }
  }

  async function uploadMediaBlob(file: Blob, fileName: string, contentType: string) {
    await processUploadEntries([
      {
        id: crypto.randomUUID(),
        name: fileName,
        file,
        contentType: contentType || 'application/octet-stream',
        size: file.size,
        status: 'pending',
        percent: 0,
        loaded: 0,
        total: file.size,
      },
    ]);
  }

  let activeUploadItem = $derived(uploadQueue[uploadCurrentIndex] ?? null);
  let overallUploadPercent = $derived.by(() => {
    if (uploadQueue.length === 0) return 0;
    const sum = uploadQueue.reduce((acc, q) => {
      if (q.status === 'done') return acc + 100;
      if (q.status === 'uploading') return acc + q.percent;
      return acc;
    }, 0);
    return Math.round(sum / uploadQueue.length);
  });

  async function removeItem(itemId: string) {
    if (!rec) return;
    try {
      await apiFetch(`/recipients/${rec.id}/items/${itemId}`, { method: 'DELETE' });
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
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
    try {
      const res = await apiFetch<{ token: string }>(`/recipients/${rec.id}/preview-token`, { method: 'POST' });
      await load();
      window.open(`/p/${res.token}`, '_blank', 'noopener');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function confirmDeleteRecipient() {
    if (!rec) return;
    busy = true;
    try {
      await apiFetch(`/recipients/${rec.id}`, { method: 'DELETE' });
      await closeDialog(deleteRecDialog);
      navigate('/recipients');
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  function displayItemTitle(item: Item): string {
    if (!item.is_client_encrypted) {
      if (rec?.security_tier === 'split_channel' && !tier2Unlocked) {
        return t(locale, 'protectedContent');
      }
      return String(item.title);
    }
    if (isDekE2ee && unlockedDek && rec && typeof item.title === 'string') {
      try {
        return decryptItemField(unlockedDek, rec.id, `${item.id}:title`, item.title);
      } catch {
        return t(locale, 'protectedContent');
      }
    }
    return t(locale, 'protectedContent');
  }

  function itemPreviewLine(item: Item): string {
    if (item.item_type === 'managed_media') {
      return formatBytes(item.plaintext_size);
    }
    const decoded = decodeItem(item);
    if (!decoded) return '';
    if (item.item_type === 'letter') {
      return String(decoded.payload.markdown ?? '')
        .replace(/[#*_`>]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 110);
    }
    return String(decoded.payload.url || decoded.payload.notes || '').slice(0, 110);
  }

  let isItemsFiltered = $derived(itemSearch.trim().length > 0 || itemTypeFilter !== 'all');

  let filteredItems = $derived.by(() => {
    const q = itemSearch.trim().toLowerCase();
    return items.filter((item) => {
      if (itemTypeFilter !== 'all' && item.item_type !== itemTypeFilter) return false;
      if (!q) return true;
      const title = displayItemTitle(item).toLowerCase();
      const preview = itemPreviewLine(item).toLowerCase();
      const typeLabel = formatItemType(item.item_type, locale).toLowerCase();
      return title.includes(q) || preview.includes(q) || typeLabel.includes(q);
    });
  });
</script>

<div class="space-y-5">
  <button type="button" class="btn btn-ghost btn-sm -ml-2" onclick={() => navigate('/recipients')}>
    <ArrowLeft size={16} strokeWidth={2} aria-hidden="true" />
    <span>{t(locale, 'navRecipients')}</span>
  </button>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}
  {#if feedback}
    <AlertBanner kind="success" message={feedback} {locale} onDismiss={() => (feedback = '')} />
  {/if}

  {#if uploadQueue.length > 0}
    <div class="card space-y-3" role="status" aria-live="polite">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="min-w-0">
          <p class="text-sm font-semibold tabular-nums">
            {tf(locale, 'uploadQueueProgress', {
              current: Math.min(uploadCurrentIndex + 1, uploadQueue.length),
              total: uploadQueue.length,
            })}
            {#if uploading && activeUploadItem}
              — {activeUploadItem.status === 'encrypting'
                ? t(locale, 'uploadPhaseEncrypt')
                : `${t(locale, 'uploadPhaseUpload')} ${activeUploadItem.percent}%`}
            {/if}
          </p>
          {#if uploading && activeUploadItem}
            <p class="text-xs tabular-nums truncate" style="color: var(--ink-muted)">
              {activeUploadItem.name} · {formatBytes(activeUploadItem.loaded)} / {formatBytes(activeUploadItem.total)}
            </p>
          {/if}
        </div>
        {#if uploading}
          <button type="button" class="btn btn-secondary btn-sm shrink-0" onclick={cancelUpload}>
            <X size={14} strokeWidth={2} aria-hidden="true" />
            <span>{t(locale, 'uploadCancel')}</span>
          </button>
        {:else}
          <button type="button" class="btn btn-ghost btn-icon shrink-0" aria-label={t(locale, 'close')} onclick={clearFinishedQueue}>
            <X size={16} strokeWidth={2} aria-hidden="true" />
          </button>
        {/if}
      </div>

      <progress
        class="upload-progress"
        value={overallUploadPercent}
        max="100"
        aria-label={tf(locale, 'uploadQueueProgress', {
          current: Math.min(uploadCurrentIndex + 1, uploadQueue.length),
          total: uploadQueue.length,
        })}
      ></progress>

      <ul class="space-y-1.5 max-h-40 overflow-y-auto text-xs pt-1" style="scrollbar-width: thin; scrollbar-color: var(--scrollbar-thumb) var(--scrollbar-track);">
        {#each uploadQueue as q (q.id)}
          <li class="flex items-center justify-between gap-2">
            <span class="flex items-center gap-2 min-w-0">
              {#if q.status === 'done'}
                <CircleCheck size={14} strokeWidth={2} style="color: var(--safe)" class="shrink-0" aria-hidden="true" />
              {:else if q.status === 'error'}
                <CircleAlert size={14} strokeWidth={2} style="color: var(--danger)" class="shrink-0" aria-hidden="true" />
              {:else if q.status === 'encrypting' || q.status === 'uploading'}
                <LoaderCircle size={14} strokeWidth={2} style="color: var(--accent)" class="shrink-0 animate-spin" aria-hidden="true" />
              {:else}
                <Clock size={14} strokeWidth={1.8} style="color: var(--ink-muted)" class="shrink-0" aria-hidden="true" />
              {/if}
              <span class="truncate">{q.name}</span>
            </span>
            <span
              class="shrink-0 tabular-nums"
              style="color: {q.status === 'error' ? 'var(--danger)' : q.status === 'done' ? 'var(--safe)' : 'var(--ink-muted)'}"
            >
              {#if q.status === 'done'}
                {t(locale, 'uploadStatusDone')}
              {:else if q.status === 'error'}
                {t(locale, 'uploadStatusError')}
              {:else if q.status === 'cancelled'}
                {t(locale, 'uploadCancelled')}
              {:else if q.status === 'encrypting'}
                {t(locale, 'uploadPhaseEncrypt')}
              {:else if q.status === 'uploading'}
                {q.percent}%
              {:else}
                {t(locale, 'uploadStatusPending')}
              {/if}
            </span>
          </li>
        {/each}
      </ul>
    </div>
  {/if}

  {#if !rec}
    <Skeleton variant="cards" lines={3} />
  {:else}
    {const tier = $derived(formatTier(rec.security_tier, locale))}
    {const st = $derived(formatRecipientStatus(rec.status, locale))}

    <div class="card flex flex-col sm:flex-row sm:items-center justify-between gap-4">
      <div class="flex items-center gap-4 min-w-0">
        <span class="avatar w-12 h-12 text-base" aria-hidden="true">{initials(rec.name)}</span>
        <div class="space-y-1 min-w-0">
          <h1 class="text-xl sm:text-2xl font-semibold truncate">{rec.name}</h1>
          <p class="text-sm flex flex-wrap items-center gap-x-2.5 gap-y-1" style="color: var(--ink-muted)">
            <span class="truncate">{rec.email}</span>
            <span aria-hidden="true">·</span>
            <span>{tier.name}</span>
            <span aria-hidden="true">·</span>
            <span class="uppercase">{rec.locale}</span>
            {#if rec.security_tier === 'silent_link' && rec.has_pin}
              <span aria-hidden="true">·</span>
              <span class="inline-flex items-center gap-1">
                <Lock size={11} strokeWidth={2} aria-hidden="true" />
                <span>{t(locale, 'pinActive')}</span>
              </span>
            {/if}
            {#if rec.delivery_delay_days > 0}
              <span aria-hidden="true">·</span>
              <span class="tabular-nums">+{rec.delivery_delay_days}</span>
            {/if}
            <span aria-hidden="true">·</span>
            <span class="inline-flex items-center gap-1.5">
              <span class="status-dot status-dot-{st.tone}" aria-hidden="true"></span>
              <span>{st.label}</span>
            </span>
          </p>
        </div>
      </div>

      <div class="grid grid-cols-3 sm:flex sm:flex-wrap gap-2 shrink-0">
        <button type="button" class="btn btn-secondary btn-sm" onclick={openEditRecipient}>
          <Pencil size={15} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(locale, 'edit')}</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm" onclick={openPreview}>
          <Eye size={15} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(locale, 'previewPortal')}</span>
        </button>
        <button type="button" class="btn btn-danger-soft btn-sm" onclick={() => deleteRecDialog?.showModal()}>
          <Trash2 size={15} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(locale, 'delete')}</span>
        </button>
      </div>
    </div>

    {#if rec.security_tier === 'split_channel' && !tier2Unlocked}
      <form class="card space-y-3" style="background-color: var(--surface-elevated)" onsubmit={unlockTier2}>
        <label for="t2-b" class="field-label mb-0 flex items-center gap-2">
          <Lock size={15} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
          <span>{t(locale, 'tier2UnlockPrompt')}</span>
        </label>
        <div class="flex flex-col sm:flex-row gap-2.5">
          <div class="flex-1">
            <PasswordInput id="t2-b" required {locale} bind:value={splitPartB} placeholder={t(locale, 'personalCodeLabel')} />
          </div>
          <button type="submit" class="btn btn-primary shrink-0">{t(locale, 'unlockEnvelope')}</button>
        </div>
      </form>
    {/if}

    {#if isE2eePass && !unlockedDek}
      <form class="card space-y-3" style="background-color: var(--surface-elevated)" onsubmit={unlockE2eeForEditing}>
        <label for="unlock-edit-phrase" class="field-label mb-0 flex items-center gap-2">
          <Lock size={15} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
          <span>{t(locale, 'unlockToEdit')}</span>
        </label>
        <div class="flex flex-col sm:flex-row gap-2.5">
          <div class="flex-1">
            <PasswordInput
              id="unlock-edit-phrase"
              placeholder={t(locale, 'secretPhrase')}
              required
              {locale}
              bind:value={e2eePassphrase}
            />
          </div>
          <button type="submit" class="btn btn-primary shrink-0">{t(locale, 'unlockEnvelope')}</button>
        </div>
      </form>
    {/if}

    {#if isShamir && shamirEnv && !unlockedDek}
      <form class="card space-y-4" style="background-color: var(--surface-elevated)" onsubmit={unlockShamirForEditing}>
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2 text-sm font-semibold">
            <Lock size={15} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
            <span>{tf(locale, 'shamirUnlockPrompt', { k: shamirEnv.threshold, n: shamirEnv.total_shares })}</span>
          </div>
          <span class="pill pill-neutral tabular-nums">
            {tf(locale, 'shamirProgress', { valid: validShamirCount, k: shamirEnv.threshold })}
          </span>
        </div>
        <div class="grid gap-3 sm:grid-cols-2">
          {#each shamirInputs as _, i}
            {const st = $derived(shareStatus(shamirInputs[i], i))}
            <div class="card-muted space-y-1.5">
              <div class="flex items-center justify-between gap-2">
                <label for="ed-sh-{i}" class="field-label mb-0 text-xs">
                  {tf(locale, 'shamirShareCardTitle', { i: i + 1, n: shamirEnv.total_shares })}
                  {#if shamirEnv.share_hints?.[i]}
                    — {shamirEnv.share_hints[i]}
                  {/if}
                </label>
                {#if st}
                  <span class="pill {st.ok ? 'pill-safe' : 'pill-danger'} py-0 px-2 text-[0.7rem]">{st.label}</span>
                {/if}
              </div>
              <textarea
                id="ed-sh-{i}"
                rows="2"
                class="font-mono text-xs"
                placeholder="LSCT-S1-{shamirEnv.threshold}-…"
                bind:value={shamirInputs[i]}
              ></textarea>
            </div>
          {/each}
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button type="submit" class="btn btn-primary">{t(locale, 'shamirReconstructBtn')}</button>
          {#if shamirInputs.length < shamirEnv.total_shares}
            <button type="button" class="btn btn-secondary btn-sm" onclick={() => (shamirInputs = [...shamirInputs, ''])}>
              {t(locale, 'shamirAddShareBtn')}
            </button>
          {/if}
        </div>
      </form>
    {/if}

    {#if isXWing}
      {#if !xwingPubkey}
        <div class="card space-y-3" style="background-color: var(--surface-elevated)">
          <div class="flex items-center gap-2 font-semibold">
            <Mail size={17} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
            <h2>{t(locale, 'inviteCardTitle')}</h2>
          </div>
          <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'inviteCardDesc')}</p>
          <div>
            <button type="button" class="btn btn-primary btn-sm" onclick={createInviteLink}>{t(locale, 'createInvite')}</button>
          </div>
          {#if inviteUrl}
            <div class="card-muted flex flex-wrap items-center justify-between gap-2">
              <span class="font-mono text-xs break-all flex-1">{inviteUrl}</span>
              <CopyButton text={inviteUrl} {locale} />
            </div>
          {/if}
        </div>
      {:else}
        <div
          class="card p-4 sm:p-5 flex items-start gap-3"
          style="background-color: var(--safe-soft); border-color: color-mix(in oklab, var(--safe) 28%, transparent)"
        >
          <CircleCheck size={19} strokeWidth={2} class="mt-0.5 shrink-0" style="color: var(--safe)" aria-hidden="true" />
          <div class="space-y-0.5">
            <p class="text-sm font-semibold" style="color: var(--safe)">{t(locale, 'inviteActiveTitle')}</p>
            <p class="text-xs leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'inviteActiveDesc')}</p>
          </div>
        </div>
      {/if}
    {/if}

    {#if incomingPendingGroups.length > 0}
      <div
        class="card p-4 sm:p-5 space-y-2.5"
        style="background-color: var(--warn-soft); border-color: color-mix(in oklab, var(--warn) 26%, transparent)"
      >
        <div class="flex flex-wrap items-center justify-between gap-3">
          <div class="space-y-0.5 min-w-0">
            <p class="text-sm font-semibold" style="color: var(--warn)">{t(locale, 'shareIncomingPendingTitle')}</p>
            <p class="text-xs" style="color: var(--ink-muted)">{t(locale, 'shareIncomingPendingDesc')}</p>
          </div>
          <div class="flex flex-wrap gap-2">
            {#each incomingPendingGroups as pg (pg.id)}
              <button
                type="button"
                class="btn btn-secondary btn-sm"
                disabled={busy}
                onclick={() => void syncIncomingGroup(pg)}
              >
                <RefreshCw size={13} strokeWidth={1.9} aria-hidden="true" />
                <span>{t(locale, 'shareSyncNowBtn')}</span>
              </button>
            {/each}
          </div>
        </div>
      </div>
    {/if}

    <!-- Add content toolbar -->
    <div class="grid grid-cols-2 sm:flex sm:flex-wrap gap-2.5">
      <button type="button" class="btn btn-primary" onclick={openNewLetter}>
        <Plus size={16} strokeWidth={2} aria-hidden="true" />
        <FileText size={16} strokeWidth={1.8} aria-hidden="true" />
        <span>{t(locale, 'addLetter')}</span>
      </button>
      <button type="button" class="btn btn-secondary" onclick={() => templateDialog?.showModal()}>
        <LayoutTemplate size={16} strokeWidth={1.8} aria-hidden="true" />
        <span>{t(locale, 'useTemplateBtn')}</span>
      </button>
      <button type="button" class="btn btn-secondary" onclick={openNewRef}>
        <Plus size={16} strokeWidth={2} aria-hidden="true" />
        <Link2 size={16} strokeWidth={1.8} aria-hidden="true" />
        <span>{t(locale, 'addExternalRef')}</span>
      </button>
      <button type="button" class="btn btn-secondary" disabled={uploading} onclick={() => recorderModal?.open()}>
        <Mic size={16} strokeWidth={1.8} aria-hidden="true" />
        <span>{t(locale, 'recordMediaBtn')}</span>
      </button>
    </div>

    <!-- Multi-file drag & drop upload zone -->
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <label
      class={['dropzone', isDragging && 'dropzone-active', uploading && 'opacity-60 pointer-events-none']}
      ondragenter={handleDragEnter}
      ondragover={handleDragOver}
      ondragleave={handleDragLeave}
      ondrop={handleDrop}
    >
      <span
        class="inline-flex h-10 w-10 items-center justify-center rounded-xl"
        style="background-color: var(--card-muted); color: var(--accent)"
        aria-hidden="true"
      >
        <Upload size={19} strokeWidth={1.8} />
      </span>
      <span class="text-sm font-semibold" style="color: var(--ink)">
        {isDragging ? t(locale, 'dropzoneActive') : t(locale, 'dropzoneTitle')}
      </span>
      <span class="text-xs" style="color: var(--ink-muted)">
        {t(locale, 'dropzoneSubtitle')} · <span class="underline">{t(locale, 'dropzoneBrowse')}</span>
      </span>
      <input type="file" multiple class="visually-hidden" disabled={uploading} onchange={handleFileUpload} />
    </label>

    <!-- Envelope items table with search & type filter -->
    <section class="settings-panel">
      {#if items.length > 0}
        <div class="settings-row">
          <div class="filter-bar">
            <div class="search-input-wrap">
              <Search size={15} strokeWidth={1.85} class="search-icon" aria-hidden="true" />
              <input
                type="search"
                placeholder={t(locale, 'searchPlaceholder')}
                aria-label={t(locale, 'searchPlaceholder')}
                bind:value={itemSearch}
              />
            </div>
            <select aria-label={t(locale, 'colType')} bind:value={itemTypeFilter}>
              <option value="all">{t(locale, 'filterAll')}</option>
              <option value="letter">{formatItemType('letter', locale)}</option>
              <option value="external_ref">{formatItemType('external_ref', locale)}</option>
              <option value="managed_media">{formatItemType('managed_media', locale)}</option>
            </select>
          </div>
        </div>
      {/if}

      {#if items.length === 0}
        <div class="empty-state py-12 px-6">
          <div
            class="inline-flex h-12 w-12 items-center justify-center rounded-2xl"
            style="background-color: var(--card-muted); color: var(--ink-muted)"
            aria-hidden="true"
          >
            <FileText size={22} strokeWidth={1.7} />
          </div>
          <h2 class="text-base font-semibold">{t(locale, 'emptyEnvelopeTitle')}</h2>
          <p class="text-sm max-w-sm" style="color: var(--ink-muted)">{t(locale, 'emptyEnvelopeDesc')}</p>
          <button type="button" class="btn btn-secondary btn-sm mt-1" onclick={() => templateDialog?.showModal()}>
            <LayoutTemplate size={15} strokeWidth={1.85} aria-hidden="true" />
            <span>{t(locale, 'useTemplateBtn')}</span>
          </button>
        </div>
      {:else if filteredItems.length === 0}
        <div class="settings-row">
          <p class="text-sm py-6 text-center" style="color: var(--ink-muted)">{t(locale, 'noFilterMatches')}</p>
        </div>
      {:else}
        <div class="settings-row pt-0">
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <div tabindex="0" role="region" aria-label={rec.name} class="table-wrapper">
            <table class="responsive-table">
              <thead>
                <tr>
                  <th>{t(locale, 'colType')}</th>
                  <th>{t(locale, 'colTitle')}</th>
                  <th>{t(locale, 'colDetails')}</th>
                  <th class="text-right">{t(locale, 'colActions')}</th>
                </tr>
              </thead>
              <tbody>
                {#each filteredItems as item, idx (item.id)}
                  {const preview = $derived(itemPreviewLine(item))}
                  {const lockedDisplay = $derived(item.is_client_encrypted ? !(isDekE2ee && unlockedDek) : rec.security_tier === 'split_channel' && !tier2Unlocked)}
                  <tr>
                    <td data-label={t(locale, 'colType')} class="whitespace-nowrap">
                      <span class="inline-flex items-center gap-2 text-xs font-medium" style="color: var(--ink-muted)">
                        {#if item.item_type === 'letter'}
                          <FileText size={15} strokeWidth={1.8} style="color: var(--accent)" aria-hidden="true" />
                        {:else if item.item_type === 'external_ref'}
                          <Link2 size={15} strokeWidth={1.8} style="color: var(--accent)" aria-hidden="true" />
                        {:else if item.content_type?.startsWith('image/')}
                          <Image size={15} strokeWidth={1.8} style="color: var(--accent)" aria-hidden="true" />
                        {:else}
                          <Archive size={15} strokeWidth={1.8} style="color: var(--accent)" aria-hidden="true" />
                        {/if}
                        <span>{formatItemType(item.item_type, locale)}</span>
                      </span>
                    </td>
                    <td data-label={t(locale, 'colTitle')} class="min-w-[14rem] max-w-[32rem]">
                      <div class="space-y-0.5 min-w-0">
                        <div class="font-medium text-sm flex flex-wrap items-center gap-1.5 min-w-0">
                          {#if lockedDisplay}
                            <Lock size={12} strokeWidth={2} class="shrink-0" style="color: var(--ink-muted)" aria-hidden="true" />
                          {/if}
                          <span class="truncate">{displayItemTitle(item)}</span>
                          {#if item.shared_group && item.shared_group.member_count > 1}
                            <span
                              class="inline-flex items-center gap-1 text-[0.7rem] font-medium px-2 py-0.5 rounded-full shrink-0"
                              style="background-color: {item.shared_group.pending_count > 0 ? 'var(--warn-soft)' : 'var(--accent-soft)'}; color: {item.shared_group.pending_count > 0 ? 'var(--warn)' : 'var(--accent)'}"
                            >
                              <Share2 size={10} strokeWidth={2} aria-hidden="true" />
                              <span>{tf(locale, 'sharedWithBadge', { n: item.shared_group.member_count - 1 })}</span>
                              {#if item.shared_group.pending_count > 0}
                                <span>· {t(locale, 'sharePendingBadge')}</span>
                              {/if}
                            </span>
                          {/if}
                        </div>
                        {#if preview && item.item_type !== 'managed_media'}
                          <p class="text-xs truncate" style="color: var(--ink-muted)">{preview}</p>
                        {/if}
                      </div>
                    </td>
                    <td data-label={t(locale, 'colDetails')} class="text-xs whitespace-nowrap tabular-nums" style="color: var(--ink-muted)">
                      {#if item.item_type === 'managed_media'}
                        {formatBytes(item.plaintext_size)}
                      {:else if item.include_in_email}
                        <span class="inline-flex items-center gap-1">
                          <Mail size={12} strokeWidth={1.8} aria-hidden="true" />
                          <span>{t(locale, 'includeInEmailLabel')}</span>
                        </span>
                      {:else}
                        —
                      {/if}
                    </td>
                    <td data-label={t(locale, 'colActions')} class="whitespace-nowrap">
                      <div class="flex items-center justify-end gap-1">
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon"
                          aria-label={t(locale, 'copyToBtn')}
                          title={t(locale, 'copyToBtn')}
                          onclick={() =>
                            rec &&
                            void shareModal?.open(rec, {
                              ...item,
                              title: displayItemTitle(item),
                            })}
                        >
                          <Share2 size={15} strokeWidth={1.85} aria-hidden="true" />
                        </button>
                        {#if canEditItem(item)}
                          <button
                            type="button"
                            class="btn btn-ghost btn-icon"
                            aria-label={t(locale, 'edit')}
                            title={t(locale, 'edit')}
                            onclick={() => (item.item_type === 'letter' ? openEditLetter(item) : openEditRef(item))}
                          >
                            <Pencil size={15} strokeWidth={1.85} aria-hidden="true" />
                          </button>
                        {/if}
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon"
                          aria-label={t(locale, 'moveUp')}
                          title={t(locale, 'moveUp')}
                          disabled={isItemsFiltered || idx === 0}
                          onclick={() => moveItem(idx, -1)}
                        >
                          <ArrowUp size={15} strokeWidth={1.85} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon"
                          aria-label={t(locale, 'moveDown')}
                          title={t(locale, 'moveDown')}
                          disabled={isItemsFiltered || idx === items.length - 1}
                          onclick={() => moveItem(idx, 1)}
                        >
                          <ArrowDown size={15} strokeWidth={1.85} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          class="btn btn-ghost btn-icon"
                          style="color: var(--danger)"
                          aria-label={t(locale, 'delete')}
                          title={t(locale, 'delete')}
                          onclick={() => removeItem(item.id)}
                        >
                          <Trash2 size={15} strokeWidth={1.85} aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>
      {/if}
    </section>
  {/if}
</div>

<!-- Note / Link Dialog -->
<dialog bind:this={refDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="ref-dlg-title">
  <div class="dialog-header">
    <h1 id="ref-dlg-title" class="text-lg sm:text-xl font-bold">
      {editingRefId ? t(locale, 'editNote') : t(locale, 'newNote')}
    </h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(refDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={saveExternalRef}>
    <div class="dialog-body">
      <div class="grid gap-5 lg:grid-cols-2 items-start">
        <div class="space-y-4">
          <div>
            <label for="rf-title" class="field-label">{t(locale, 'title')}</label>
            <input id="rf-title" type="text" required bind:value={refTitle} placeholder="es. Archivio foto / Cassaforte" />
          </div>
          <div>
            <label for="rf-url" class="field-label">{t(locale, 'urlOptional')}</label>
            <input id="rf-url" type="url" autocorrect="off" autocapitalize="none" bind:value={refUrl} placeholder="https://…" />
          </div>
          <div>
            <label for="rf-sec" class="field-label">{t(locale, 'secretOptional')}</label>
            <PasswordInput id="rf-sec" {locale} bind:value={refSecret} />
          </div>
        </div>

        <div class="space-y-4">
          <div>
            <label for="rf-notes" class="field-label">{t(locale, 'notesLabel')}</label>
            <textarea id="rf-notes" rows="6" bind:value={refNotes}></textarea>
          </div>
          {#if rec?.security_tier === 'silent_link'}
            <ToggleSwitch
              bind:checked={refIncludeEmail}
              label={t(locale, 'includeInEmailLabel')}
              hint={t(locale, 'includeInEmailHint')}
            />
          {/if}
        </div>
      </div>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(refDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        {busy ? t(locale, 'saving') : t(locale, 'save')}
      </button>
    </div>
  </form>
</dialog>

<!-- Edit Recipient Dialog -->
<dialog bind:this={editRecDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="edit-rec-title">
  <div class="dialog-header">
    <div class="flex items-center gap-3 min-w-0">
      {#if rec}
        <span class="avatar w-9 h-9 text-xs shrink-0" aria-hidden="true">{initials(rec.name)}</span>
      {/if}
      <div class="min-w-0">
        <h1 id="edit-rec-title" class="text-base sm:text-lg font-semibold leading-tight truncate">{t(locale, 'editRecipient')}</h1>
        {#if rec}
          <p class="text-xs truncate mt-0.5" style="color: var(--ink-muted)">{rec.email}</p>
        {/if}
      </div>
    </div>
    <button
      type="button"
      class="btn btn-ghost btn-icon shrink-0"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(editRecDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={saveRecipientDetails}>
    {#if hasDeliveryTab}
      <div role="tablist" aria-label={t(locale, 'editRecipient')} class="subtabs shrink-0">
        <button
          type="button"
          role="tab"
          class="subtab-btn"
          aria-selected={editRecTab === 'general'}
          onclick={() => (editRecTab = 'general')}
        >
          <User size={15} strokeWidth={1.8} aria-hidden="true" />
          <span>{t(locale, 'settingsGroupGeneral')}</span>
        </button>
        <button
          type="button"
          role="tab"
          class="subtab-btn"
          aria-selected={editRecTab === 'delivery'}
          onclick={() => (editRecTab = 'delivery')}
        >
          <Mail size={15} strokeWidth={1.8} aria-hidden="true" />
          <span>{t(locale, 'catDelivery')}</span>
        </button>
      </div>
    {/if}

    <div class="dialog-body p-0">
      {#if editRecTab === 'general' || !hasDeliveryTab}
        <div class="p-6 space-y-5">
          <div class="grid gap-4 sm:grid-cols-2">
            <div>
              <label for="er-name" class="field-label">{t(locale, 'recipientName')}</label>
              <input id="er-name" type="text" required bind:value={editName} />
            </div>
            <div>
              <label for="er-email" class="field-label">{t(locale, 'recipientEmail')}</label>
              <input id="er-email" type="email" autocorrect="off" autocapitalize="none" required bind:value={editEmail} />
            </div>
            <div>
              <label for="er-locale" class="field-label">{t(locale, 'envelopeLanguage')}</label>
              <select id="er-locale" bind:value={editLocale}>
                {#each SUPPORTED_LOCALES as item}
                  <option value={item.code}>{item.nativeName}</option>
                {/each}
              </select>
            </div>
            <div>
              <label for="er-delay" class="field-label">{t(locale, 'deliveryDelay')}</label>
              <input id="er-delay" type="number" min="0" max="365" bind:value={editDelay} />
              <span class="field-hint">{t(locale, 'deliveryDelayHint')}</span>
            </div>
          </div>

          {#if canEditIntro}
            <div class="pt-5 border-t" style="border-color: var(--border)">
              <label for="er-intro" class="field-label">{t(locale, 'introMessage')}</label>
              <textarea id="er-intro" rows="3" bind:value={editIntro}></textarea>
              <span class="field-hint">{t(locale, 'introMessageHint')}</span>
            </div>
          {/if}
        </div>
      {:else}
        <div class="p-6 space-y-5">
          {#if rec?.security_tier === 'silent_link'}
            <div>
              <label for="er-mode" class="field-label">{t(locale, 'deliveryMode')}</label>
              <select id="er-mode" bind:value={editDeliveryMode}>
                <option value="portal">{t(locale, 'deliveryPortal')}</option>
                <option value="email_direct">{t(locale, 'deliveryEmailDirect')}</option>
              </select>
              <span class="field-hint">{t(locale, 'deliveryEmailDirectHint')}</span>
            </div>

            <div class="pt-5 border-t space-y-3" style="border-color: var(--border)">
              <div class="flex items-center justify-between gap-2">
                <label for="er-pin" class="field-label mb-0">{t(locale, 'softPin')}</label>
                <span class="inline-flex items-center gap-1.5 text-xs" style="color: {rec.has_pin ? 'var(--safe)' : 'var(--ink-muted)'}">
                  <span class="status-dot {rec.has_pin ? 'status-dot-safe' : 'status-dot-neutral'}" aria-hidden="true"></span>
                  <span>{rec.has_pin ? t(locale, 'pinActive') : t(locale, 'pinNotSet')}</span>
                </span>
              </div>
              {#if !removePinFlag}
                <input id="er-pin" type="text" inputmode="numeric" placeholder={t(locale, 'changePin')} bind:value={editPin} />
              {/if}
              {#if rec.has_pin}
                <ToggleSwitch bind:checked={removePinFlag} label={t(locale, 'removePin')} />
              {/if}
            </div>
          {/if}

          {#if rec && (rec.active_portal_tokens ?? 0) > 0}
            <div class="flex flex-wrap items-center justify-between gap-3 {rec.security_tier === 'silent_link' ? 'pt-5 border-t' : ''}" style="border-color: var(--border)">
              <span class="text-sm" style="color: var(--ink-muted)">
                {t(locale, 'activeLinksCount')}:
                <strong class="tabular-nums ml-1" style="color: var(--ink)">{rec.active_portal_tokens}</strong>
              </span>
              <button type="button" class="btn btn-danger-soft btn-sm" onclick={revokePortalLinks}>
                {t(locale, 'revokeLinks')}
              </button>
            </div>
          {/if}
        </div>
      {/if}
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" onclick={() => closeDialog(editRecDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={busy}>
        {busy ? t(locale, 'saving') : t(locale, 'save')}
      </button>
    </div>
  </form>
</dialog>

<!-- Delete Recipient Confirm Dialog -->
<dialog bind:this={deleteRecDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="del-rec-title">
  <div class="dialog-header">
    <h1 id="del-rec-title" class="text-lg sm:text-xl font-bold">{t(locale, 'deleteRecipientTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(deleteRecDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body">
    <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
      {#if rec}<strong>{rec.name}</strong> — {/if}{t(locale, 'deleteRecipientDesc')}
    </p>
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(deleteRecDialog)}>{t(locale, 'cancel')}</button>
    <button type="button" class="btn btn-danger w-full sm:w-auto" disabled={busy} onclick={confirmDeleteRecipient}>
      <Trash2 size={16} strokeWidth={1.9} aria-hidden="true" />
      <span>{t(locale, 'delete')}</span>
    </button>
  </div>
</dialog>

<!-- Guided Templates Gallery Dialog -->
<dialog bind:this={templateDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="tpl-dlg-title">
  <div class="dialog-header">
    <div>
      <h1 id="tpl-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'templatesModalTitle')}</h1>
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

<MediaRecorderModal
  bind:this={recorderModal}
  {locale}
  onSave={async (blob, fileName, mimeType) => {
    await uploadMediaBlob(blob, fileName, mimeType);
  }}
/>

<ShareItemModal bind:this={shareModal} {locale} onChanged={load} />
