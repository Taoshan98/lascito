/**
 * Multi-recipient sharing engine (`Plan 05` — Zero Blast Radius).
 *
 * Pure helpers + API orchestration supporting all 5 security tiers:
 * - Tier 1 (`silent_link`): always readable & writable server-side
 * - Tier 2 (`split_channel`): readable & writable when transient `part_b` is in RAM (`sessionKeys.ts`)
 * - Tier 3a (`e2ee_passphrase`) & Tier 4 (`shamir_threshold`): client-side when DEK is in RAM
 * - Tier 3b (`e2ee_invite_xwing`): write-only; active pushes immediately via stored public key
 *   with zero unlock required; `pending_invite` waits until invite acceptance; NEVER usable as source.
 */

import { apiFetch, getCsrfToken, uploadFormDataWithProgress } from './api';
import {
  encryptItemField,
  encryptLsct,
  randomBytes,
  wrapItemDekWithXWing,
} from './crypto';
import { getSessionDek, getSessionPartB } from './sessionKeys';

export type SecurityTier =
  | 'silent_link'
  | 'split_channel'
  | 'e2ee_passphrase'
  | 'e2ee_invite_xwing'
  | 'shamir_threshold';

export interface SharingRecipientSummary {
  id: string;
  name: string;
  email?: string;
  security_tier: string;
  status: string;
  has_xwing_pubkey?: boolean;
  key_envelope?: Record<string, unknown>;
}

export interface SharedGroupMeta {
  id: string;
  synced_revision: number;
  current_revision: number;
  show_co_recipients: boolean;
  member_count: number;
  pending_count: number;
  pending: boolean;
}

export interface SharedGroupAssignmentView {
  recipient_id: string;
  recipient_name: string;
  recipient_status: string;
  security_tier: string;
  has_xwing_pubkey: boolean;
  item_id: string | null;
  synced_revision: number;
  current_revision: number;
  pending: boolean;
  updated_at: number;
}

export interface SharedGroupView {
  id: string;
  item_type: 'letter' | 'managed_media' | 'external_ref';
  current_revision: number;
  show_co_recipients: boolean;
  assignments: SharedGroupAssignmentView[];
  created_at: number;
  updated_at: number;
}

export type WriteReadiness =
  | 'ready_server'
  | 'ready_ram'
  | 'ready_xwing'
  | 'needs_unlock'
  | 'pending_invite'
  | 'disabled'
  | 'delivered';

export type ReadReadiness =
  | 'ready_server'
  | 'ready_ram'
  | 'needs_unlock'
  | 'write_only';

export interface KeyLookup {
  getDek: (recipientId: string) => Uint8Array | null;
  getPartB: (recipientId: string) => string | null;
}

export const defaultSessionKeyLookup: KeyLookup = {
  getDek: getSessionDek,
  getPartB: getSessionPartB,
};

export function classifyRecipientForWrite(
  rec: SharingRecipientSummary,
  keys: KeyLookup = defaultSessionKeyLookup,
): WriteReadiness {
  if (rec.status === 'delivered') return 'delivered';
  if (rec.status === 'disabled') return 'disabled';
  switch (rec.security_tier) {
    case 'silent_link':
      return 'ready_server';
    case 'split_channel':
      return keys.getPartB(rec.id) ? 'ready_ram' : 'needs_unlock';
    case 'e2ee_passphrase':
    case 'shamir_threshold':
      return keys.getDek(rec.id) ? 'ready_ram' : 'needs_unlock';
    case 'e2ee_invite_xwing': {
      const hasPk =
        rec.has_xwing_pubkey ??
        (typeof rec.key_envelope?.public_key === 'string' && rec.key_envelope.public_key.length > 0);
      return hasPk && rec.status === 'active' ? 'ready_xwing' : 'pending_invite';
    }
    default:
      return 'needs_unlock';
  }
}

export function isWriteReady(status: WriteReadiness): boolean {
  return status === 'ready_server' || status === 'ready_ram' || status === 'ready_xwing';
}

export function classifyRecipientForRead(
  rec: SharingRecipientSummary,
  keys: KeyLookup = defaultSessionKeyLookup,
): ReadReadiness {
  switch (rec.security_tier) {
    case 'silent_link':
      return 'ready_server';
    case 'split_channel':
      return keys.getPartB(rec.id) ? 'ready_ram' : 'needs_unlock';
    case 'e2ee_passphrase':
    case 'shamir_threshold':
      return keys.getDek(rec.id) ? 'ready_ram' : 'needs_unlock';
    case 'e2ee_invite_xwing':
      return 'write_only';
    default:
      return 'needs_unlock';
  }
}

export function isAssignmentPending(
  assignment: Pick<SharedGroupAssignmentView, 'recipient_status' | 'synced_revision' | 'item_id'>,
  currentRevision: number,
): boolean {
  if (assignment.recipient_status === 'delivered' || assignment.recipient_status === 'disabled') {
    return false;
  }
  return assignment.synced_revision < currentRevision || assignment.item_id === null;
}

export type SyncSourceSelection =
  | { kind: 'ready'; assignment: SharedGroupAssignmentView; via: 'server' | 'ram' }
  | { kind: 'needs_unlock'; candidates: SharedGroupAssignmentView[] }
  | { kind: 'all_write_only' }
  | { kind: 'none' };

/**
 * Picks the best readable up-to-date sibling copy in a shared group without storing extra plaintext.
 * Priority: Tier 1 server-side -> unlocked Tier 2/3a/4 in RAM -> locked Tier 2/3a/4 -> all_write_only.
 */
export function findSyncSource(
  group: SharedGroupView,
  excludeRecipientId?: string,
  keys: KeyLookup = defaultSessionKeyLookup,
): SyncSourceSelection {
  const upToDate = group.assignments.filter(
    (a) =>
      a.item_id !== null &&
      a.synced_revision === group.current_revision &&
      a.recipient_id !== excludeRecipientId,
  );
  if (upToDate.length === 0) return { kind: 'none' };

  const tier1 = upToDate.find((a) => a.security_tier === 'silent_link');
  if (tier1) return { kind: 'ready', assignment: tier1, via: 'server' };

  const unlocked = upToDate.find((a) => {
    const r = classifyRecipientForRead(
      {
        id: a.recipient_id,
        name: a.recipient_name,
        security_tier: a.security_tier,
        status: a.recipient_status,
        has_xwing_pubkey: a.has_xwing_pubkey,
      },
      keys,
    );
    return r === 'ready_ram';
  });
  if (unlocked) return { kind: 'ready', assignment: unlocked, via: 'ram' };

  const lockable = upToDate.filter((a) => a.security_tier !== 'e2ee_invite_xwing');
  if (lockable.length > 0) return { kind: 'needs_unlock', candidates: lockable };

  return { kind: 'all_write_only' };
}

/**
 * Returns display-only co-recipient names (NEVER emails, IDs, or tokens) for a given target.
 */
export function buildCoRecipientNames(
  members: ReadonlyArray<{ id: string; name: string }>,
  targetRecipientId: string,
): string[] {
  return members
    .filter((m) => m.id !== targetRecipientId)
    .map((m) => m.name.trim())
    .filter((n) => n.length > 0);
}

/**
 * Embeds or strips display-only `co_recipients` names inside a JSON payload object.
 */
export function applyCoRecipientsToPayload(
  payload: Record<string, unknown>,
  showCoRecipients: boolean,
  coNames: readonly string[],
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...payload };
  if (showCoRecipients) {
    next.co_recipients = [...coNames];
  } else {
    delete next.co_recipients;
  }
  return next;
}

/**
 * Estimates additional encrypted disk/S3 storage bytes required to copy a media item
 * across `targetCount` recipient envelopes (each copy uses an independent `LSCT` v1 blob).
 */
export function estimateCopyStorageBytes(plaintextBytes: number, targetCount: number): number {
  if (plaintextBytes <= 0 || targetCount <= 0) return 0;
  const chunkCount = Math.max(1, Math.ceil(plaintextBytes / 65_536));
  const perCopy = 33 + plaintextBytes + chunkCount * 16;
  return perCopy * targetCount;
}

export function extractXWingPublicKey(rec: SharingRecipientSummary): string {
  const pk = rec.key_envelope?.public_key;
  return typeof pk === 'string' ? pk.trim() : '';
}

export interface EncryptedItemEnvelope {
  title: string;
  payload: unknown;
  isClientEncrypted: boolean;
  splitPartB?: string;
}

/**
 * Prepares a `letter` or `external_ref` for creation/update on any of the 5 security tiers.
 * Throws a descriptive error if a required key/part_b/public_key is missing.
 */
export function encryptItemForRecipient(
  rec: SharingRecipientSummary,
  itemId: string,
  title: string,
  payloadObj: Record<string, unknown>,
  keys: KeyLookup = defaultSessionKeyLookup,
): EncryptedItemEnvelope {
  const trimmedTitle = title.trim();
  switch (rec.security_tier) {
    case 'silent_link':
      return {
        title: trimmedTitle,
        payload: payloadObj,
        isClientEncrypted: false,
      };
    case 'split_channel': {
      const partB = keys.getPartB(rec.id);
      if (!partB) throw new Error(`Missing split_part_b for ${rec.name}`);
      return {
        title: trimmedTitle,
        payload: payloadObj,
        isClientEncrypted: false,
        splitPartB: partB,
      };
    }
    case 'e2ee_passphrase':
    case 'shamir_threshold': {
      const dek = keys.getDek(rec.id);
      if (!dek) throw new Error(`Recipient ${rec.name} is locked`);
      return {
        title: encryptItemField(dek, rec.id, `${itemId}:title`, trimmedTitle),
        payload: encryptItemField(dek, rec.id, itemId, JSON.stringify(payloadObj)),
        isClientEncrypted: true,
      };
    }
    case 'e2ee_invite_xwing': {
      const pubkey = extractXWingPublicKey(rec);
      if (!pubkey) throw new Error(`Recipient ${rec.name} has not accepted the X-Wing invite yet`);
      const itemDek = randomBytes(32);
      const xwing_key = wrapItemDekWithXWing(pubkey, rec.id, itemId, itemDek);
      const encTitle = encryptItemField(itemDek, rec.id, `${itemId}:title`, trimmedTitle);
      const data = encryptItemField(itemDek, rec.id, itemId, JSON.stringify(payloadObj));
      return {
        title: encTitle,
        payload: JSON.stringify({ v: 1, xwing_key, data }),
        isClientEncrypted: true,
      };
    }
    default:
      throw new Error(`Unsupported security tier: ${rec.security_tier}`);
  }
}

export interface PreparedMediaUpload {
  blob: Blob;
  title: string;
  payloadJson?: string;
  isClientEncrypted: boolean;
  splitPartB?: string;
}

/**
 * Prepares a `managed_media` file for upload into any of the 5 security tiers with independent
 * `LSCT` v1 encryption & AAD `(rec.id, itemId)` for client-side E2EE tiers.
 */
export function encryptMediaBlobForRecipient(
  rec: SharingRecipientSummary,
  itemId: string,
  title: string,
  filename: string,
  contentType: string,
  plaintextBytes: Uint8Array,
  coRecipients: readonly string[] | undefined,
  keys: KeyLookup = defaultSessionKeyLookup,
): PreparedMediaUpload {
  const baseMeta: Record<string, unknown> = { filename, content_type: contentType };
  if (coRecipients) baseMeta.co_recipients = [...coRecipients];

  switch (rec.security_tier) {
    case 'silent_link':
      return {
        blob: new Blob([plaintextBytes.buffer as ArrayBuffer], { type: contentType }),
        title,
        payloadJson: JSON.stringify(baseMeta),
        isClientEncrypted: false,
      };
    case 'split_channel': {
      const partB = keys.getPartB(rec.id);
      if (!partB) throw new Error(`Missing split_part_b for ${rec.name}`);
      return {
        blob: new Blob([plaintextBytes.buffer as ArrayBuffer], { type: contentType }),
        title,
        payloadJson: JSON.stringify(baseMeta),
        isClientEncrypted: false,
        splitPartB: partB,
      };
    }
    case 'e2ee_passphrase':
    case 'shamir_threshold': {
      const dek = keys.getDek(rec.id);
      if (!dek) throw new Error(`Recipient ${rec.name} is locked`);
      const encBlobBytes = encryptLsct(dek, rec.id, itemId, plaintextBytes);
      return {
        blob: new Blob([encBlobBytes.buffer as ArrayBuffer], { type: 'application/octet-stream' }),
        title: encryptItemField(dek, rec.id, `${itemId}:title`, title),
        payloadJson: encryptItemField(dek, rec.id, itemId, JSON.stringify(baseMeta)),
        isClientEncrypted: true,
      };
    }
    case 'e2ee_invite_xwing': {
      const pubkey = extractXWingPublicKey(rec);
      if (!pubkey) throw new Error(`Recipient ${rec.name} has not accepted the X-Wing invite yet`);
      const itemDek = randomBytes(32);
      const xwing_key = wrapItemDekWithXWing(pubkey, rec.id, itemId, itemDek);
      const encBlobBytes = encryptLsct(itemDek, rec.id, itemId, plaintextBytes);
      const encTitle = encryptItemField(itemDek, rec.id, `${itemId}:title`, title);
      const data = encryptItemField(itemDek, rec.id, itemId, JSON.stringify(baseMeta));
      return {
        blob: new Blob([encBlobBytes.buffer as ArrayBuffer], { type: 'application/octet-stream' }),
        title: encTitle,
        payloadJson: JSON.stringify({ v: 1, xwing_key, data }),
        isClientEncrypted: true,
      };
    }
    default:
      throw new Error(`Unsupported security tier: ${rec.security_tier}`);
  }
}

export async function fetchItemBlobBytes(
  recipientId: string,
  itemId: string,
  partB?: string | null,
): Promise<{ bytes: Uint8Array; isClientEncrypted: boolean; contentType: string }> {
  const headers = new Headers();
  const csrf = getCsrfToken();
  if (csrf) headers.set('X-CSRF-Token', csrf);
  if (partB?.trim()) headers.set('X-Part-B', partB.trim());
  const resp = await fetch(`/api/v1/recipients/${recipientId}/items/${itemId}/blob`, {
    method: 'GET',
    credentials: 'same-origin',
    headers,
  });
  if (!resp.ok) {
    throw new Error(`Failed to fetch media blob (${resp.status})`);
  }
  const buf = await resp.arrayBuffer();
  return {
    bytes: new Uint8Array(buf),
    isClientEncrypted: resp.headers.get('x-lascito-client-encrypted') === 'true',
    contentType: resp.headers.get('content-type') || 'application/octet-stream',
  };
}

export async function uploadPreparedMedia(
  recipientId: string,
  itemId: string,
  filename: string,
  contentType: string,
  prepared: PreparedMediaUpload,
  replaceItemId?: string | null,
): Promise<{ item_id: string }> {
  const fd = new FormData();
  if (replaceItemId) {
    fd.append('replace_item_id', replaceItemId);
  } else {
    fd.append('item_id', itemId);
  }
  fd.append('title', prepared.title);
  fd.append('content_type', contentType);
  fd.append('original_name', filename);
  fd.append('client_encrypted', prepared.isClientEncrypted ? 'true' : 'false');
  if (prepared.payloadJson) fd.append('payload', prepared.payloadJson);
  if (prepared.splitPartB) fd.append('split_part_b', prepared.splitPartB);
  fd.append('file', prepared.blob, prepared.isClientEncrypted ? `${filename}.lsct` : filename);

  const headers: Record<string, string> = {};
  if (prepared.splitPartB) headers['X-Part-B'] = prepared.splitPartB;

  const res = await uploadFormDataWithProgress<{ item_id: string }>(
    `/recipients/${recipientId}/media`,
    fd,
    { headers },
  );
  return { item_id: res.item_id ?? itemId };
}

/**
 * Saves (creates or updates) a `letter` or `external_ref` on a specific target recipient.
 */
export async function upsertItemForRecipient(
  rec: SharingRecipientSummary,
  itemType: 'letter' | 'external_ref',
  title: string,
  payloadObj: Record<string, unknown>,
  opts: {
    existingItemId?: string | null;
    includeInEmail?: boolean;
    keys?: KeyLookup;
  } = {},
): Promise<string> {
  const targetId = opts.existingItemId ?? crypto.randomUUID();
  const encItem = encryptItemForRecipient(
    rec,
    targetId,
    title,
    payloadObj,
    opts.keys ?? defaultSessionKeyLookup,
  );
  if (opts.existingItemId) {
    await apiFetch(`/recipients/${rec.id}/items/${targetId}`, {
      method: 'PUT',
      body: JSON.stringify({
        title: encItem.title,
        payload: encItem.payload,
        include_in_email: rec.security_tier === 'silent_link' ? Boolean(opts.includeInEmail) : false,
        split_part_b: encItem.splitPartB,
      }),
    });
  } else {
    await apiFetch(`/recipients/${rec.id}/items`, {
      method: 'POST',
      body: JSON.stringify({
        id: targetId,
        item_type: itemType,
        title: encItem.title,
        payload: encItem.payload,
        include_in_email: rec.security_tier === 'silent_link' ? Boolean(opts.includeInEmail) : false,
        is_client_encrypted: encItem.isClientEncrypted,
        split_part_b: encItem.splitPartB,
      }),
    });
  }
  return targetId;
}
