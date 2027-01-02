import { describe, expect, it } from 'vitest';
import {
  decryptItemField,
  decryptLsct,
  generateXWingIdentity,
  isXWingWrappedPayload,
  randomBytes,
  unwrapItemDekWithXWing,
} from './crypto';
import { combineShares, splitSecret } from './shamir';
import {
  applyCoRecipientsToPayload,
  buildCoRecipientNames,
  classifyRecipientForRead,
  classifyRecipientForWrite,
  encryptItemForRecipient,
  encryptMediaBlobForRecipient,
  estimateCopyStorageBytes,
  findSyncSource,
  isAssignmentPending,
  type KeyLookup,
  type SharedGroupView,
  type SharingRecipientSummary,
} from './sharing';

function makeLookup(deks: Record<string, Uint8Array> = {}, parts: Record<string, string> = {}): KeyLookup {
  return {
    getDek: (id) => deks[id] ?? null,
    getPartB: (id) => parts[id] ?? null,
  };
}

describe('Plan 05 — multi-recipient sharing engine (Zero Blast Radius)', () => {
  it('classifies write/read readiness accurately across all 5 security tiers', () => {
    const xwingId = generateXWingIdentity();
    const r1: SharingRecipientSummary = { id: 'r1', name: 'Tier1', security_tier: 'silent_link', status: 'active' };
    const r2: SharingRecipientSummary = { id: 'r2', name: 'Tier2', security_tier: 'split_channel', status: 'active' };
    const r3a: SharingRecipientSummary = { id: 'r3a', name: 'Tier3a', security_tier: 'e2ee_passphrase', status: 'active' };
    const r3bActive: SharingRecipientSummary = {
      id: 'r3b-ok',
      name: 'Tier3b',
      security_tier: 'e2ee_invite_xwing',
      status: 'active',
      key_envelope: { public_key: xwingId.publicKeyB64 },
    };
    const r3bPending: SharingRecipientSummary = {
      id: 'r3b-p',
      name: 'Tier3bPending',
      security_tier: 'e2ee_invite_xwing',
      status: 'pending_invite',
      key_envelope: { public_key: '' },
    };
    const r4: SharingRecipientSummary = { id: 'r4', name: 'Tier4', security_tier: 'shamir_threshold', status: 'active' };
    const rDel: SharingRecipientSummary = { id: 'rdel', name: 'Del', security_tier: 'silent_link', status: 'delivered' };
    const rDis: SharingRecipientSummary = { id: 'rdis', name: 'Dis', security_tier: 'silent_link', status: 'disabled' };

    const emptyKeys = makeLookup();
    expect(classifyRecipientForWrite(r1, emptyKeys)).toBe('ready_server');
    expect(classifyRecipientForWrite(r2, emptyKeys)).toBe('needs_unlock');
    expect(classifyRecipientForWrite(r3a, emptyKeys)).toBe('needs_unlock');
    expect(classifyRecipientForWrite(r3bActive, emptyKeys)).toBe('ready_xwing');
    expect(classifyRecipientForWrite(r3bPending, emptyKeys)).toBe('pending_invite');
    expect(classifyRecipientForWrite(r4, emptyKeys)).toBe('needs_unlock');
    expect(classifyRecipientForWrite(rDel, emptyKeys)).toBe('delivered');
    expect(classifyRecipientForWrite(rDis, emptyKeys)).toBe('disabled');

    // Tier 3b X-Wing is NEVER readable as a sync source
    expect(classifyRecipientForRead(r3bActive, emptyKeys)).toBe('write_only');
    expect(classifyRecipientForRead(r1, emptyKeys)).toBe('ready_server');
    expect(classifyRecipientForRead(r2, makeLookup({}, { r2: 'part-b-demo' }))).toBe('ready_ram');
    expect(classifyRecipientForRead(r3a, makeLookup({ r3a: randomBytes(32) }))).toBe('ready_ram');
    expect(classifyRecipientForRead(r4, makeLookup({ r4: randomBytes(32) }))).toBe('ready_ram');
  });

  it('encrypts items & media independently for Tier 2, Tier 3a, Tier 3b X-Wing (no unlock), and Tier 4 Shamir', async () => {
    const xwing = generateXWingIdentity();
    const dek3a = randomBytes(32);
    const dek4Orig = randomBytes(32);
    const shares4 = splitSecret(dek4Orig, 2, 3);
    const dek4 = combineShares([shares4[0], shares4[2]]);

    const keys = makeLookup(
      { r3a: dek3a, r4: dek4 },
      { r2: 'secret-part-b' },
    );

    const r2: SharingRecipientSummary = { id: 'r2', name: 'Bob', security_tier: 'split_channel', status: 'active' };
    const r3a: SharingRecipientSummary = { id: 'r3a', name: 'Clara', security_tier: 'e2ee_passphrase', status: 'active' };
    const r3b: SharingRecipientSummary = {
      id: 'r3b',
      name: 'Dario',
      security_tier: 'e2ee_invite_xwing',
      status: 'active',
      key_envelope: { public_key: xwing.publicKeyB64 },
    };
    const r4: SharingRecipientSummary = { id: 'r4', name: 'Elena', security_tier: 'shamir_threshold', status: 'active' };

    const members = [
      { id: 'r2', name: 'Bob' },
      { id: 'r3a', name: 'Clara' },
      { id: 'r3b', name: 'Dario' },
      { id: 'r4', name: 'Elena' },
    ];

    const namesForClara = buildCoRecipientNames(members, 'r3a');
    expect(namesForClara).toEqual(['Bob', 'Dario', 'Elena']);
    const payload = applyCoRecipientsToPayload({ markdown: 'Shared **text**' }, true, namesForClara);
    expect(payload.co_recipients).toEqual(['Bob', 'Dario', 'Elena']);
    expect(JSON.stringify(payload)).not.toContain('r3b');

    // Tier 2 passes transient part_b
    const enc2 = encryptItemForRecipient(r2, 'i2', 'Doc', payload, keys);
    expect(enc2.splitPartB).toBe('secret-part-b');
    expect(enc2.isClientEncrypted).toBe(false);

    // Tier 3a roundtrip under independent DEK + AAD
    const enc3a = encryptItemForRecipient(r3a, 'i3a', 'Doc', payload, keys);
    expect(enc3a.isClientEncrypted).toBe(true);
    expect(decryptItemField(dek3a, 'r3a', 'i3a:title', enc3a.title)).toBe('Doc');
    const dec3aPayload = JSON.parse(decryptItemField(dek3a, 'r3a', 'i3a', String(enc3a.payload)));
    expect(dec3aPayload.co_recipients).toEqual(['Bob', 'Dario', 'Elena']);
    // Wrong AAD fails
    expect(() => decryptItemField(dek3a, 'r4', 'i3a', String(enc3a.payload))).toThrow();

    // Tier 3b X-Wing encrypts without ANY session unlock, recipient decrypts with private key
    const enc3b = encryptItemForRecipient(r3b, 'i3b', 'Doc', payload, makeLookup());
    expect(enc3b.isClientEncrypted).toBe(true);
    const wrapped = JSON.parse(String(enc3b.payload));
    expect(isXWingWrappedPayload(wrapped)).toBe(true);
    const itemDek3b = unwrapItemDekWithXWing(xwing.secretKey, 'r3b', 'i3b', wrapped.xwing_key);
    expect(decryptItemField(itemDek3b, 'r3b', 'i3b:title', enc3b.title)).toBe('Doc');
    const dec3bPayload = JSON.parse(decryptItemField(itemDek3b, 'r3b', 'i3b', wrapped.data));
    expect(dec3bPayload.markdown).toBe('Shared **text**');

    // Tier 4 Shamir media roundtrip
    const mediaPt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const prep4 = encryptMediaBlobForRecipient(r4, 'm4', 'Photo', 'p.bin', 'application/octet-stream', mediaPt, ['Clara'], keys);
    expect(prep4.isClientEncrypted).toBe(true);
    const encBytes = new Uint8Array(await prep4.blob.arrayBuffer());
    expect(decryptLsct(dek4, 'r4', 'm4', encBytes)).toEqual(mediaPt);
  });

  it('detects pending sync state and selects the best readable sibling (including all-write-only edge case)', () => {
    const baseGroup: SharedGroupView = {
      id: 'g1',
      item_type: 'letter',
      current_revision: 3,
      show_co_recipients: false,
      created_at: 1,
      updated_at: 2,
      assignments: [
        {
          recipient_id: 'r-xwing',
          recipient_name: 'XWing',
          recipient_status: 'active',
          security_tier: 'e2ee_invite_xwing',
          has_xwing_pubkey: true,
          item_id: 'i-xw',
          synced_revision: 3,
          current_revision: 3,
          pending: false,
          updated_at: 2,
        },
        {
          recipient_id: 'r-lag',
          recipient_name: 'Lagging',
          recipient_status: 'active',
          security_tier: 'e2ee_passphrase',
          has_xwing_pubkey: false,
          item_id: 'i-lag',
          synced_revision: 1,
          current_revision: 3,
          pending: true,
          updated_at: 1,
        },
      ],
    };

    expect(isAssignmentPending(baseGroup.assignments[0], 3)).toBe(false);
    expect(isAssignmentPending(baseGroup.assignments[1], 3)).toBe(true);
    expect(
      isAssignmentPending({ recipient_status: 'delivered', synced_revision: 1, item_id: 'x' }, 3),
    ).toBe(false);
    expect(
      isAssignmentPending({ recipient_status: 'disabled', synced_revision: 1, item_id: null }, 3),
    ).toBe(false);

    // Only Tier 3b sibling is up to date -> all_write_only
    expect(findSyncSource(baseGroup, 'r-lag', makeLookup())).toEqual({ kind: 'all_write_only' });

    // Add a locked Tier 3a sibling -> needs_unlock
    baseGroup.assignments.push({
      recipient_id: 'r-3a',
      recipient_name: 'Clara',
      recipient_status: 'active',
      security_tier: 'e2ee_passphrase',
      has_xwing_pubkey: false,
      item_id: 'i-3a',
      synced_revision: 3,
      current_revision: 3,
      pending: false,
      updated_at: 2,
    });
    const srcLocked = findSyncSource(baseGroup, 'r-lag', makeLookup());
    expect(srcLocked.kind).toBe('needs_unlock');

    // Unlock Tier 3a -> ready via RAM
    const srcUnlocked = findSyncSource(baseGroup, 'r-lag', makeLookup({ 'r-3a': randomBytes(32) }));
    expect(srcUnlocked.kind).toBe('ready');
    if (srcUnlocked.kind === 'ready') {
      expect(srcUnlocked.via).toBe('ram');
      expect(srcUnlocked.assignment.recipient_id).toBe('r-3a');
    }

    // Add Tier 1 sibling -> preferred server source
    baseGroup.assignments.push({
      recipient_id: 'r-1',
      recipient_name: 'Ana',
      recipient_status: 'active',
      security_tier: 'silent_link',
      has_xwing_pubkey: false,
      item_id: 'i-1',
      synced_revision: 3,
      current_revision: 3,
      pending: false,
      updated_at: 2,
    });
    const srcT1 = findSyncSource(baseGroup, 'r-lag', makeLookup({ 'r-3a': randomBytes(32) }));
    expect(srcT1.kind).toBe('ready');
    if (srcT1.kind === 'ready') {
      expect(srcT1.via).toBe('server');
      expect(srcT1.assignment.recipient_id).toBe('r-1');
    }
  });

  it('estimates additional storage for managed_media copies accurately', () => {
    const oneMb = 1024 * 1024;
    const est2 = estimateCopyStorageBytes(oneMb, 2);
    expect(est2).toBeGreaterThan(oneMb * 2);
    expect(est2).toBeLessThan(oneMb * 2 + 2048);
    expect(estimateCopyStorageBytes(0, 3)).toBe(0);
    expect(estimateCopyStorageBytes(oneMb, 0)).toBe(0);
  });
});
