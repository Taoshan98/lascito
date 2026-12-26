import { describe, expect, it } from 'vitest';
import { unzipSync } from 'fflate';
import {
  b64urlDecode,
  decryptItemField,
  decryptLsct,
  deriveXWingKeypairFromSeed,
  encryptItemField,
  encryptLsct,
  encryptLsctDeterministic,
  generateXWingIdentity,
  hexToBytes,
  isXWingWrappedPayload,
  openXWingSeedBackup,
  randomBytes,
  sealXWingSeedBackup,
  sha256Hex,
  unwrapDekWithPassphrase,
  unwrapDekWithXWingSeed,
  unwrapItemDekWithXWing,
  wrapDekWithPassphrase,
  wrapDekWithXWing,
  wrapItemDekWithXWing,
} from './crypto';
import { buildDecryptedZip } from './zip';

// Pinned golden vector emitted by `cargo test crypto::stream::tests::cross_language_deterministic_vector`
const RUST_LSCT_V1_SHA256 = '51ba50e826d8cdb5aab9a6f9101af5b2b6d1ad903a87b395c3c8dce8386dd52f';
const RUST_LSCT_V1_HEX =
  '4c534354012222222222222222222222222222222210000000340000000000000054d0fccef29eecd586f14615fca81052658914e858fcd820c96ba61c629c1107d1f85ff1e159adc1f7747b4d637e6d23bf71c9b99774ade8348fa1128f9080c60c6dfbef17ddd6b27856ce95ac9b9b62fd029e4469193e75a4c8e05ccb3d711518126a6b9c9f288e1a1e10ce120ec619649bf435';

describe('LSCT v1 cross-language & Post-Quantum crypto', () => {
  it('matches the Rust LSCT v1 golden test vector byte-for-byte', () => {
    const dek = new Uint8Array(32).fill(0x11);
    const noncePrefix = new Uint8Array(16).fill(0x22);
    const plaintext = new TextEncoder().encode('Lascito PQ-ready LSCT v1 cross-language test vector!');

    const encrypted = encryptLsctDeterministic(dek, 'rec-vec', 'item-vec', plaintext, noncePrefix, 16);
    expect(sha256Hex(encrypted)).toBe(RUST_LSCT_V1_SHA256);

    const decryptedFromRust = decryptLsct(dek, 'rec-vec', 'item-vec', hexToBytes(RUST_LSCT_V1_HEX));
    expect(new TextDecoder().decode(decryptedFromRust)).toBe(
      'Lascito PQ-ready LSCT v1 cross-language test vector!',
    );
  });

  it('roundtrips multi-chunk and empty LSCT blobs and detects tampering', () => {
    const dek = randomBytes(32);
    const big = randomBytes(150_000);
    const enc = encryptLsct(dek, 'rec-1', 'video-1', big);
    expect(decryptLsct(dek, 'rec-1', 'video-1', enc)).toEqual(big);

    const emptyEnc = encryptLsct(dek, 'rec-1', 'empty-1', new Uint8Array(0));
    expect(decryptLsct(dek, 'rec-1', 'empty-1', emptyEnc)).toEqual(new Uint8Array(0));

    // Tamper 1 bit
    const bad = enc.slice();
    bad[40] ^= 0x01;
    expect(() => decryptLsct(dek, 'rec-1', 'video-1', bad)).toThrow();
    // Wrong recipient_id
    expect(() => decryptLsct(dek, 'rec-other', 'video-1', enc)).toThrow();
  });

  it('roundtrips encrypted text field envelopes', () => {
    const dek = randomBytes(32);
    const sealed = encryptItemField(dek, 'rec-f', 'item-f', 'Ciao famiglia ❤️');
    expect(decryptItemField(dek, 'rec-f', 'item-f', sealed)).toBe('Ciao famiglia ❤️');
    expect(() => decryptItemField(dek, 'rec-other', 'item-f', sealed)).toThrow();
  });

  it('roundtrips Post-Quantum Hybrid X-Wing (ML-KEM-768 + X25519) key encapsulation', () => {
    const identity = generateXWingIdentity();
    // X-Wing public key is 1216 bytes (1184 ML-KEM-768 + 32 X25519)
    expect(b64urlDecode(identity.publicKeyB64).length).toBe(1216);

    const dek = randomBytes(32);
    const envelope = wrapDekWithXWing(identity.publicKeyB64, 'rec-pq', dek);
    expect(envelope.kem).toBe('ml_kem768_x25519');

    const recovered = unwrapDekWithXWingSeed(identity.seedB64, 'rec-pq', envelope);
    expect(recovered).toEqual(dek);

    const wrongIdentity = generateXWingIdentity();
    expect(() => unwrapDekWithXWingSeed(wrongIdentity.seedB64, 'rec-pq', envelope)).toThrow();
    expect(() => unwrapDekWithXWingSeed(identity.seedB64, 'rec-other', envelope)).toThrow();
  });

  it('roundtrips Argon2id passphrase wrapping & X-Wing seed backup', async () => {
    const dek = randomBytes(32);
    const env = await wrapDekWithPassphrase('passphrase-molto-lunga', 'rec-p', dek, 'family word');
    const recovered = await unwrapDekWithPassphrase('passphrase-molto-lunga', 'rec-p', env);
    expect(recovered).toEqual(dek);
    await expect(unwrapDekWithPassphrase('wrong', 'rec-p', env)).rejects.toThrow();

    const id = generateXWingIdentity();
    const backup = await sealXWingSeedBackup(id.seedB64, 'backup-pass-123');
    const restored = await openXWingSeedBackup(backup, 'backup-pass-123');
    expect(restored).toBe(id.seedB64);
  }, 30_000);

  it('supports multi-session per-item X-Wing encapsulation and client ZIP assembly', async () => {
    const id = generateXWingIdentity();
    const wrong = generateXWingIdentity();
    const recipientId = 'rec-ms';

    // Session 1: owner has ONLY publicKeyB64, encrypts letter + LSCT media blob
    const dek1 = randomBytes(32);
    const wrap1 = wrapItemDekWithXWing(id.publicKeyB64, recipientId, 'item-1', dek1);
    const t1 = encryptItemField(dek1, recipientId, 'item-1:title', 'Lettera 1');
    const d1 = encryptItemField(dek1, recipientId, 'item-1', JSON.stringify({ markdown: 'Ciao' }));
    const payload1 = { v: 1 as const, xwing_key: wrap1, data: d1 };
    expect(isXWingWrappedPayload(payload1)).toBe(true);

    const mediaPt = randomBytes(70_000);
    const dekMedia = randomBytes(32);
    const wrapMedia = wrapItemDekWithXWing(id.publicKeyB64, recipientId, 'media-1', dekMedia);
    const mediaEnc = encryptLsct(dekMedia, recipientId, 'media-1', mediaPt);

    // Session 2 (independent): owner still has ONLY publicKeyB64, adds a note
    const dek2 = randomBytes(32);
    const wrap2 = wrapItemDekWithXWing(id.publicKeyB64, recipientId, 'item-2', dek2);
    const d2 = encryptItemField(dek2, recipientId, 'item-2', JSON.stringify({ notes: 'Chiave' }));

    // Recipient recovers keypair from seed and verifies public key matches
    const derived = deriveXWingKeypairFromSeed(id.seedB64);
    expect(derived.publicKeyB64).toBe(id.publicKeyB64);

    const rDek1 = unwrapItemDekWithXWing(derived.secretKey, recipientId, 'item-1', wrap1);
    expect(decryptItemField(rDek1, recipientId, 'item-1:title', t1)).toBe('Lettera 1');
    expect(JSON.parse(decryptItemField(rDek1, recipientId, 'item-1', d1)).markdown).toBe('Ciao');

    const rDek2 = unwrapItemDekWithXWing(derived.secretKey, recipientId, 'item-2', wrap2);
    expect(JSON.parse(decryptItemField(rDek2, recipientId, 'item-2', d2)).notes).toBe('Chiave');

    const rDekMedia = unwrapItemDekWithXWing(derived.secretKey, recipientId, 'media-1', wrapMedia);
    const mediaDec = decryptLsct(rDekMedia, recipientId, 'media-1', mediaEnc);
    expect(mediaDec).toEqual(mediaPt);

    // Wrong seed or wrong itemId must fail
    expect(() => unwrapItemDekWithXWing(wrong.secretKey, recipientId, 'item-1', wrap1)).toThrow();
    expect(() => unwrapItemDekWithXWing(derived.secretKey, recipientId, 'other-item', wrap1)).toThrow();

    // Client-side ZIP assembly roundtrip
    const zipBlob = await buildDecryptedZip([
      { path: '01-Lettera.md', data: new TextEncoder().encode('Ciao') },
      { path: 'media/02-clip.bin', data: mediaDec, store: true },
    ]);
    const zipBuf = new Uint8Array(await zipBlob.arrayBuffer());
    const extracted = unzipSync(zipBuf);
    expect(new TextDecoder().decode(extracted['01-Lettera.md'])).toBe('Ciao');
    expect(extracted['media/02-clip.bin']).toEqual(mediaPt);
  });
});
