import { describe, expect, it } from 'vitest';
import {
  b64urlDecode,
  decryptItemField,
  decryptLsct,
  encryptItemField,
  encryptLsct,
  encryptLsctDeterministic,
  generateXWingIdentity,
  hexToBytes,
  openXWingSeedBackup,
  randomBytes,
  sealXWingSeedBackup,
  sha256Hex,
  unwrapDekWithPassphrase,
  unwrapDekWithXWingSeed,
  wrapDekWithPassphrase,
  wrapDekWithXWing,
} from './crypto';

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
});
