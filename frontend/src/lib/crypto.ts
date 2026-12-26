/**
 * Byte-for-byte TypeScript mirror of `src/crypto/stream.rs` and `docs/CRYPTO_SPEC.md`.
 *
 * Includes Post-Quantum Hybrid KEM `X-Wing` (`ML-KEM-768 + X25519`) via
 * `@noble/post-quantum/hybrid.js` for Tier 3 recipient invites.
 */

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { argon2id } from 'hash-wasm';

export const LSCT_MAGIC = new Uint8Array([0x4c, 0x53, 0x43, 0x54]); // "LSCT"
export const LSCT_VERSION = 0x01;
export const HEADER_LEN = 33;
export const TAG_LEN = 16;
export const DEFAULT_CHUNK_SIZE = 65_536;

const enc = new TextEncoder();
const dec = new TextDecoder();

export function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  const step = 65_536;
  for (let off = 0; off < len; off += step) {
    crypto.getRandomValues(out.subarray(off, Math.min(off + step, len)));
  }
  return out;
}

export function b64urlEncode(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function b64urlDecode(s: string): Uint8Array {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function u16le(n: number): Uint8Array {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, n, true);
  return out;
}

function u32le(n: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
}

function u64le(n: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function deriveItemKey(
  recipientDek: Uint8Array,
  salt: Uint8Array,
  recipientId: string,
  itemId: string,
): Uint8Array {
  const info = enc.encode(`lascito:v1:item:${recipientId}:${itemId}`);
  return hkdf(sha256, recipientDek, salt, info, 32);
}

export function buildItemAad(
  recipientId: string,
  itemId: string,
  chunkIndex: bigint,
  isFinal: boolean,
): Uint8Array {
  const rBytes = enc.encode(recipientId);
  const iBytes = enc.encode(itemId);
  return concatBytes(
    new Uint8Array([0x01]),
    u16le(rBytes.length),
    rBytes,
    u16le(iBytes.length),
    iBytes,
    u64le(chunkIndex),
    new Uint8Array([isFinal ? 0x01 : 0x00]),
  );
}

export interface BlobHeader {
  version: number;
  noncePrefix: Uint8Array;
  chunkSize: number;
  plaintextSize: bigint;
}

export function parseLsctHeader(bytes: Uint8Array): BlobHeader {
  if (bytes.length < HEADER_LEN) {
    throw new Error(`LSCT blob too short (${bytes.length} bytes)`);
  }
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== LSCT_MAGIC[i]) {
      throw new Error('Invalid LSCT magic bytes');
    }
  }
  const version = bytes[4];
  if (version !== LSCT_VERSION) {
    throw new Error(`Unsupported LSCT version: ${version}`);
  }
  const noncePrefix = bytes.slice(5, 21);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunkSize = view.getUint32(21, true);
  if (chunkSize === 0 || chunkSize > 16 * 1024 * 1024) {
    throw new Error(`Invalid LSCT chunk_size: ${chunkSize}`);
  }
  const plaintextSize = view.getBigUint64(25, true);
  return { version, noncePrefix, chunkSize, plaintextSize };
}

export function encryptLsctDeterministic(
  recipientDek: Uint8Array,
  recipientId: string,
  itemId: string,
  plaintext: Uint8Array,
  noncePrefix: Uint8Array,
  chunkSize: number = DEFAULT_CHUNK_SIZE,
): Uint8Array {
  if (noncePrefix.length !== 16) throw new Error('noncePrefix must be 16 bytes');
  const header = concatBytes(
    LSCT_MAGIC,
    new Uint8Array([LSCT_VERSION]),
    noncePrefix,
    u32le(chunkSize),
    u64le(BigInt(plaintext.length)),
  );
  const itemKey = deriveItemKey(recipientDek, noncePrefix, recipientId, itemId);
  const chunkCount = plaintext.length === 0 ? 1 : Math.ceil(plaintext.length / chunkSize);
  const parts: Uint8Array[] = [header];

  for (let i = 0; i < chunkCount; i++) {
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, plaintext.length);
    const isFinal = i + 1 === chunkCount;
    const nonce = concatBytes(noncePrefix, u64le(BigInt(i)));
    const aad = buildItemAad(recipientId, itemId, BigInt(i), isFinal);
    const ct = xchacha20poly1305(itemKey, nonce, aad).encrypt(plaintext.slice(start, end));
    parts.push(ct);
  }
  return concatBytes(...parts);
}

export function encryptLsct(
  recipientDek: Uint8Array,
  recipientId: string,
  itemId: string,
  plaintext: Uint8Array,
): Uint8Array {
  return encryptLsctDeterministic(recipientDek, recipientId, itemId, plaintext, randomBytes(16));
}

export function decryptLsct(
  recipientDek: Uint8Array,
  recipientId: string,
  itemId: string,
  encrypted: Uint8Array,
): Uint8Array {
  const hdr = parseLsctHeader(encrypted);
  const chunkCount =
    hdr.plaintextSize === 0n ? 1 : Number((hdr.plaintextSize + BigInt(hdr.chunkSize) - 1n) / BigInt(hdr.chunkSize));
  const expectedSize = BigInt(HEADER_LEN) + hdr.plaintextSize + BigInt(chunkCount) * BigInt(TAG_LEN);
  if (BigInt(encrypted.length) !== expectedSize) {
    throw new Error(`LSCT size mismatch: expected ${expectedSize}, got ${encrypted.length}`);
  }
  const itemKey = deriveItemKey(recipientDek, hdr.noncePrefix, recipientId, itemId);
  const out = new Uint8Array(Number(hdr.plaintextSize));
  let diskOffset = HEADER_LEN;
  let ptOffset = 0;

  for (let i = 0; i < chunkCount; i++) {
    const ptChunkLen =
      hdr.plaintextSize === 0n
        ? 0
        : Math.min(hdr.chunkSize, Number(hdr.plaintextSize) - ptOffset);
    const encLen = ptChunkLen + TAG_LEN;
    const isFinal = i + 1 === chunkCount;
    const nonce = concatBytes(hdr.noncePrefix, u64le(BigInt(i)));
    const aad = buildItemAad(recipientId, itemId, BigInt(i), isFinal);
    const pt = xchacha20poly1305(itemKey, nonce, aad).decrypt(
      encrypted.slice(diskOffset, diskOffset + encLen),
    );
    out.set(pt, ptOffset);
    diskOffset += encLen;
    ptOffset += ptChunkLen;
  }
  return out;
}

export interface FieldEnvelope {
  v: number;
  s: string;
  n: string;
  c: string;
}

export function encryptItemField(
  recipientDek: Uint8Array,
  recipientId: string,
  itemId: string,
  plaintext: string,
): string {
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const itemKey = deriveItemKey(recipientDek, salt, recipientId, itemId);
  const aad = buildItemAad(recipientId, itemId, 0n, true);
  const ct = xchacha20poly1305(itemKey, nonce, aad).encrypt(enc.encode(plaintext));
  const env: FieldEnvelope = {
    v: 1,
    s: b64urlEncode(salt),
    n: b64urlEncode(nonce),
    c: b64urlEncode(ct),
  };
  return JSON.stringify(env);
}

export function decryptItemField(
  recipientDek: Uint8Array,
  recipientId: string,
  itemId: string,
  envelopeJson: string,
): string {
  const env = JSON.parse(envelopeJson) as FieldEnvelope;
  if (env.v !== 1) throw new Error(`Unsupported field envelope version: ${env.v}`);
  const salt = b64urlDecode(env.s);
  const nonce = b64urlDecode(env.n);
  const ct = b64urlDecode(env.c);
  const itemKey = deriveItemKey(recipientDek, salt, recipientId, itemId);
  const aad = buildItemAad(recipientId, itemId, 0n, true);
  const pt = xchacha20poly1305(itemKey, nonce, aad).decrypt(ct);
  return dec.decode(pt);
}

// ---------------------------------------------------------------------------
// Tier 2: Split-Channel (`HKDF-SHA256(part_A || part_B)`)
// ---------------------------------------------------------------------------

export interface SplitChannelEnvelope {
  v: 1;
  tier: 'split_channel';
  salt: string;
  nonce: string;
  wrapped_dek: string;
  part_b_hint?: string;
}

export function unwrapDekTier2(
  partAB64: string,
  partBB64: string,
  recipientId: string,
  env: SplitChannelEnvelope,
): Uint8Array {
  const partA = b64urlDecode(partAB64.trim());
  const partB = b64urlDecode(partBB64.trim());
  const ikm = concatBytes(partA, partB);
  const salt = b64urlDecode(env.salt);
  const nonce = b64urlDecode(env.nonce);
  const info = enc.encode(`lascito:v1:tier2:${recipientId}`);
  const kek = hkdf(sha256, ikm, salt, info, 32);
  return xchacha20poly1305(kek, nonce, info).decrypt(b64urlDecode(env.wrapped_dek));
}

// ---------------------------------------------------------------------------
// Tier 3a: Zero-Knowledge Passphrase (Argon2id WASM + XChaCha20-Poly1305)
// ---------------------------------------------------------------------------

export interface E2eePassphraseEnvelope {
  v: 1;
  tier: 'e2ee_passphrase';
  kdf: 'argon2id';
  kdf_params: { m_kib: number; t: number; p: number };
  salt: string;
  nonce: string;
  wrapped_dek: string;
  passphrase_hint?: string;
}

async function deriveArgon2Key(
  passphrase: string,
  salt: Uint8Array,
  params = { m_kib: 65536, t: 3, p: 1 },
): Promise<Uint8Array> {
  return argon2id({
    password: passphrase,
    salt,
    parallelism: params.p,
    iterations: params.t,
    memorySize: params.m_kib,
    hashLength: 32,
    outputType: 'binary',
  });
}

export async function wrapDekWithPassphrase(
  passphrase: string,
  recipientId: string,
  dek: Uint8Array,
  hint?: string,
): Promise<E2eePassphraseEnvelope> {
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const kdf_params = { m_kib: 65536, t: 3, p: 1 };
  const kek = await deriveArgon2Key(passphrase, salt, kdf_params);
  const aad = enc.encode(`lascito:v1:passphrase:${recipientId}`);
  const wrapped = xchacha20poly1305(kek, nonce, aad).encrypt(dek);
  return {
    v: 1,
    tier: 'e2ee_passphrase',
    kdf: 'argon2id',
    kdf_params,
    salt: b64urlEncode(salt),
    nonce: b64urlEncode(nonce),
    wrapped_dek: b64urlEncode(wrapped),
    ...(hint ? { passphrase_hint: hint } : {}),
  };
}

export async function unwrapDekWithPassphrase(
  passphrase: string,
  recipientId: string,
  env: E2eePassphraseEnvelope,
): Promise<Uint8Array> {
  const salt = b64urlDecode(env.salt);
  const nonce = b64urlDecode(env.nonce);
  const kek = await deriveArgon2Key(passphrase, salt, env.kdf_params);
  const aad = enc.encode(`lascito:v1:passphrase:${recipientId}`);
  return xchacha20poly1305(kek, nonce, aad).decrypt(b64urlDecode(env.wrapped_dek));
}

// ---------------------------------------------------------------------------
// Tier 3b: Zero-Knowledge Post-Quantum Hybrid KEM `X-Wing` (ML-KEM-768 + X25519)
// ---------------------------------------------------------------------------

export interface E2eeXWingEnvelope {
  v: 1;
  tier: 'e2ee_invite_xwing';
  kem: 'ml_kem768_x25519';
  public_key: string;
  mode?: 'per_item';
  kem_ciphertext?: string;
  salt?: string;
  nonce?: string;
  wrapped_dek?: string;
  encrypted_seed_backup?: string;
}

export interface XWingItemKeyEnvelope {
  v: 1;
  kem: 'ml_kem768_x25519';
  ct: string;
  s: string;
  n: string;
  w: string;
}

export interface XWingWrappedPayload {
  v: 1;
  xwing_key: XWingItemKeyEnvelope;
  data?: string;
}

export function isXWingWrappedPayload(val: unknown): val is XWingWrappedPayload {
  if (!val || typeof val !== 'object') return false;
  const o = val as Record<string, unknown>;
  if (o.v !== 1 || !o.xwing_key || typeof o.xwing_key !== 'object') return false;
  const k = o.xwing_key as Record<string, unknown>;
  return (
    k.v === 1 &&
    k.kem === 'ml_kem768_x25519' &&
    typeof k.ct === 'string' &&
    typeof k.s === 'string' &&
    typeof k.n === 'string' &&
    typeof k.w === 'string'
  );
}

export interface XWingIdentity {
  seedB64: string;
  publicKeyB64: string;
  secretKey: Uint8Array;
}

/** Generates a Post-Quantum Hybrid X-Wing (ML-KEM-768 + X25519) keypair from a 32-byte seed. */
export function generateXWingIdentity(existingSeed?: Uint8Array): XWingIdentity {
  const seed = existingSeed ?? randomBytes(32);
  if (seed.length !== 32) throw new Error('X-Wing seed must be 32 bytes');
  const keys = ml_kem768_x25519.keygen(seed);
  return {
    seedB64: b64urlEncode(seed),
    publicKeyB64: b64urlEncode(keys.publicKey),
    secretKey: keys.secretKey,
  };
}

/** Derives both public and secret X-Wing keys from the recipient's 32-byte base64url seed. */
export function deriveXWingKeypairFromSeed(seedB64: string): { publicKeyB64: string; secretKey: Uint8Array } {
  const seed = b64urlDecode(seedB64.trim());
  if (seed.length !== 32) throw new Error('X-Wing seed must be 32 bytes');
  const keys = ml_kem768_x25519.keygen(seed);
  return {
    publicKeyB64: b64urlEncode(keys.publicKey),
    secretKey: keys.secretKey,
  };
}

/**
 * Multi-session Post-Quantum per-item encapsulation: wraps a fresh 32-byte `item_dek`
 * under the recipient's X-Wing public key using ephemeral `ML-KEM-768 + X25519`.
 * Domain-separated with `lascito:v1:xwing-item:{recipient_id}:{item_id}`.
 */
export function wrapItemDekWithXWing(
  publicKeyB64: string,
  recipientId: string,
  itemId: string,
  itemDek: Uint8Array,
): XWingItemKeyEnvelope {
  if (itemDek.length !== 32) throw new Error('itemDek must be 32 bytes');
  const publicKey = b64urlDecode(publicKeyB64);
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const info = enc.encode(`lascito:v1:xwing-item:${recipientId}:${itemId}`);
  const kek = hkdf(sha256, sharedSecret, salt, info, 32);
  const wrapped = xchacha20poly1305(kek, nonce, info).encrypt(itemDek);
  return {
    v: 1,
    kem: 'ml_kem768_x25519',
    ct: b64urlEncode(cipherText),
    s: b64urlEncode(salt),
    n: b64urlEncode(nonce),
    w: b64urlEncode(wrapped),
  };
}

/** Recovers a per-item 32-byte `item_dek` using the recipient's X-Wing secret key. */
export function unwrapItemDekWithXWing(
  secretKey: Uint8Array,
  recipientId: string,
  itemId: string,
  keyEnv: XWingItemKeyEnvelope,
): Uint8Array {
  if (keyEnv.v !== 1 || keyEnv.kem !== 'ml_kem768_x25519') {
    throw new Error('Unsupported X-Wing item key envelope');
  }
  const cipherText = b64urlDecode(keyEnv.ct);
  const sharedSecret = ml_kem768_x25519.decapsulate(cipherText, secretKey);
  const salt = b64urlDecode(keyEnv.s);
  const nonce = b64urlDecode(keyEnv.n);
  const info = enc.encode(`lascito:v1:xwing-item:${recipientId}:${itemId}`);
  const kek = hkdf(sha256, sharedSecret, salt, info, 32);
  return xchacha20poly1305(kek, nonce, info).decrypt(b64urlDecode(keyEnv.w));
}

/** Encapsulates a fresh `recipient_DEK` under the recipient's X-Wing public key. */
export function wrapDekWithXWing(
  publicKeyB64: string,
  recipientId: string,
  dek: Uint8Array,
  encryptedSeedBackup?: string,
): E2eeXWingEnvelope {
  const publicKey = b64urlDecode(publicKeyB64);
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const info = enc.encode(`lascito:v1:xwing:${recipientId}`);
  const kek = hkdf(sha256, sharedSecret, salt, info, 32);
  const wrapped = xchacha20poly1305(kek, nonce, info).encrypt(dek);
  return {
    v: 1,
    tier: 'e2ee_invite_xwing',
    kem: 'ml_kem768_x25519',
    public_key: publicKeyB64,
    kem_ciphertext: b64urlEncode(cipherText),
    salt: b64urlEncode(salt),
    nonce: b64urlEncode(nonce),
    wrapped_dek: b64urlEncode(wrapped),
    ...(encryptedSeedBackup ? { encrypted_seed_backup: encryptedSeedBackup } : {}),
  };
}

/** Recovers `recipient_DEK` using the recipient's 32-byte X-Wing seed (base64url). */
export function unwrapDekWithXWingSeed(
  seedB64: string,
  recipientId: string,
  env: E2eeXWingEnvelope,
): Uint8Array {
  if (!env.kem_ciphertext || !env.salt || !env.nonce || !env.wrapped_dek) {
    throw new Error('X-Wing envelope is incomplete (owner has not sealed it yet)');
  }
  const seed = b64urlDecode(seedB64.trim());
  const { secretKey } = ml_kem768_x25519.keygen(seed);
  const cipherText = b64urlDecode(env.kem_ciphertext);
  const sharedSecret = ml_kem768_x25519.decapsulate(cipherText, secretKey);
  const salt = b64urlDecode(env.salt);
  const nonce = b64urlDecode(env.nonce);
  const info = enc.encode(`lascito:v1:xwing:${recipientId}`);
  const kek = hkdf(sha256, sharedSecret, salt, info, 32);
  return xchacha20poly1305(kek, nonce, info).decrypt(b64urlDecode(env.wrapped_dek));
}

export async function sealXWingSeedBackup(seedB64: string, passphrase: string): Promise<string> {
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const kek = await deriveArgon2Key(passphrase, salt);
  const aad = enc.encode('lascito:v1:xwing-seed-backup');
  const ct = xchacha20poly1305(kek, nonce, aad).encrypt(b64urlDecode(seedB64));
  return JSON.stringify({
    v: 1,
    s: b64urlEncode(salt),
    n: b64urlEncode(nonce),
    c: b64urlEncode(ct),
  });
}

export async function openXWingSeedBackup(backupJson: string, passphrase: string): Promise<string> {
  const env = JSON.parse(backupJson) as FieldEnvelope;
  const kek = await deriveArgon2Key(passphrase, b64urlDecode(env.s));
  const aad = enc.encode('lascito:v1:xwing-seed-backup');
  const seed = xchacha20poly1305(kek, b64urlDecode(env.n), aad).decrypt(b64urlDecode(env.c));
  return b64urlEncode(seed);
}

/** Convenience: computes SHA-256 hex digest (used in tests). */
export function sha256Hex(bytes: Uint8Array): string {
  return bytesToHex(sha256(bytes));
}
