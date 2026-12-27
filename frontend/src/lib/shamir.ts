/**
 * Pure TypeScript Shamir Secret Sharing over GF(256) (AES polynomial 0x11B).
 *
 * Supports `2 <= threshold (K) <= totalShares (N) <= 10` using CSPRNG `crypto.getRandomValues`.
 * Share format: `LSCT-S1-<k>-<idx>-<b64url(payload || sha256_4b)>`
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { b64urlDecode, b64urlEncode, randomBytes } from './crypto';

const SHARE_PREFIX = 'LSCT-S1';
const CHECKSUM_LEN = 4;

export interface ParsedShare {
  threshold: number;
  index: number;
  payload: Uint8Array;
}

/** GF(256) multiplication with AES irreducible polynomial x^8 + x^4 + x^3 + x + 1 (0x11B). */
function gfMul(a: number, b: number): number {
  let x = a & 0xff;
  let y = b & 0xff;
  let res = 0;
  for (let i = 0; i < 8; i++) {
    const mask = -(y & 1);
    res ^= x & mask;
    const hi = x & 0x80;
    x = (x << 1) & 0xff;
    if (hi) x ^= 0x1b;
    y >>= 1;
  }
  return res & 0xff;
}

function gfPow(base: number, exp: number): number {
  let res = 1;
  let b = base & 0xff;
  let e = exp;
  while (e > 0) {
    if (e & 1) res = gfMul(res, b);
    b = gfMul(b, b);
    e >>= 1;
  }
  return res;
}

/** Multiplicative inverse in GF(256) via Fermat's Little Theorem: a^254. */
function gfInv(a: number): number {
  if ((a & 0xff) === 0) throw new Error('GF(256) division by zero');
  return gfPow(a, 254);
}

function computeChecksum(threshold: number, index: number, payload: Uint8Array): Uint8Array {
  const buf = new Uint8Array(3 + payload.length);
  buf[0] = 0x01;
  buf[1] = threshold & 0xff;
  buf[2] = index & 0xff;
  buf.set(payload, 3);
  return sha256(buf).slice(0, CHECKSUM_LEN);
}

function evalPolynomial(coeffs: Uint8Array, x: number): number {
  // Horner's method: coeffs[0] is constant term (secret byte), coeffs[k-1] highest degree.
  let acc = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    acc = gfMul(acc, x) ^ coeffs[i];
  }
  return acc & 0xff;
}

function lagrangeAt(points: Array<{ x: number; y: number }>, targetX: number): number {
  let acc = 0;
  for (let i = 0; i < points.length; i++) {
    let num = 1;
    let den = 1;
    for (let j = 0; j < points.length; j++) {
      if (i === j) continue;
      num = gfMul(num, targetX ^ points[j].x);
      den = gfMul(den, points[i].x ^ points[j].x);
    }
    const basis = gfMul(num, gfInv(den));
    acc ^= gfMul(points[i].y, basis);
  }
  return acc & 0xff;
}

export function splitSecret(secret: Uint8Array, threshold: number, totalShares: number): string[] {
  if (secret.length === 0) {
    throw new Error('Secret must not be empty');
  }
  if (
    !Number.isInteger(threshold) ||
    !Number.isInteger(totalShares) ||
    threshold < 2 ||
    threshold > totalShares ||
    totalShares > 10
  ) {
    throw new Error('Invalid Shamir parameters: require 2 <= K <= N <= 10');
  }

  const payloads: Uint8Array[] = Array.from({ length: totalShares }, () => new Uint8Array(secret.length));
  const coeffs = new Uint8Array(threshold);

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    coeffs[0] = secret[byteIdx];
    const rand = randomBytes(threshold - 1);
    coeffs.set(rand, 1);
    for (let s = 0; s < totalShares; s++) {
      const x = s + 1;
      payloads[s][byteIdx] = evalPolynomial(coeffs, x);
    }
  }
  coeffs.fill(0);

  return payloads.map((payload, idx) => {
    const shareIndex = idx + 1;
    const checksum = computeChecksum(threshold, shareIndex, payload);
    const body = new Uint8Array(payload.length + CHECKSUM_LEN);
    body.set(payload, 0);
    body.set(checksum, payload.length);
    return `${SHARE_PREFIX}-${threshold}-${shareIndex}-${b64urlEncode(body)}`;
  });
}

export function parseShare(raw: string): ParsedShare {
  const clean = raw.trim().replace(/\s+/g, '');
  const parts = clean.split('-');
  if (parts.length < 5 || parts[0] !== 'LSCT' || parts[1] !== 'S1') {
    throw new Error('Invalid share format');
  }
  const threshold = Number(parts[2]);
  const index = Number(parts[3]);
  const bodyB64 = parts.slice(4).join('-');
  if (!Number.isInteger(threshold) || threshold < 2 || threshold > 10) {
    throw new Error('Invalid share threshold');
  }
  if (!Number.isInteger(index) || index < 1 || index > 10) {
    throw new Error('Invalid share index');
  }
  let body: Uint8Array;
  try {
    body = b64urlDecode(bodyB64);
  } catch {
    throw new Error('Invalid share encoding');
  }
  if (body.length <= CHECKSUM_LEN) {
    throw new Error('Share payload too short');
  }
  const payload = body.slice(0, body.length - CHECKSUM_LEN);
  const checksum = body.slice(body.length - CHECKSUM_LEN);
  const expected = computeChecksum(threshold, index, payload);
  let diff = 0;
  for (let i = 0; i < CHECKSUM_LEN; i++) {
    diff |= checksum[i] ^ expected[i];
  }
  if (diff !== 0) {
    throw new Error('Share checksum mismatch');
  }
  return { threshold, index, payload };
}

export function combineShares(rawShares: string[]): Uint8Array {
  const nonEmpty = rawShares.map((s) => s.trim()).filter(Boolean);
  if (nonEmpty.length < 2) {
    throw new Error('At least 2 shares are required');
  }

  const parsed = nonEmpty.map(parseShare);
  const threshold = parsed[0].threshold;
  const secretLen = parsed[0].payload.length;
  const seenIdx = new Set<number>();

  for (const sh of parsed) {
    if (sh.threshold !== threshold) {
      throw new Error('Shares belong to different threshold configurations');
    }
    if (sh.payload.length !== secretLen) {
      throw new Error('Shares have mismatched payload lengths');
    }
    if (seenIdx.has(sh.index)) {
      throw new Error(`Duplicate share index: ${sh.index}`);
    }
    seenIdx.add(sh.index);
  }

  if (parsed.length < threshold) {
    throw new Error(`Need at least ${threshold} shares (got ${parsed.length})`);
  }

  const basisShares = parsed.slice(0, threshold);
  const extraShares = parsed.slice(threshold);
  const secret = new Uint8Array(secretLen);

  for (let byteIdx = 0; byteIdx < secretLen; byteIdx++) {
    const pts = basisShares.map((sh) => ({ x: sh.index, y: sh.payload[byteIdx] }));
    secret[byteIdx] = lagrangeAt(pts, 0);
    for (const extra of extraShares) {
      if (lagrangeAt(pts, extra.index) !== extra.payload[byteIdx]) {
        throw new Error('Inconsistent share set detected');
      }
    }
  }
  return secret;
}

export interface ShamirThresholdEnvelope {
  v: 1;
  tier: 'shamir_threshold';
  threshold: number;
  total_shares: number;
  field: 'gf256';
  share_hints: string[];
  key_check?: string;
}

export const SHAMIR_KEY_CHECK_VALUE = 'lascito-shamir-ok';
