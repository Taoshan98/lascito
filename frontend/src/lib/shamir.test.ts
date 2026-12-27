import { describe, expect, it } from 'vitest';
import { decryptItemField, decryptLsct, encryptItemField, encryptLsct, randomBytes } from './crypto';
import { combineShares, parseShare, splitSecret } from './shamir';

function combinations<T>(items: T[], k: number): T[][] {
  if (k === 0) return [[]];
  if (items.length < k) return [];
  const [first, ...rest] = items;
  const withFirst = combinations(rest, k - 1).map((c) => [first, ...c]);
  const withoutFirst = combinations(rest, k);
  return [...withFirst, ...withoutFirst];
}

describe('Shamir Secret Sharing over GF(256)', () => {
  it('roundtrips 2-of-3, 3-of-5 (all 10 combinations), and 5-of-10', () => {
    const secret23 = randomBytes(32);
    const s23 = splitSecret(secret23, 2, 3);
    expect(s23).toHaveLength(3);
    for (const combo of combinations(s23, 2)) {
      expect(combineShares(combo)).toEqual(secret23);
    }

    const secret35 = randomBytes(32);
    const s35 = splitSecret(secret35, 3, 5);
    expect(s35).toHaveLength(5);
    const all10 = combinations(s35, 3);
    expect(all10).toHaveLength(10);
    for (const combo of all10) {
      expect(combineShares(combo)).toEqual(secret35);
    }
    // Also succeeds with all 5 shares (consistency check)
    expect(combineShares(s35)).toEqual(secret35);

    const secret510 = randomBytes(32);
    const s510 = splitSecret(secret510, 5, 10);
    expect(s510).toHaveLength(10);
    expect(combineShares([s510[0], s510[2], s510[5], s510[7], s510[9]])).toEqual(secret510);
  });

  it('rejects K-1 shares, duplicates, and tampered checksums', () => {
    const secret = randomBytes(32);
    const shares = splitSecret(secret, 3, 5);

    expect(() => combineShares([shares[0], shares[1]])).toThrow();
    expect(() => combineShares([shares[0], shares[0], shares[1]])).toThrow();

    // Flip a character in the encoded body
    const last = shares[0].slice(-1);
    const flipped = last === 'A' ? 'B' : 'A';
    const tampered = shares[0].slice(0, -1) + flipped;
    expect(() => parseShare(tampered)).toThrow();
    expect(() => combineShares([tampered, shares[1], shares[2]])).toThrow();
  });

  it('decrypts LSCT v1 blobs and item fields with a reconstructed Shamir DEK', () => {
    const dek = randomBytes(32);
    const recipientId = 'rec-shamir-test';
    const itemId = 'item-shamir-1';
    const plaintext = new TextEncoder().encode('Post-Quantum ready Shamir legacy payload!');

    const titleEnc = encryptItemField(dek, recipientId, `${itemId}:title`, 'Will');
    const blobEnc = encryptLsct(dek, recipientId, itemId, plaintext);

    const shares = splitSecret(dek, 3, 5);
    const recovered = combineShares([shares[1], shares[3], shares[4]]);

    expect(decryptItemField(recovered, recipientId, `${itemId}:title`, titleEnc)).toBe('Will');
    expect(decryptLsct(recovered, recipientId, itemId, blobEnc)).toEqual(plaintext);
  });
});
