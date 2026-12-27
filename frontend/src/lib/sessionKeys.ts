/**
 * Strictly RAM-only per-recipient DEK cache for the current browser tab session.
 * Never touches localStorage, sessionStorage, or IndexedDB.
 */

const cache = new Map<string, Uint8Array>();

export function setSessionDek(recipientId: string, dek: Uint8Array): void {
  cache.set(recipientId, dek.slice());
}

export function getSessionDek(recipientId: string): Uint8Array | null {
  const existing = cache.get(recipientId);
  return existing ? existing.slice() : null;
}

export function clearSessionDek(recipientId: string): void {
  const existing = cache.get(recipientId);
  if (existing) {
    existing.fill(0);
    cache.delete(recipientId);
  }
}
