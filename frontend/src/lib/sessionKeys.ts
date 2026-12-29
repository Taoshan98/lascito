/**
 * Strictly RAM-only per-recipient key & Tier 2 secret cache for the current browser tab session.
 * Never touches localStorage, sessionStorage, or IndexedDB.
 */

const dekCache = new Map<string, Uint8Array>();
const partBCache = new Map<string, string>();

export function setSessionDek(recipientId: string, dek: Uint8Array): void {
  dekCache.set(recipientId, dek.slice());
}

export function getSessionDek(recipientId: string): Uint8Array | null {
  const existing = dekCache.get(recipientId);
  return existing ? existing.slice() : null;
}

export function clearSessionDek(recipientId: string): void {
  const existing = dekCache.get(recipientId);
  if (existing) {
    existing.fill(0);
    dekCache.delete(recipientId);
  }
}

export function setSessionPartB(recipientId: string, partB: string): void {
  const trimmed = partB.trim();
  if (trimmed) partBCache.set(recipientId, trimmed);
}

export function getSessionPartB(recipientId: string): string | null {
  return partBCache.get(recipientId) ?? null;
}

export function clearSessionPartB(recipientId: string): void {
  partBCache.delete(recipientId);
}

export function clearSessionKeys(): void {
  for (const buf of dekCache.values()) {
    buf.fill(0);
  }
  dekCache.clear();
  partBCache.clear();
}
