export type ToastKind = 'success' | 'error' | 'info' | 'warning';

export interface ToastItem {
  id: number;
  kind: ToastKind;
  message: string;
  durationMs: number;
}

type Listener = (items: ToastItem[]) => void;

let nextId = 1;
let items: ToastItem[] = [];
const listeners = new Set<Listener>();

function emit() {
  const snapshot = [...items];
  for (const fn of listeners) fn(snapshot);
}

export function subscribeToasts(fn: Listener): () => void {
  listeners.add(fn);
  fn([...items]);
  return () => listeners.delete(fn);
}

export function dismissToast(id: number): void {
  items = items.filter((t) => t.id !== id);
  emit();
}

export function pushToast(
  kind: ToastKind,
  message: string,
  opts?: { durationMs?: number },
): number {
  const id = nextId++;
  const durationMs = opts?.durationMs ?? (kind === 'error' ? 7000 : 4200);
  // Keep stack compact (max 4 visible)
  items = [...items.slice(-3), { id, kind, message, durationMs }];
  emit();

  // Modern Web Guidance: announce via ariaNotify when supported
  if (typeof document !== 'undefined') {
    const doc = document as unknown as { ariaNotify?: (msg: string, opts?: { priority?: string }) => void };
    if (typeof doc.ariaNotify === 'function') {
      try {
        doc.ariaNotify(message, { priority: kind === 'error' ? 'high' : 'normal' });
      } catch {
        // fallback live region handles announcement
      }
    }
  }
  return id;
}

export const toast = {
  success: (message: string) => pushToast('success', message),
  error: (message: string) => pushToast('error', message, { durationMs: 7500 }),
  info: (message: string) => pushToast('info', message),
  warning: (message: string) => pushToast('warning', message, { durationMs: 6000 }),
};
