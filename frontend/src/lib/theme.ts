export type ThemePreference = 'system' | 'light' | 'dark';

const STORAGE_KEY = 'lascito_theme';

export function getStoredTheme(): ThemePreference {
  try {
    const val = typeof localStorage !== 'undefined' ? localStorage.getItem(STORAGE_KEY) : null;
    if (val === 'light' || val === 'dark') return val;
  } catch {
    // ignore storage errors
  }
  return 'system';
}

export function applyTheme(pref: ThemePreference): void {
  if (typeof document !== 'undefined') {
    const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
    if (meta) {
      meta.content = pref === 'system' ? 'light dark' : pref;
    }
  }
  try {
    if (typeof localStorage !== 'undefined') {
      if (pref === 'system') {
        localStorage.removeItem(STORAGE_KEY);
      } else {
        localStorage.setItem(STORAGE_KEY, pref);
      }
    }
  } catch {
    // ignore storage errors
  }
}

export function subscribeThemeSync(cb: (pref: ThemePreference) => void): () => void {
  if (typeof window === 'undefined') return () => {};
  const handler = (ev: StorageEvent) => {
    if (ev.key === STORAGE_KEY) {
      const next: ThemePreference = ev.newValue === 'light' || ev.newValue === 'dark' ? ev.newValue : 'system';
      applyTheme(next);
      cb(next);
    }
  };
  window.addEventListener('storage', handler);
  return () => window.removeEventListener('storage', handler);
}
