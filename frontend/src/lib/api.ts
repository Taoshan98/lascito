import { LOCALE_BCP47, type Locale } from './i18n';

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function apiFetch<T = Record<string, unknown>>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const headers = new Headers(options.headers);
  const method = (options.method || 'GET').toUpperCase();
  if (csrfToken && method !== 'GET' && method !== 'HEAD') {
    headers.set('X-CSRF-Token', csrfToken);
  }
  if (options.body && typeof options.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(`/api/v1${path}`, {
    ...options,
    headers,
    credentials: 'same-origin',
  });

  if (!resp.ok) {
    let message = resp.statusText || 'Request failed';
    let code = 'error';
    try {
      const data = await resp.json();
      if (data?.error) message = data.error;
      if (data?.code) code = data.code;
    } catch {
      // ignore non-json error body
    }
    throw new ApiError(resp.status, code, message);
  }

  const ct = resp.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    return (await resp.json()) as T;
  }
  return {} as T;
}

export interface UploadProgressInfo {
  loaded: number;
  total: number;
  percent: number;
}

export function uploadFormDataWithProgress<T = Record<string, unknown>>(
  path: string,
  formData: FormData,
  opts?: {
    headers?: Record<string, string>;
    onProgress?: (info: UploadProgressInfo) => void;
    signal?: AbortSignal;
  },
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', `/api/v1${path}`, true);
    xhr.withCredentials = true;
    if (csrfToken) {
      xhr.setRequestHeader('X-CSRF-Token', csrfToken);
    }
    if (opts?.headers) {
      for (const [k, v] of Object.entries(opts.headers)) {
        xhr.setRequestHeader(k, v);
      }
    }

    const onAbort = () => {
      xhr.abort();
    };
    if (opts?.signal) {
      if (opts.signal.aborted) {
        reject(new DOMException('Upload aborted', 'AbortError'));
        return;
      }
      opts.signal.addEventListener('abort', onAbort, { once: true });
    }

    const cleanup = () => {
      if (opts?.signal) {
        opts.signal.removeEventListener('abort', onAbort);
      }
    };

    xhr.upload.addEventListener('progress', (ev) => {
      if (ev.lengthComputable && opts?.onProgress) {
        const percent = ev.total > 0 ? Math.min(100, Math.round((ev.loaded / ev.total) * 100)) : 0;
        opts.onProgress({ loaded: ev.loaded, total: ev.total, percent });
      }
    });

    xhr.addEventListener('load', () => {
      cleanup();
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const parsed = xhr.responseText ? (JSON.parse(xhr.responseText) as T) : ({} as T);
          resolve(parsed);
        } catch {
          resolve({} as T);
        }
        return;
      }
      let message = xhr.statusText || 'Upload failed';
      let code = 'error';
      try {
        const data = JSON.parse(xhr.responseText) as { error?: string; code?: string };
        if (data?.error) message = data.error;
        if (data?.code) code = data.code;
      } catch {
        // ignore non-JSON body
      }
      reject(new ApiError(xhr.status, code, message));
    });

    xhr.addEventListener('error', () => {
      cleanup();
      reject(new ApiError(0, 'network_error', 'Network error during upload'));
    });

    xhr.addEventListener('abort', () => {
      cleanup();
      reject(new DOMException('Upload aborted', 'AbortError'));
    });

    xhr.send(formData);
  });
}

export function formatTimestamp(epochSecs: number | null | undefined, locale: Locale): string {
  if (!epochSecs) return '—';
  const tag = LOCALE_BCP47[locale] ?? 'en-US';
  return new Date(epochSecs * 1000).toLocaleString(tag, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
