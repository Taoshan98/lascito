import { zip, type AsyncZippable } from 'fflate';

export interface ZipInputEntry {
  path: string;
  data: Uint8Array;
  store?: boolean;
}

export function sanitizeZipFilename(name: string): string {
  const cleaned = name
    .split('')
    .map((c) => (/[a-zA-Z0-9.\-_ ]/.test(c) ? c : '_'))
    .join('')
    .trim()
    .replace(/^\.+|\.+$/g, '');
  return cleaned ? cleaned.slice(0, 80) : 'file';
}

/**
 * Builds a `.zip` archive 100% client-side (for decrypted Tier 3 E2EE envelopes).
 * Media entries use store mode (`level: 0`); text/JSON entries use deflate (`level: 6`).
 */
export function buildDecryptedZip(entries: ZipInputEntry[]): Promise<Blob> {
  const files: AsyncZippable = {};
  for (const e of entries) {
    files[e.path] = [e.data, { level: e.store ? 0 : 6 }];
  }
  return new Promise((resolve, reject) => {
    zip(files, (err, out) => {
      if (err) {
        reject(err);
      } else {
        resolve(new Blob([out.buffer as ArrayBuffer], { type: 'application/zip' }));
      }
    });
  });
}
