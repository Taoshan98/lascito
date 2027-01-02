import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id } from 'hash-wasm';
import DOMPurify from 'dompurify';
import { marked } from 'marked';
import {
  b64urlDecode,
  decryptItemField,
  decryptLsct,
  deriveXWingKeypairFromSeed,
  isXWingWrappedPayload,
  openXWingSeedBackup,
  unwrapDekTier2,
  unwrapDekWithPassphrase,
  unwrapDekWithXWingSeed,
  unwrapItemDekWithXWing,
  type E2eePassphraseEnvelope,
  type E2eeXWingEnvelope,
  type SplitChannelEnvelope,
} from '../lib/crypto';
import {
  combineShares,
  parseShare,
  SHAMIR_KEY_CHECK_VALUE,
  type ShamirThresholdEnvelope,
} from '../lib/shamir';
import { buildDecryptedZip, sanitizeZipFilename, type ZipInputEntry } from '../lib/zip';
import {
  enhanceSanitizedMarkdown,
  MD_ALLOWED_ATTRIBUTES,
  MD_ALLOWED_ELEMENTS,
  preprocessMarkdownHtml,
} from '../lib/markdownFormat';

interface ManifestItem {
  id: string;
  item_type: 'letter' | 'managed_media' | 'external_ref';
  sort_order: number;
  title_enc: string;
  payload_enc: string;
  blob_storage_key?: string | null;
  content_type?: string | null;
  plaintext_size?: number | null;
  is_client_encrypted: boolean;
}

interface ManifestRecipient {
  id: string;
  name: string;
  email: string;
  locale: string;
  security_tier: string;
  original_tier?: string;
  key_envelope: Record<string, unknown>;
  split_part_a_wrapped?: E2eePassphraseEnvelope;
  intro_message_enc?: string | null;
  items: ManifestItem[];
}

interface KitManifest {
  v: number;
  generated_at: string;
  owner_name: string;
  owner_locale: string;
  recipients: ManifestRecipient[];
}

let manifest: KitManifest | null = null;
const blobFiles = new Map<string, File>();
let activeRecipient: ManifestRecipient | null = null;
let unlockedDek: Uint8Array | null = null;
let unlockedXWingSecret: Uint8Array | null = null;
const itemDekCache = new Map<string, Uint8Array>();

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

function setError(msg: string) {
  const box = $('error-box');
  if (!msg) {
    box.textContent = '';
    box.classList.add('hidden');
  } else {
    box.textContent = msg;
    box.classList.remove('hidden');
  }
}

function renderMarkdownInto(node: HTMLElement, md: string) {
  const rawHtml = preprocessMarkdownHtml(
    marked.parse(md, { async: false, gfm: true, breaks: true }) as string,
  );
  const anyNode = node as unknown as {
    setHTML?: (input: string, opts?: { sanitizer?: { elements: string[]; attributes: string[] } }) => void;
  };
  if ('setHTML' in Element.prototype && typeof anyNode.setHTML === 'function') {
    anyNode.setHTML(rawHtml, {
      sanitizer: { elements: MD_ALLOWED_ELEMENTS, attributes: MD_ALLOWED_ATTRIBUTES },
    });
  } else {
    const clean = DOMPurify.sanitize(rawHtml, {
      ALLOWED_TAGS: [...MD_ALLOWED_ELEMENTS, '#text'],
      ALLOWED_ATTR: MD_ALLOWED_ATTRIBUTES,
      ALLOW_ARIA_ATTR: false,
      ALLOW_DATA_ATTR: false,
      KEEP_CONTENT: false,
    });
    node.innerHTML = clean;
  }
  enhanceSanitizedMarkdown(node);
}

function parseXWingPayload(raw: string) {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return isXWingWrappedPayload(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function resolveItemDek(item: ManifestItem): Uint8Array | null {
  if (!activeRecipient) return null;
  const cached = itemDekCache.get(item.id);
  if (cached) return cached;
  if (unlockedXWingSecret) {
    const wrapped = parseXWingPayload(item.payload_enc);
    if (wrapped) {
      const dek = unwrapItemDekWithXWing(
        unlockedXWingSecret,
        activeRecipient.id,
        item.id,
        wrapped.xwing_key,
      );
      itemDekCache.set(item.id, dek);
      return dek;
    }
  }
  return unlockedDek;
}

function resolveItemTitle(item: ManifestItem): string {
  if (!activeRecipient) return 'Protected item';
  const dek = resolveItemDek(item);
  if (!dek) return 'Protected item';
  try {
    return decryptItemField(dek, activeRecipient.id, `${item.id}:title`, item.title_enc);
  } catch {
    return 'Protected item';
  }
}

function resolveItemPayload(item: ManifestItem): Record<string, unknown> {
  if (!activeRecipient) return {};
  const dek = resolveItemDek(item);
  if (!dek) return {};
  try {
    const wrapped = parseXWingPayload(item.payload_enc);
    if (wrapped) {
      return wrapped.data
        ? (JSON.parse(decryptItemField(dek, activeRecipient.id, item.id, wrapped.data)) as Record<string, unknown>)
        : {};
    }
    return JSON.parse(decryptItemField(dek, activeRecipient.id, item.id, item.payload_enc)) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function resolveIntro(): string | null {
  if (!activeRecipient?.intro_message_enc) return null;
  try {
    const wrapped = parseXWingPayload(activeRecipient.intro_message_enc);
    if (wrapped && unlockedXWingSecret && wrapped.data) {
      const introDek = unwrapItemDekWithXWing(
        unlockedXWingSecret,
        activeRecipient.id,
        'intro',
        wrapped.xwing_key,
      );
      return decryptItemField(introDek, activeRecipient.id, 'intro', wrapped.data);
    }
    if (unlockedDek) {
      return decryptItemField(unlockedDek, activeRecipient.id, 'intro', activeRecipient.intro_message_enc);
    }
  } catch {
    return null;
  }
  return null;
}

async function decryptBlobForItem(item: ManifestItem): Promise<Uint8Array> {
  if (!activeRecipient) throw new Error('No recipient selected');
  const key = item.blob_storage_key;
  if (!key) throw new Error('Missing blob reference');
  const file = blobFiles.get(key) ?? blobFiles.get(`${key}.lsct`);
  if (!file) throw new Error(`Blob file not loaded: blobs/${key}.lsct`);
  const dek = resolveItemDek(item);
  if (!dek) throw new Error('Envelope is locked');
  const cipher = new Uint8Array(await file.arrayBuffer());
  return decryptLsct(dek, activeRecipient.id, item.id, cipher);
}

function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function unwrapSplitPartA(
  passphrase: string,
  recipientId: string,
  env: E2eePassphraseEnvelope,
): Promise<string> {
  const salt = b64urlDecode(env.salt);
  const nonce = b64urlDecode(env.nonce);
  const kek = await argon2id({
    password: passphrase,
    salt,
    parallelism: env.kdf_params.p,
    iterations: env.kdf_params.t,
    memorySize: env.kdf_params.m_kib,
    hashLength: 32,
    outputType: 'binary',
  });
  const aad = new TextEncoder().encode(`lascito:v1:kit-part-a:${recipientId}`);
  const plain = xchacha20poly1305(kek, nonce, aad).decrypt(b64urlDecode(env.wrapped_dek));
  return new TextDecoder().decode(plain);
}

function showUnlockedResults() {
  if (!activeRecipient) return;
  $('results-section').classList.remove('hidden');
  $('results-title').textContent = `${activeRecipient.name} (${activeRecipient.email})`;
  $('results-subtitle').textContent = `${activeRecipient.items.length} item(s) decrypted locally`;

  const intro = resolveIntro();
  const introBox = $('intro-box');
  if (intro) {
    introBox.textContent = intro;
    introBox.classList.remove('hidden');
  } else {
    introBox.classList.add('hidden');
  }

  const list = $('items-list');
  list.innerHTML = '';

  for (const item of activeRecipient.items) {
    const card = document.createElement('article');
    card.className = 'item';

    const title = document.createElement('h2');
    title.textContent = resolveItemTitle(item);
    card.appendChild(title);

    const payload = resolveItemPayload(item);
    if (item.item_type === 'letter') {
      const body = document.createElement('div');
      body.className = 'prose';
      renderMarkdownInto(body, String(payload.markdown ?? ''));
      card.appendChild(body);
    } else if (item.item_type === 'external_ref') {
      if (payload.notes) {
        const p = document.createElement('p');
        p.style.whiteSpace = 'pre-line';
        p.style.margin = '0';
        p.textContent = String(payload.notes);
        card.appendChild(p);
      }
      if (payload.url) {
        const u = String(payload.url);
        if (u.startsWith('https://') || u.startsWith('http://')) {
          const a = document.createElement('a');
          a.href = u;
          a.target = '_blank';
          a.rel = 'noopener noreferrer';
          a.style.color = 'var(--accent)';
          a.textContent = u;
          card.appendChild(a);
        }
      }
      if (payload.secret) {
        const pre = document.createElement('div');
        pre.className = 'mono';
        pre.textContent = String(payload.secret);
        card.appendChild(pre);
      }
    } else if (item.item_type === 'managed_media') {
      const info = document.createElement('div');
      info.className = 'actions';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'secondary';
      btn.textContent = `Decrypt & open ${formatBytes(item.plaintext_size)}`;
      const preview = document.createElement('div');
      btn.onclick = async () => {
        setError('');
        try {
          const pt = await decryptBlobForItem(item);
          const url = URL.createObjectURL(
            new Blob([pt.buffer as ArrayBuffer], { type: item.content_type || 'application/octet-stream' }),
          );
          preview.innerHTML = '';
          if (item.content_type?.startsWith('image/')) {
            const img = document.createElement('img');
            img.src = url;
            img.alt = resolveItemTitle(item);
            img.className = 'media-preview';
            preview.appendChild(img);
          } else if (item.content_type?.startsWith('video/')) {
            const vid = document.createElement('video');
            vid.src = url;
            vid.controls = true;
            vid.className = 'media-preview';
            preview.appendChild(vid);
          } else if (item.content_type?.startsWith('audio/')) {
            const aud = document.createElement('audio');
            aud.src = url;
            aud.controls = true;
            preview.appendChild(aud);
          }
          const dl = document.createElement('a');
          dl.href = url;
          dl.download = sanitizeZipFilename(resolveItemTitle(item));
          dl.className = 'btn secondary';
          dl.style.marginTop = '8px';
          dl.textContent = 'Save decrypted file';
          preview.appendChild(dl);
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        }
      };
      info.appendChild(btn);
      card.appendChild(info);
      card.appendChild(preview);
    }

    if (Array.isArray(payload.co_recipients) && payload.co_recipients.length > 0) {
      const co = document.createElement('p');
      co.className = 'hint';
      co.style.marginTop = '12px';
      co.style.paddingTop = '10px';
      co.style.borderTop = '1px solid var(--border)';
      co.textContent = `Shared with: ${payload.co_recipients.map(String).join(', ')}`;
      card.appendChild(co);
    }

    list.appendChild(card);
  }
}

function renderUnlockForm(rec: ManifestRecipient) {
  activeRecipient = rec;
  unlockedDek = null;
  unlockedXWingSecret = null;
  itemDekCache.clear();
  $('results-section').classList.add('hidden');
  setError('');

  const area = $('unlock-area');
  area.innerHTML = '';

  const form = document.createElement('form');
  form.style.display = 'grid';
  form.style.gap = '12px';

  const tier = rec.security_tier;
  if (tier === 'e2ee_passphrase') {
    const label = document.createElement('label');
    label.htmlFor = 'kit-pw';
    label.textContent =
      rec.original_tier === 'silent_link'
        ? 'Kit passphrase (set when exporting this Emergency Kit)'
        : 'Recipient secret phrase';
    const input = document.createElement('input');
    input.id = 'kit-pw';
    input.type = 'password';
    input.required = true;
    form.append(label, input);

    const hint = (rec.key_envelope as { passphrase_hint?: string }).passphrase_hint;
    if (hint) {
      const h = document.createElement('p');
      h.className = 'hint';
      h.textContent = `Hint: ${hint}`;
      form.appendChild(h);
    }

    const btn = document.createElement('button');
    btn.type = 'submit';
    btn.textContent = 'Unlock envelope';
    form.appendChild(btn);

    form.onsubmit = async (e) => {
      e.preventDefault();
      setError('');
      btn.disabled = true;
      try {
        unlockedDek = await unwrapDekWithPassphrase(
          input.value,
          rec.id,
          rec.key_envelope as unknown as E2eePassphraseEnvelope,
        );
        showUnlockedResults();
      } catch {
        setError('Invalid passphrase for this envelope.');
      } finally {
        btn.disabled = false;
      }
    };
  } else if (tier === 'split_channel') {
    const partALabel = document.createElement('label');
    partALabel.htmlFor = 'kit-pa';
    partALabel.textContent = 'Part A (from email link #fragment)';
    const partAInput = document.createElement('input');
    partAInput.id = 'kit-pa';
    partAInput.type = 'text';
    form.append(partALabel, partAInput);

    if (rec.split_part_a_wrapped) {
      const kpLabel = document.createElement('label');
      kpLabel.htmlFor = 'kit-pa-pw';
      kpLabel.textContent = 'Or unlock Part A using Kit passphrase';
      const kpInput = document.createElement('input');
      kpInput.id = 'kit-pa-pw';
      kpInput.type = 'password';
      form.append(kpLabel, kpInput);

      const loadA = document.createElement('button');
      loadA.type = 'button';
      loadA.className = 'secondary';
      loadA.textContent = 'Unlock Part A';
      loadA.onclick = async () => {
        setError('');
        try {
          partAInput.value = await unwrapSplitPartA(kpInput.value, rec.id, rec.split_part_a_wrapped!);
        } catch {
          setError('Invalid kit passphrase for Part A.');
        }
      };
      form.appendChild(loadA);
    }

    const partBLabel = document.createElement('label');
    partBLabel.htmlFor = 'kit-pb';
    partBLabel.textContent = 'Part B (separate personal code)';
    const partBInput = document.createElement('input');
    partBInput.id = 'kit-pb';
    partBInput.type = 'password';
    partBInput.required = true;
    form.append(partBLabel, partBInput);

    const btn = document.createElement('button');
    btn.type = 'submit';
    btn.textContent = 'Unlock envelope';
    form.appendChild(btn);

    form.onsubmit = (e) => {
      e.preventDefault();
      setError('');
      try {
        unlockedDek = unwrapDekTier2(
          partAInput.value,
          partBInput.value,
          rec.id,
          rec.key_envelope as unknown as SplitChannelEnvelope,
        );
        showUnlockedResults();
      } catch {
        setError('Invalid Part A / Part B combination.');
      }
    };
  } else if (tier === 'e2ee_invite_xwing') {
    const seedLabel = document.createElement('label');
    seedLabel.htmlFor = 'kit-seed';
    seedLabel.textContent = 'Recipient personal key (X-Wing seed)';
    const seedInput = document.createElement('input');
    seedInput.id = 'kit-seed';
    seedInput.type = 'password';
    form.append(seedLabel, seedInput);

    const env = rec.key_envelope as unknown as E2eeXWingEnvelope;
    let backupInput: HTMLInputElement | null = null;
    if (env.encrypted_seed_backup) {
      const bLabel = document.createElement('label');
      bLabel.htmlFor = 'kit-bpw';
      bLabel.textContent = 'Or recovery phrase (backup)';
      backupInput = document.createElement('input');
      backupInput.id = 'kit-bpw';
      backupInput.type = 'password';
      form.append(bLabel, backupInput);
    }

    const btn = document.createElement('button');
    btn.type = 'submit';
    btn.textContent = 'Unlock envelope';
    form.appendChild(btn);

    form.onsubmit = async (e) => {
      e.preventDefault();
      setError('');
      btn.disabled = true;
      try {
        let seed = seedInput.value.trim();
        if (!seed && env.encrypted_seed_backup && backupInput?.value) {
          seed = await openXWingSeedBackup(env.encrypted_seed_backup, backupInput.value);
        }
        const pair = deriveXWingKeypairFromSeed(seed);
        if (env.public_key && pair.publicKeyB64 !== env.public_key) {
          throw new Error('Public key mismatch');
        }
        unlockedXWingSecret = pair.secretKey;
        if (env.wrapped_dek && env.kem_ciphertext) {
          unlockedDek = unwrapDekWithXWingSeed(seed, rec.id, env);
        }
        showUnlockedResults();
      } catch {
        setError('Invalid X-Wing personal key or recovery phrase.');
      } finally {
        btn.disabled = false;
      }
    };
  } else if (tier === 'shamir_threshold') {
    const env = rec.key_envelope as unknown as ShamirThresholdEnvelope;
    const progress = document.createElement('p');
    progress.className = 'hint';
    const inputs: HTMLTextAreaElement[] = [];

    const updateProgress = () => {
      const seen = new Set<number>();
      let valid = 0;
      inputs.forEach((ta, idx) => {
        const badge = $(`sh-badge-${idx}`);
        const raw = ta.value.trim();
        if (!raw) {
          badge.textContent = '';
          badge.className = 'badge';
          return;
        }
        try {
          const parsed = parseShare(raw);
          if (parsed.threshold !== env.threshold || seen.has(parsed.index)) {
            badge.textContent = seen.has(parsed.index) ? 'Duplicate' : `Need K=${env.threshold}`;
            badge.className = 'badge err';
          } else {
            seen.add(parsed.index);
            valid++;
            badge.textContent = `OK (#${parsed.index})`;
            badge.className = 'badge ok';
          }
        } catch {
          badge.textContent = 'Invalid checksum';
          badge.className = 'badge err';
        }
      });
      progress.textContent = `${valid} / ${env.threshold} valid shares entered (${env.total_shares} total)`;
    };

    form.appendChild(progress);
    for (let i = 0; i < env.threshold; i++) {
      const box = document.createElement('div');
      box.className = 'share-box';
      const head = document.createElement('div');
      head.className = 'share-head';
      const lbl = document.createElement('label');
      lbl.htmlFor = `sh-in-${i}`;
      lbl.style.margin = '0';
      const hint = env.share_hints?.[i] ? ` — ${env.share_hints[i]}` : '';
      lbl.textContent = `Share ${i + 1}${hint}`;
      const badge = document.createElement('span');
      badge.id = `sh-badge-${i}`;
      badge.className = 'badge';
      head.append(lbl, badge);
      const ta = document.createElement('textarea');
      ta.id = `sh-in-${i}`;
      ta.placeholder = `LSCT-S1-${env.threshold}-...`;
      ta.oninput = updateProgress;
      inputs.push(ta);
      box.append(head, ta);
      form.appendChild(box);
    }
    updateProgress();

    const btn = document.createElement('button');
    btn.type = 'submit';
    btn.textContent = 'Reconstruct & unlock';
    form.appendChild(btn);

    form.onsubmit = (e) => {
      e.preventDefault();
      setError('');
      try {
        const dek = combineShares(inputs.map((i) => i.value));
        if (env.key_check) {
          const check = decryptItemField(dek, rec.id, 'shamir:verify', env.key_check);
          if (check !== SHAMIR_KEY_CHECK_VALUE) {
            throw new Error('Key verification failed');
          }
        }
        unlockedDek = dek;
        showUnlockedResults();
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Invalid Shamir shares.');
      }
    };
  }

  area.appendChild(form);
}

function populateRecipients() {
  if (!manifest) return;
  const sel = $<HTMLSelectElement>('recipient-select');
  sel.innerHTML = '';
  for (const r of manifest.recipients) {
    const opt = document.createElement('option');
    opt.value = r.id;
    opt.textContent = `${r.name} — ${r.email} (${r.original_tier ?? r.security_tier})`;
    sel.appendChild(opt);
  }
  if (manifest.recipients.length > 0) {
    $('recipient-section').classList.remove('hidden');
    renderUnlockForm(manifest.recipients[0]);
  }
  sel.onchange = () => {
    const found = manifest?.recipients.find((r) => r.id === sel.value);
    if (found) renderUnlockForm(found);
  };
}

async function handleManifestFile(file: File) {
  setError('');
  try {
    const text = await file.text();
    const parsed = JSON.parse(text) as KitManifest;
    if (!Array.isArray(parsed.recipients)) {
      throw new Error('Invalid manifest.json format');
    }
    manifest = parsed;
    $('load-status').textContent = `Loaded manifest (${parsed.recipients.length} recipient(s), ${blobFiles.size} blob file(s)).`;
    populateRecipients();
  } catch (err) {
    setError(err instanceof Error ? err.message : 'Failed to parse manifest.json');
  }
}

$('folder-input').addEventListener('change', async (e) => {
  const files = (e.target as HTMLInputElement).files;
  if (!files) return;
  blobFiles.clear();
  let manifestFile: File | null = null;
  for (const f of Array.from(files)) {
    const rel = f.webkitRelativePath || f.name;
    if (rel.endsWith('manifest.json')) {
      manifestFile = f;
    } else if (rel.endsWith('.lsct')) {
      const base = f.name.replace(/\.lsct$/, '');
      blobFiles.set(base, f);
      blobFiles.set(f.name, f);
    }
  }
  if (manifestFile) {
    await handleManifestFile(manifestFile);
  } else {
    setError('No manifest.json found inside the selected folder.');
  }
});

$('manifest-input').addEventListener('change', async (e) => {
  const f = (e.target as HTMLInputElement).files?.[0];
  if (f) await handleManifestFile(f);
});

$('blobs-input').addEventListener('change', (e) => {
  const files = (e.target as HTMLInputElement).files;
  if (!files) return;
  for (const f of Array.from(files)) {
    const base = f.name.replace(/\.lsct$/, '');
    blobFiles.set(base, f);
    blobFiles.set(f.name, f);
  }
  if (manifest) {
    $('load-status').textContent = `Loaded manifest (${manifest.recipients.length} recipient(s), ${blobFiles.size} blob file(s)).`;
  }
});

$('lock-btn').addEventListener('click', () => {
  if (unlockedDek) unlockedDek.fill(0);
  unlockedDek = null;
  unlockedXWingSecret = null;
  itemDekCache.clear();
  $('results-section').classList.add('hidden');
  if (activeRecipient) renderUnlockForm(activeRecipient);
});

$('download-zip-btn').addEventListener('click', async () => {
  if (!activeRecipient) return;
  const btn = $<HTMLButtonElement>('download-zip-btn');
  btn.disabled = true;
  setError('');
  const encText = new TextEncoder();
  const entries: ZipInputEntry[] = [];
  try {
    for (let i = 0; i < activeRecipient.items.length; i++) {
      const item = activeRecipient.items[i];
      const prefix = String(i + 1).padStart(2, '0');
      const safeTitle = sanitizeZipFilename(resolveItemTitle(item));
      if (item.item_type === 'letter') {
        const payload = resolveItemPayload(item);
        entries.push({
          path: `${prefix}-${safeTitle}.md`,
          data: encText.encode(String(payload.markdown ?? '')),
        });
      } else if (item.item_type === 'external_ref') {
        const payload = resolveItemPayload(item);
        entries.push({
          path: `${prefix}-${safeTitle}-reference.json`,
          data: encText.encode(JSON.stringify(payload, null, 2)),
        });
      } else if (item.item_type === 'managed_media') {
        const pt = await decryptBlobForItem(item);
        entries.push({ path: `media/${prefix}-${safeTitle}`, data: pt, store: true });
      }
    }
    const zipBlob = await buildDecryptedZip(entries);
    const url = URL.createObjectURL(zipBlob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `lascito-offline-${sanitizeZipFilename(activeRecipient.name)}.zip`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  } catch (err) {
    setError(err instanceof Error ? err.message : String(err));
  } finally {
    btn.disabled = false;
  }
});
