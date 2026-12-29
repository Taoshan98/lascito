<script lang="ts">
  import { ChevronRight, Cloud, Download, HardDrive, RefreshCw } from '@lucide/svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import ToggleSwitch from '../../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp } from '../../lib/api';
  import { t, tf, type Locale } from '../../lib/i18n';
  import { toast } from '../../lib/toast';
  import type { S3Cfg } from './types';

  let {
    locale,
    s3 = $bindable(),
    onReload,
    onError,
    onOpenKit,
  }: {
    locale: Locale;
    s3: S3Cfg;
    onReload: () => void | Promise<void>;
    onError: (msg: string) => void;
    onOpenKit: () => void;
  } = $props();

  let s3Busy = $state(false);
  let s3DetailsOpen = $state(false);
  let initialized = $state(false);

  $effect(() => {
    if (!initialized) {
      s3DetailsOpen = !s3.bucket;
      if (s3.bucket) initialized = true;
    }
  });

  async function saveS3(e: SubmitEvent) {
    e.preventDefault();
    onError('');
    s3Busy = true;
    try {
      await apiFetch('/storage/s3', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: s3.enabled,
          endpoint: s3.endpoint,
          region: s3.region,
          bucket: s3.bucket,
          prefix: s3.prefix,
          force_path_style: s3.force_path_style,
          access_key: s3.access_key === '' ? undefined : s3.access_key,
          secret_key: s3.secret_key === '' ? undefined : s3.secret_key,
          sync_blobs: s3.sync_blobs,
          sync_db_snapshots: s3.sync_db_snapshots,
        }),
      });
      s3.access_key = '';
      s3.secret_key = '';
      toast.success(t(locale, 's3Saved'));
      s3DetailsOpen = false;
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      s3Busy = false;
    }
  }

  async function testS3() {
    onError('');
    s3Busy = true;
    try {
      const r = await apiFetch<{ object_count: number }>('/storage/s3/test', {
        method: 'POST',
        body: JSON.stringify({
          endpoint: s3.endpoint,
          region: s3.region,
          bucket: s3.bucket,
          prefix: s3.prefix,
          force_path_style: s3.force_path_style,
          access_key: s3.access_key || undefined,
          secret_key: s3.secret_key || undefined,
        }),
      });
      toast.success(tf(locale, 's3TestOk', { n: r.object_count }));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      s3Busy = false;
    }
  }

  async function syncS3Now() {
    onError('');
    s3Busy = true;
    try {
      const r = await apiFetch<{ uploaded_blobs: number; skipped_blobs: number }>('/storage/s3/sync', {
        method: 'POST',
      });
      toast.success(tf(locale, 's3SyncDone', { up: r.uploaded_blobs, skip: r.skipped_blobs }));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      s3Busy = false;
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-storage" class="space-y-5">
  <!-- 1. Off-site encrypted backup (S3 / R2 / B2) -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <Cloud size={18} strokeWidth={1.85} />
        </span>
        <div class="min-w-0 space-y-0.5">
          <h2 class="text-base font-semibold">{t(locale, 's3Title')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">
            {#if s3.bucket}
              {s3.bucket}{s3.prefix ? `/${s3.prefix}` : ''} · {s3.region}
            {:else}
              {t(locale, 's3SectionDesc')}
            {/if}
          </p>
          <p class="text-xs pt-0.5 tabular-nums" style="color: {s3.enabled && s3.bucket ? 'var(--safe)' : 'var(--ink-muted)'}">
            {#if s3.enabled && s3.bucket}
              {t(locale, 'active')}{s3.last_sync_at ? ` · ${t(locale, 's3LastSync')}: ${formatTimestamp(s3.last_sync_at, locale)}` : ''}
            {:else if s3.bucket}
              {t(locale, 'inactive')}
            {:else}
              {t(locale, 'notConfigured')}
            {/if}
          </p>
        </div>
      </div>

      {#if s3.enabled && s3.bucket}
        <button type="button" class="btn btn-secondary btn-sm shrink-0" disabled={s3Busy} onclick={syncS3Now}>
          <RefreshCw size={15} strokeWidth={1.85} aria-hidden="true" />
          <span>{t(locale, 's3SyncNow')}</span>
        </button>
      {/if}
    </div>

    {#if s3.last_error}
      <p class="text-xs" style="color: var(--danger)">{s3.last_error}</p>
    {/if}

    <details class="disclosure" bind:open={s3DetailsOpen}>
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{s3DetailsOpen ? t(locale, 'hideConfigBtn') : s3.bucket ? t(locale, 'editConfigBtn') : t(locale, 'configureBtn')}</span>
      </summary>
      <form class="disclosure-body pt-4 space-y-4" onsubmit={saveS3}>
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 's3Desc')}</p>

        <ToggleSwitch bind:checked={s3.enabled} label={t(locale, 'active')} />

        <div class="grid gap-4 sm:grid-cols-2">
          <div class="sm:col-span-2">
            <label for="s3-ep" class="field-label">{t(locale, 's3Endpoint')}</label>
            <input id="s3-ep" type="url" autocorrect="off" autocapitalize="none" placeholder="https://s3.amazonaws.com" bind:value={s3.endpoint} />
          </div>
          <div>
            <label for="s3-reg" class="field-label">{t(locale, 's3Region')}</label>
            <input id="s3-reg" type="text" autocorrect="off" autocapitalize="none" bind:value={s3.region} />
          </div>
          <div>
            <label for="s3-bkt" class="field-label">{t(locale, 's3Bucket')}</label>
            <input id="s3-bkt" type="text" autocorrect="off" autocapitalize="none" bind:value={s3.bucket} />
          </div>
          <div class="sm:col-span-2">
            <label for="s3-pfx" class="field-label">{t(locale, 's3Prefix')}</label>
            <input id="s3-pfx" type="text" autocorrect="off" autocapitalize="none" placeholder="lascito" bind:value={s3.prefix} />
          </div>
          <div>
            <label for="s3-ak" class="field-label">
              {t(locale, 's3AccessKey')} {s3.has_access_key ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="s3-ak" placeholder={s3.has_access_key ? '••••••••' : ''} {locale} bind:value={s3.access_key} />
          </div>
          <div>
            <label for="s3-sk" class="field-label">
              {t(locale, 's3SecretKey')} {s3.has_secret_key ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="s3-sk" placeholder={s3.has_secret_key ? '••••••••' : ''} {locale} bind:value={s3.secret_key} />
          </div>
        </div>

        <div class="space-y-1.5 pt-1">
          <ToggleSwitch bind:checked={s3.force_path_style} label={t(locale, 's3PathStyle')} />
          <ToggleSwitch bind:checked={s3.sync_blobs} label={t(locale, 's3SyncBlobs')} />
          <ToggleSwitch bind:checked={s3.sync_db_snapshots} label={t(locale, 's3SyncSnapshots')} />
        </div>

        <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5 pt-2 border-t" style="border-color: var(--border)">
          <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={s3Busy}>{t(locale, 'save')}</button>
          <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" disabled={s3Busy} onclick={testS3}>{t(locale, 'smtpVerify')}</button>
        </div>
      </form>
    </details>
  </section>

  <!-- 2. Offline Emergency USB Kit -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0 max-w-xl">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <HardDrive size={18} strokeWidth={1.85} />
        </span>
        <div class="min-w-0 space-y-1">
          <h2 class="text-base font-semibold">{t(locale, 'kitTitle')}</h2>
          <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'kitDesc')}</p>
        </div>
      </div>
      <button type="button" class="btn btn-primary btn-sm w-full sm:w-auto shrink-0" onclick={onOpenKit}>
        <Download size={16} strokeWidth={1.85} aria-hidden="true" />
        <span>{t(locale, 'kitExportBtn')}</span>
      </button>
    </div>
  </section>
</div>
