<script lang="ts">
  import { Cloud, Download, HardDrive, RefreshCw } from '@lucide/svelte';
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

  let subTab = $state<'s3' | 'kit'>('s3');
  let s3Busy = $state(false);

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

<div role="tabpanel" aria-labelledby="settings-tab-storage" class="settings-panel">
  <!-- Internal sub-tabs -->
  <div role="tablist" aria-label={t(locale, 'tabStorage')} class="subtabs">
    <button
      type="button"
      role="tab"
      class="subtab-btn"
      aria-selected={subTab === 's3'}
      onclick={() => (subTab = 's3')}
    >
      <Cloud size={15} strokeWidth={1.8} aria-hidden="true" />
      <span>{t(locale, 'subTabCloudS3')}</span>
    </button>
    <button
      type="button"
      role="tab"
      class="subtab-btn"
      aria-selected={subTab === 'kit'}
      onclick={() => (subTab = 'kit')}
    >
      <HardDrive size={15} strokeWidth={1.8} aria-hidden="true" />
      <span>{t(locale, 'subTabUsbKit')}</span>
    </button>
  </div>

  {#if subTab === 's3'}
    <form onsubmit={saveS3}>
      <div class="settings-row flex flex-wrap items-center justify-between gap-4">
        <div class="space-y-0.5 max-w-2xl">
          <div class="flex flex-wrap items-center gap-2.5">
            <h2 class="text-base font-semibold">{t(locale, 's3Title')}</h2>
            <span class="inline-flex items-center gap-1.5 text-xs tabular-nums" style="color: var(--ink-muted)">
              <span class="status-dot {s3.enabled && s3.bucket ? 'status-dot-safe' : 'status-dot-neutral'}" aria-hidden="true"></span>
              <span>
                {#if s3.enabled && s3.bucket}
                  {t(locale, 'active')}{s3.last_sync_at ? ` · ${t(locale, 's3LastSync')}: ${formatTimestamp(s3.last_sync_at, locale)}` : ''}
                {:else if s3.bucket}
                  {t(locale, 'inactive')}
                {:else}
                  {t(locale, 'notConfigured')}
                {/if}
              </span>
            </span>
          </div>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 's3Desc')}</p>
        </div>

        <div class="flex flex-wrap items-center gap-3 shrink-0">
          {#if s3.enabled && s3.bucket}
            <button type="button" class="btn btn-secondary btn-sm" disabled={s3Busy} onclick={syncS3Now}>
              <RefreshCw size={15} strokeWidth={1.85} aria-hidden="true" />
              <span>{t(locale, 's3SyncNow')}</span>
            </button>
          {/if}
          <ToggleSwitch bind:checked={s3.enabled} label={t(locale, 'active')} />
        </div>
      </div>

      {#if s3.last_error}
        <div class="settings-row py-3" style="background-color: var(--danger-soft)">
          <p class="text-xs font-medium" style="color: var(--danger)">{s3.last_error}</p>
        </div>
      {/if}

      <div class="settings-row grid gap-4 md:grid-cols-2">
        <div class="md:col-span-2">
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
        <div class="md:col-span-2">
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

      <div class="settings-row grid gap-2 sm:grid-cols-3">
        <ToggleSwitch bind:checked={s3.force_path_style} label={t(locale, 's3PathStyle')} />
        <ToggleSwitch bind:checked={s3.sync_blobs} label={t(locale, 's3SyncBlobs')} />
        <ToggleSwitch bind:checked={s3.sync_db_snapshots} label={t(locale, 's3SyncSnapshots')} />
      </div>

      <div class="settings-row flex flex-col sm:flex-row sm:flex-wrap gap-2.5 justify-end" style="background-color: var(--surface-elevated)">
        <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" disabled={s3Busy} onclick={testS3}>
          {t(locale, 'smtpVerify')}
        </button>
        <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={s3Busy}>
          {t(locale, 'save')}
        </button>
      </div>
    </form>
  {:else}
    <div class="settings-row flex flex-col md:flex-row md:items-center justify-between gap-6 py-8">
      <div class="space-y-2 max-w-2xl">
        <h2 class="text-lg font-semibold">{t(locale, 'kitTitle')}</h2>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'kitDesc')}</p>
        <p class="text-xs leading-relaxed pt-1" style="color: var(--ink-muted)">{t(locale, 'kitSectionDesc')}</p>
      </div>
      <button type="button" class="btn btn-primary shrink-0 w-full md:w-auto" onclick={onOpenKit}>
        <Download size={17} strokeWidth={1.85} aria-hidden="true" />
        <span>{t(locale, 'kitExportBtn')}</span>
      </button>
    </div>
  {/if}
</div>
