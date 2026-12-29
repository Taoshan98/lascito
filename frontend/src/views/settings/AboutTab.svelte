<script lang="ts">
  import { ExternalLink, RefreshCw } from '@lucide/svelte';
  import AlertBanner from '../../components/AlertBanner.svelte';
  import LascitoLogo from '../../components/LascitoLogo.svelte';
  import { apiFetch, formatTimestamp } from '../../lib/api';
  import { LOCALE_BCP47, t, type Locale } from '../../lib/i18n';
  import { toast } from '../../lib/toast';
  import type { SystemInfo, UpdateCheckResult } from './types';

  let {
    locale,
    systemInfo,
    onUpdateChecked,
  }: {
    locale: Locale;
    systemInfo: SystemInfo | null;
    onUpdateChecked: (result: UpdateCheckResult) => void | Promise<void>;
  } = $props();

  let checking = $state(false);
  let checkError = $state('');

  let update = $derived(systemInfo?.cached_update ?? null);

  let statusKind = $derived<'warn' | 'safe' | 'neutral'>(
    update ? (update.update_available ? 'warn' : 'safe') : 'neutral',
  );

  let statusLabel = $derived(
    update
      ? update.update_available
        ? t(locale, 'aboutUpdateAvailable')
        : t(locale, 'aboutUpToDate')
      : t(locale, 'aboutNotChecked'),
  );

  let statusDesc = $derived(
    update
      ? update.update_available
        ? t(locale, 'aboutUpdateAvailableDesc')
        : t(locale, 'aboutUpToDateDesc')
      : t(locale, 'aboutNotCheckedDesc'),
  );

  function formatIsoDate(iso: string | null | undefined): string {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return new Intl.DateTimeFormat(LOCALE_BCP47[locale], { dateStyle: 'medium' }).format(d);
  }

  async function handleCheckUpdates() {
    checking = true;
    checkError = '';
    try {
      const res = await apiFetch<UpdateCheckResult>('/system/check-update', {
        method: 'POST',
      });
      await onUpdateChecked(res);
      if (res.update_available) {
        toast.info(`${t(locale, 'aboutUpdateAvailable')}: v${res.latest_version}`);
      } else {
        toast.success(t(locale, 'aboutUpToDate'));
      }
    } catch (err) {
      checkError = err instanceof Error && err.message ? err.message : t(locale, 'aboutCheckFailed');
    } finally {
      checking = false;
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-about">
  <section class="settings-panel">
    <!-- Header row -->
    <div class="settings-row flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3.5 min-w-0">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <LascitoLogo size={20} />
        </span>
        <div class="min-w-0 space-y-1">
          <div class="flex flex-wrap items-center gap-2.5">
            <h2 class="text-base font-semibold">{t(locale, 'aboutTitle')}</h2>
            {#if systemInfo}
              <span
                class="text-xs font-medium tabular-nums px-2 py-0.5 rounded-full"
                style="background-color: var(--card-muted); color: var(--ink-muted)"
              >
                v{systemInfo.version}
              </span>
            {/if}
          </div>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'aboutDesc')}</p>
        </div>
      </div>

      <span
        class="inline-flex items-center gap-1.5 text-xs font-medium shrink-0 pt-1"
        style="color: {statusKind === 'warn'
          ? 'var(--warn)'
          : statusKind === 'safe'
            ? 'var(--safe)'
            : 'var(--ink-muted)'}"
      >
        <span class="status-dot status-dot-{statusKind}" aria-hidden="true"></span>
        <span>{statusLabel}</span>
      </span>
    </div>

    {#if checkError}
      <div class="settings-row">
        <AlertBanner kind="error" message={checkError} {locale} onDismiss={() => (checkError = '')} />
      </div>
    {/if}

    <!-- Version & build details -->
    <div class="settings-row space-y-5">
      <div
        class="rounded-xl p-4 flex flex-wrap items-center justify-between gap-4"
        style="background-color: {update?.update_available ? 'var(--warn-soft)' : 'var(--card-muted)'}; border: 1px solid var(--border)"
      >
        <div class="space-y-0.5 min-w-0">
          <div class="text-sm font-semibold" style="color: var(--ink)">
            {statusLabel}{#if update?.update_available} — v{update.latest_version}{/if}
          </div>
          <p class="text-xs leading-relaxed" style="color: var(--ink-muted)">
            {statusDesc}
            {#if update?.published_at}
              · {formatIsoDate(update.published_at)}
            {/if}
          </p>
          {#if update}
            <p class="text-xs tabular-nums pt-0.5" style="color: var(--ink-muted)">
              {t(locale, 'aboutLastChecked')}: {formatTimestamp(update.checked_at, locale)}
            </p>
          {/if}
        </div>

        {#if update?.update_available && update.release_url}
          <a
            href={update.release_url}
            target="_blank"
            rel="noopener noreferrer"
            class="btn btn-secondary btn-sm shrink-0"
          >
            <span>{t(locale, 'aboutViewRelease')}</span>
            <ExternalLink size={14} strokeWidth={1.85} aria-hidden="true" />
          </a>
        {/if}
      </div>

      <dl class="grid gap-4 sm:grid-cols-2">
        <div class="space-y-1">
          <dt class="text-xs font-medium" style="color: var(--ink-muted)">{t(locale, 'aboutCurrentVersion')}</dt>
          <dd class="text-sm font-semibold tabular-nums" style="color: var(--ink)">
            {systemInfo ? `v${systemInfo.version}` : '—'}
          </dd>
        </div>

        <div class="space-y-1">
          <dt class="text-xs font-medium" style="color: var(--ink-muted)">{t(locale, 'aboutLatestVersion')}</dt>
          <dd class="text-sm font-semibold tabular-nums" style="color: var(--ink)">
            {update ? `v${update.latest_version}` : '—'}
          </dd>
        </div>

        <div class="space-y-1">
          <dt class="text-xs font-medium" style="color: var(--ink-muted)">{t(locale, 'aboutDockerImage')}</dt>
          <dd class="text-sm font-mono break-all" style="color: var(--ink)">
            {systemInfo?.image ?? 'ghcr.io/taoshan98/lascito'}
          </dd>
        </div>

        <div class="space-y-1">
          <dt class="text-xs font-medium" style="color: var(--ink-muted)">{t(locale, 'aboutLicense')}</dt>
          <dd class="text-sm" style="color: var(--ink)">{systemInfo?.license ?? 'MIT'}</dd>
        </div>

        <div class="space-y-1 sm:col-span-2">
          <dt class="text-xs font-medium" style="color: var(--ink-muted)">{t(locale, 'aboutRepository')}</dt>
          <dd class="text-sm">
            <a
              href={systemInfo?.repository ?? 'https://github.com/Taoshan98/lascito'}
              target="_blank"
              rel="noopener noreferrer"
              class="inline-flex items-center gap-1.5 font-medium underline underline-offset-2"
              style="color: var(--accent)"
            >
              <span>{systemInfo?.repository ?? 'https://github.com/Taoshan98/lascito'}</span>
              <ExternalLink size={13} strokeWidth={1.85} aria-hidden="true" />
            </a>
          </dd>
        </div>
      </dl>
    </div>

    <!-- Elevated footer -->
    <div
      class="settings-row flex flex-col sm:flex-row sm:flex-wrap gap-2.5 justify-end"
      style="background-color: var(--surface-elevated)"
    >
      <a
        href={systemInfo?.releases_url ?? 'https://github.com/Taoshan98/lascito/releases'}
        target="_blank"
        rel="noopener noreferrer"
        class="btn btn-secondary btn-sm w-full sm:w-auto"
      >
        <ExternalLink size={15} strokeWidth={1.85} aria-hidden="true" />
        <span>{t(locale, 'aboutViewReleases')}</span>
      </a>
      <button
        type="button"
        class="btn btn-primary btn-sm w-full sm:w-auto"
        disabled={checking}
        onclick={handleCheckUpdates}
      >
        <RefreshCw size={15} strokeWidth={1.9} class={checking ? 'animate-spin' : ''} aria-hidden="true" />
        <span>{checking ? t(locale, 'aboutChecking') : t(locale, 'aboutCheckUpdates')}</span>
      </button>
    </div>
  </section>
</div>
