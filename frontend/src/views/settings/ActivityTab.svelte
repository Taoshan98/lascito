<script lang="ts">
  import { formatTimestamp } from '../../lib/api';
  import { t, type Locale } from '../../lib/i18n';
  import { formatAuditAction, formatAuditCategory } from '../../lib/labels';
  import type { AuditItem } from './types';

  let { locale, audit }: { locale: Locale; audit: AuditItem[] } = $props();
</script>

<div role="tabpanel" aria-labelledby="settings-tab-activity">
  <section class="settings-section space-y-4">
    <h2 class="text-base font-semibold">{t(locale, 'activityTitle')}</h2>
    {#if audit.length === 0}
      <p class="text-sm py-3" style="color: var(--ink-muted)">{t(locale, 'noActivity')}</p>
    {:else}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div tabindex="0" role="region" aria-label={t(locale, 'activityTitle')} class="table-wrapper">
        <table class="responsive-table">
          <thead>
            <tr>
              <th>{t(locale, 'colDate')}</th>
              <th>{t(locale, 'colSection')}</th>
              <th>{t(locale, 'colEvent')}</th>
              <th>{t(locale, 'colActor')}</th>
            </tr>
          </thead>
          <tbody>
            {#each audit as a}
              <tr>
                <td data-label={t(locale, 'colDate')} class="text-xs tabular-nums whitespace-nowrap" style="color: var(--ink-muted)">
                  {formatTimestamp(a.created_at, locale)}
                </td>
                <td data-label={t(locale, 'colSection')}>
                  <span class="pill pill-neutral">{formatAuditCategory(a.category, locale)}</span>
                </td>
                <td data-label={t(locale, 'colEvent')} class="text-xs font-medium">{formatAuditAction(a.action, locale)}</td>
                <td data-label={t(locale, 'colActor')} class="text-xs" style="color: var(--ink-muted)">{a.actor}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  </section>
</div>
