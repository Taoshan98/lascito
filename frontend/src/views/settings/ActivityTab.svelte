<script lang="ts">
  import { formatTimestamp } from '../../lib/api';
  import { t, type Locale } from '../../lib/i18n';
  import { formatAuditAction, formatAuditCategory } from '../../lib/labels';
  import type { AuditItem } from './types';

  let { locale, audit }: { locale: Locale; audit: AuditItem[] } = $props();
</script>

<div role="tabpanel" aria-labelledby="settings-tab-activity">
  <section class="settings-panel">
    <div class="settings-row">
      <h2 class="text-base font-semibold">{t(locale, 'activityTitle')}</h2>
    </div>

    {#if audit.length === 0}
      <div class="settings-row">
        <p class="text-sm py-4 text-center" style="color: var(--ink-muted)">{t(locale, 'noActivity')}</p>
      </div>
    {:else}
      <div class="settings-row pt-0">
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
                  <td data-label={t(locale, 'colSection')} class="text-xs font-medium" style="color: var(--ink-muted)">
                    {formatAuditCategory(a.category, locale)}
                  </td>
                  <td data-label={t(locale, 'colEvent')} class="text-sm font-medium">{formatAuditAction(a.action, locale)}</td>
                  <td data-label={t(locale, 'colActor')} class="text-xs" style="color: var(--ink-muted)">{a.actor}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </div>
    {/if}
  </section>
</div>
