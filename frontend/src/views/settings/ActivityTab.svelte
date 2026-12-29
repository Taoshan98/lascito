<script lang="ts">
  import { Search } from '@lucide/svelte';
  import { formatTimestamp } from '../../lib/api';
  import { t, type Locale } from '../../lib/i18n';
  import { formatAuditAction, formatAuditCategory } from '../../lib/labels';
  import type { AuditItem } from './types';

  let { locale, audit }: { locale: Locale; audit: AuditItem[] } = $props();

  let query = $state('');
  let categoryFilter = $state('all');

  let categories = $derived(Array.from(new Set(audit.map((a) => a.category))).sort());

  let filteredAudit = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return audit.filter((a) => {
      if (categoryFilter !== 'all' && a.category !== categoryFilter) return false;
      if (!q) return true;
      const actionLabel = formatAuditAction(a.action, locale).toLowerCase();
      const catLabel = formatAuditCategory(a.category, locale).toLowerCase();
      return (
        actionLabel.includes(q) ||
        catLabel.includes(q) ||
        a.actor.toLowerCase().includes(q) ||
        a.action.toLowerCase().includes(q)
      );
    });
  });
</script>

<div role="tabpanel" aria-labelledby="settings-tab-activity">
  <section class="settings-panel">
    <div class="settings-row flex flex-col sm:flex-row sm:items-center justify-between gap-4">
      <h2 class="text-base font-semibold shrink-0">{t(locale, 'activityTitle')}</h2>
      {#if audit.length > 0}
        <div class="filter-bar w-full sm:w-auto sm:min-w-[24rem]">
          <div class="search-input-wrap">
            <Search size={15} strokeWidth={1.85} class="search-icon" aria-hidden="true" />
            <input
              type="search"
              placeholder={t(locale, 'searchPlaceholder')}
              aria-label={t(locale, 'searchPlaceholder')}
              bind:value={query}
            />
          </div>
          <select aria-label={t(locale, 'colSection')} bind:value={categoryFilter}>
            <option value="all">{t(locale, 'filterAll')}</option>
            {#each categories as cat}
              <option value={cat}>{formatAuditCategory(cat, locale)}</option>
            {/each}
          </select>
        </div>
      {/if}
    </div>

    {#if audit.length === 0}
      <div class="settings-row">
        <p class="text-sm py-4 text-center" style="color: var(--ink-muted)">{t(locale, 'noActivity')}</p>
      </div>
    {:else if filteredAudit.length === 0}
      <div class="settings-row">
        <p class="text-sm py-6 text-center" style="color: var(--ink-muted)">{t(locale, 'noFilterMatches')}</p>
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
              {#each filteredAudit as a (a.id)}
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
