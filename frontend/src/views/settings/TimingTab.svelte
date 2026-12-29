<script lang="ts">
  import { apiFetch } from '../../lib/api';
  import { t, tf, type Locale } from '../../lib/i18n';
  import { toast } from '../../lib/toast';
  import type { SwitchCfg } from './types';

  let {
    locale,
    switchCfg = $bindable(),
    guardianCount,
    onSaved,
    onError,
  }: {
    locale: Locale;
    switchCfg: SwitchCfg;
    guardianCount: number;
    onSaved: () => void | Promise<void>;
    onError: (msg: string) => void;
  } = $props();

  let busy = $state(false);

  function applyPreset(kind: 'frequent' | 'balanced' | 'relaxed') {
    if (kind === 'frequent') {
      switchCfg = {
        ...switchCfg,
        check_in_interval_days: 14,
        reminder_count: 2,
        reminder_interval_days: 3,
        grace_days: 5,
        guardian_wait_days: 5,
        guardian_pause_days: 15,
        guardian_max_pauses: 2,
        max_passive_ext_days: 30,
      };
    } else if (kind === 'balanced') {
      switchCfg = {
        ...switchCfg,
        check_in_interval_days: 30,
        reminder_count: 3,
        reminder_interval_days: 7,
        grace_days: 7,
        guardian_wait_days: 7,
        guardian_pause_days: 30,
        guardian_max_pauses: 3,
        max_passive_ext_days: 60,
      };
    } else {
      switchCfg = {
        ...switchCfg,
        check_in_interval_days: 90,
        reminder_count: 3,
        reminder_interval_days: 10,
        grace_days: 14,
        guardian_wait_days: 14,
        guardian_pause_days: 30,
        guardian_max_pauses: 3,
        max_passive_ext_days: 120,
      };
    }
  }

  let totalDaysBeforeDelivery = $derived(
    Number(switchCfg.check_in_interval_days || 0) +
      Number(switchCfg.reminder_count || 0) * Number(switchCfg.reminder_interval_days || 0) +
      Number(switchCfg.grace_days || 0) +
      (guardianCount > 0 ? Number(switchCfg.guardian_wait_days || 0) : 0),
  );

  let timingSummary = $derived.by(() => {
    const ci = Number(switchCfg.check_in_interval_days || 0);
    const rc = Number(switchCfg.reminder_count || 0);
    const ri = Number(switchCfg.reminder_interval_days || 0);
    const gr = Number(switchCfg.grace_days || 0);
    const gw = Number(switchCfg.guardian_wait_days || 0);
    const rem = rc > 0 ? tf(locale, 'timingRemSome', { rc, ri }) : t(locale, 'timingRemNone');
    const guard = guardianCount > 0 ? tf(locale, 'timingGuardSome', { gw }) : '';
    return tf(locale, 'timingSummaryLine', { ci, rem, gr, guard, total: totalDaysBeforeDelivery });
  });

  async function saveSwitch(e: SubmitEvent) {
    e.preventDefault();
    onError('');
    busy = true;
    try {
      await apiFetch('/switch/config', {
        method: 'PUT',
        body: JSON.stringify({
          check_in_interval_days: Number(switchCfg.check_in_interval_days),
          reminder_count: Number(switchCfg.reminder_count),
          reminder_interval_days: Number(switchCfg.reminder_interval_days),
          grace_days: Number(switchCfg.grace_days),
          guardian_wait_days: Number(switchCfg.guardian_wait_days),
          guardian_pause_days: Number(switchCfg.guardian_pause_days) === 15 ? 15 : 30,
          guardian_max_pauses: Number(switchCfg.guardian_max_pauses),
          max_passive_ext_days: Number(switchCfg.max_passive_ext_days),
        }),
      });
      toast.success(t(locale, 'timingSaved'));
      await onSaved();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-timing" class="grid gap-6 xl:grid-cols-[minmax(0,1.45fr)_minmax(19rem,0.85fr)] items-start">
  <form class="settings-panel" onsubmit={saveSwitch}>
    <!-- Presets -->
    <div class="settings-row space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 class="text-base font-semibold">{t(locale, 'tabTiming')}</h2>
          <p class="text-xs mt-0.5" style="color: var(--ink-muted)">{t(locale, 'presetsLabel')}</p>
        </div>
        <div class="flex flex-wrap gap-2">
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => applyPreset('frequent')}>
            {t(locale, 'presetFrequent')}
          </button>
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => applyPreset('balanced')}>
            {t(locale, 'presetBalanced')}
          </button>
          <button type="button" class="btn btn-secondary btn-sm" onclick={() => applyPreset('relaxed')}>
            {t(locale, 'presetRelaxed')}
          </button>
        </div>
      </div>
    </div>

    <!-- Main timing fields -->
    <div class="settings-row grid gap-4 sm:grid-cols-2">
      <div>
        <label for="sc-int" class="field-label">{t(locale, 'checkInInterval')}</label>
        <input id="sc-int" type="number" min="1" bind:value={switchCfg.check_in_interval_days} />
      </div>
      <div>
        <label for="sc-rc" class="field-label">{t(locale, 'reminderCount')}</label>
        <input id="sc-rc" type="number" min="0" bind:value={switchCfg.reminder_count} />
      </div>
      <div>
        <label for="sc-ri" class="field-label">{t(locale, 'reminderInterval')}</label>
        <input id="sc-ri" type="number" min="1" bind:value={switchCfg.reminder_interval_days} />
      </div>
      <div>
        <label for="sc-gr" class="field-label">{t(locale, 'graceDays')}</label>
        <input id="sc-gr" type="number" min="1" bind:value={switchCfg.grace_days} />
      </div>
    </div>

    <!-- Advanced timing -->
    <div class="settings-row space-y-4">
      <p class="text-xs font-semibold uppercase tracking-wider" style="color: var(--ink-muted)">
        {t(locale, 'advancedTiming')}
      </p>
      <div class="grid gap-4 sm:grid-cols-2">
        <div>
          <label for="sc-gw" class="field-label">{t(locale, 'guardianWaitDays')}</label>
          <input id="sc-gw" type="number" min="1" bind:value={switchCfg.guardian_wait_days} />
        </div>
        <div>
          <label for="sc-gp" class="field-label">{t(locale, 'guardianPauseDays')}</label>
          <select id="sc-gp" bind:value={switchCfg.guardian_pause_days}>
            <option value={15}>{t(locale, 'days15')}</option>
            <option value={30}>{t(locale, 'days30')}</option>
          </select>
        </div>
        <div>
          <label for="sc-gm" class="field-label">{t(locale, 'guardianMaxPauses')}</label>
          <input id="sc-gm" type="number" min="1" bind:value={switchCfg.guardian_max_pauses} />
        </div>
        <div>
          <label for="sc-mp" class="field-label">{t(locale, 'maxPassiveExt')}</label>
          <input id="sc-mp" type="number" min="0" bind:value={switchCfg.max_passive_ext_days} />
          <span class="field-hint">{t(locale, 'maxPassiveExtHint')}</span>
        </div>
      </div>
    </div>

    <!-- Footer action -->
    <div class="settings-row flex justify-end" style="background-color: var(--surface-elevated)">
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        {busy ? t(locale, 'saving') : t(locale, 'save')}
      </button>
    </div>
  </form>

  <!-- Summary aside -->
  <aside class="settings-panel xl:sticky xl:top-2">
    <div class="settings-row space-y-2" style="background-color: var(--surface-elevated)">
      <p class="text-xs font-semibold uppercase tracking-wider" style="color: var(--accent)">
        {t(locale, 'timingFlowTitle')}
      </p>
      <p class="text-sm leading-relaxed">{timingSummary}</p>
    </div>

    <div class="settings-row">
      <ol class="space-y-3 text-sm">
        <li class="flex items-center justify-between gap-2">
          <span style="color: var(--ink-muted)">{t(locale, 'timingRowCheckin')}</span>
          <strong class="tabular-nums">{Number(switchCfg.check_in_interval_days || 0)} {t(locale, 'dayShort')}</strong>
        </li>
        <li class="flex items-center justify-between gap-2">
          <span style="color: var(--ink-muted)">{t(locale, 'timingRowReminders')}</span>
          <strong class="tabular-nums">
            {Number(switchCfg.reminder_count || 0)} × {Number(switchCfg.reminder_interval_days || 0)} {t(locale, 'dayShort')}
          </strong>
        </li>
        <li class="flex items-center justify-between gap-2">
          <span style="color: var(--ink-muted)">{t(locale, 'timingRowGrace')}</span>
          <strong class="tabular-nums">{Number(switchCfg.grace_days || 0)} {t(locale, 'dayShort')}</strong>
        </li>
        {#if guardianCount > 0}
          <li class="flex items-center justify-between gap-2">
            <span style="color: var(--ink-muted)">{t(locale, 'timingRowGuardian')}</span>
            <strong class="tabular-nums">{Number(switchCfg.guardian_wait_days || 0)} {t(locale, 'dayShort')}</strong>
          </li>
        {/if}
        <li class="flex items-center justify-between gap-2 border-t pt-3 font-semibold" style="border-color: var(--border)">
          <span>{t(locale, 'timingRowTotal')}</span>
          <span class="tabular-nums" style="color: var(--accent)">
            ~{totalDaysBeforeDelivery} {t(locale, 'daysWord')}
          </span>
        </li>
      </ol>
    </div>
  </aside>
</div>
