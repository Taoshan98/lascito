<script lang="ts">
  import { ChevronRight, MessageCircle, Plus, Send, Trash2 } from '@lucide/svelte';
  import ToggleSwitch from '../../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp } from '../../lib/api';
  import { SUPPORTED_LOCALES, t, tf, type Locale } from '../../lib/i18n';
  import { initials } from '../../lib/labels';
  import { toast } from '../../lib/toast';
  import type { GuardianItem, SwitchCfg } from './types';

  let {
    locale,
    switchCfg = $bindable(),
    guardians,
    onReload,
    onError,
  }: {
    locale: Locale;
    switchCfg: SwitchCfg;
    guardians: GuardianItem[];
    onReload: () => void | Promise<void>;
    onError: (msg: string) => void;
  } = $props();

  let gName = $state('');
  let gEmail = $state('');
  let gTelegram = $state('');
  let gLocale = $state<Locale>('it');
  let addOpen = $state(false);
  let busy = $state(false);

  $effect(() => {
    gLocale = locale;
  });

  $effect(() => {
    if (guardians.length === 0) addOpen = true;
  });

  async function addGuardian(e: SubmitEvent) {
    e.preventDefault();
    onError('');
    busy = true;
    try {
      await apiFetch('/guardians', {
        method: 'POST',
        body: JSON.stringify({
          name: gName,
          email: gEmail,
          telegram_chat_id: gTelegram.trim() || undefined,
          locale: gLocale,
          enabled: true,
        }),
      });
      gName = '';
      gEmail = '';
      gTelegram = '';
      addOpen = false;
      toast.success(t(locale, 'addGuardian'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
    }
  }

  async function saveGuardianPing(e: SubmitEvent) {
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
          guardian_ping_enabled: switchCfg.guardian_ping_enabled,
          guardian_ping_interval_days: Number(switchCfg.guardian_ping_interval_days),
        }),
      });
      toast.success(t(locale, 'guardianPingSaved'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
    }
  }

  async function pingGuardianNow(id: string) {
    onError('');
    try {
      await apiFetch(`/guardians/${id}/ping`, { method: 'POST' });
      toast.success(t(locale, 'guardianPingSent'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function delGuardian(id: string) {
    onError('');
    try {
      await apiFetch(`/guardians/${id}`, { method: 'DELETE' });
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-guardians" class="space-y-5">
  <!-- Guardians list & add disclosure -->
  <section class="settings-section space-y-4">
    <div class="space-y-1">
      <h2 class="text-base font-semibold">{t(locale, 'guardiansTitle')}</h2>
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'guardiansDesc')}</p>
    </div>

    {#if guardians.length === 0}
      <p class="text-sm py-2" style="color: var(--ink-muted)">{t(locale, 'noGuardians')}</p>
    {:else}
      <div class="divide-y border-t" style="border-color: var(--border)">
        {#each guardians as g}
          <div class="py-3.5 flex flex-wrap items-center justify-between gap-3">
            <div class="flex items-center gap-3 min-w-0">
              <span class="avatar w-10 h-10 text-sm" aria-hidden="true">{initials(g.name)}</span>
              <div class="min-w-0 space-y-0.5">
                <div class="font-semibold text-sm truncate">{g.name}</div>
                <div class="text-xs truncate" style="color: var(--ink-muted)">
                  {g.email} · {g.locale.toUpperCase()}{#if g.telegram_chat_id} · Telegram{/if}
                </div>
                <div class="text-xs" style="color: {g.last_confirmed_at && (!g.last_ping_sent_at || g.last_confirmed_at >= g.last_ping_sent_at) ? 'var(--safe)' : g.last_ping_sent_at ? 'var(--warn)' : 'var(--ink-muted)'}">
                  {#if g.last_confirmed_at && (!g.last_ping_sent_at || g.last_confirmed_at >= g.last_ping_sent_at)}
                    {tf(locale, 'guardianStatusConfirmed', { date: formatTimestamp(g.last_confirmed_at, locale) })}
                  {:else if g.last_ping_sent_at}
                    {tf(locale, 'guardianStatusPending', { date: formatTimestamp(g.last_ping_sent_at, locale) })}
                  {:else}
                    {t(locale, 'guardianStatusNever')}
                  {/if}
                </div>
              </div>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              {#if g.telegram_chat_id}
                <MessageCircle size={15} strokeWidth={1.8} style="color: var(--ink-muted)" aria-hidden="true" />
              {/if}
              <button type="button" class="btn btn-secondary btn-sm" onclick={() => pingGuardianNow(g.id)}>
                <Send size={14} strokeWidth={1.85} aria-hidden="true" />
                <span>{t(locale, 'guardianPingNow')}</span>
              </button>
              <button
                type="button"
                class="btn btn-danger-soft btn-icon"
                aria-label={t(locale, 'delete')}
                onclick={() => delGuardian(g.id)}
              >
                <Trash2 size={15} strokeWidth={1.85} aria-hidden="true" />
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}

    <details class="disclosure" bind:open={addOpen}>
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{t(locale, 'addGuardian')}</span>
      </summary>
      <form class="disclosure-body pt-4 space-y-4" onsubmit={addGuardian}>
        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label for="gn" class="field-label">{t(locale, 'recipientName')}</label>
            <input id="gn" type="text" required bind:value={gName} />
          </div>
          <div>
            <label for="ge" class="field-label">{t(locale, 'recipientEmail')}</label>
            <input id="ge" type="email" autocorrect="off" autocapitalize="none" required bind:value={gEmail} />
          </div>
          <div>
            <label for="gtg" class="field-label">{t(locale, 'guardianTelegramOptional')}</label>
            <input id="gtg" type="text" inputmode="numeric" autocorrect="off" autocapitalize="none" placeholder="123456789" bind:value={gTelegram} />
            <span class="field-hint">{t(locale, 'guardianTelegramHint')}</span>
          </div>
          <div>
            <label for="gl" class="field-label">{t(locale, 'language')}</label>
            <select id="gl" bind:value={gLocale}>
              {#each SUPPORTED_LOCALES as item}
                <option value={item.code}>{item.nativeName}</option>
              {/each}
            </select>
          </div>
        </div>
        <div class="flex justify-end pt-2 border-t" style="border-color: var(--border)">
          <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={busy}>
            <Plus size={16} strokeWidth={2} aria-hidden="true" />
            <span>{t(locale, 'addGuardian')}</span>
          </button>
        </div>
      </form>
    </details>
  </section>

  <!-- Periodic verification opt-in -->
  <form class="settings-section space-y-4" onsubmit={saveGuardianPing}>
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="space-y-1 max-w-xl">
        <h2 class="text-base font-semibold">{t(locale, 'guardianPingTitle')}</h2>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'guardianPingDesc')}</p>
      </div>
      <ToggleSwitch bind:checked={switchCfg.guardian_ping_enabled} label={t(locale, 'guardianPingEnable')} />
    </div>
    <div class="flex flex-col sm:flex-row sm:items-end gap-3 pt-2 border-t" style="border-color: var(--border)">
      <div class="sm:w-56">
        <label for="gp-int" class="field-label">{t(locale, 'guardianPingInterval')}</label>
        <select id="gp-int" bind:value={switchCfg.guardian_ping_interval_days}>
          <option value={90}>{t(locale, 'guardianInterval90')}</option>
          <option value={180}>{t(locale, 'guardianInterval180')}</option>
          <option value={365}>{t(locale, 'guardianInterval365')}</option>
        </select>
      </div>
      <button type="submit" class="btn btn-secondary btn-sm w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
    </div>
  </form>
</div>
