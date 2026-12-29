<script lang="ts">
  import { CalendarCheck, MessageCircle, Plus, Search, Send, Trash2, Users, X } from '@lucide/svelte';
  import ToggleSwitch from '../../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp } from '../../lib/api';
  import { closeDialog, modalDialog } from '../../lib/dialog';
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

  let subTab = $state<'list' | 'verify'>('list');
  let query = $state('');
  let filteredGuardians = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return guardians;
    return guardians.filter(
      (g) => g.name.toLowerCase().includes(q) || g.email.toLowerCase().includes(q),
    );
  });
  let addDialog: HTMLDialogElement | undefined = $state();
  let gName = $state('');
  let gEmail = $state('');
  let gTelegram = $state('');
  let gLocale = $state<Locale>('it');
  let busy = $state(false);

  $effect(() => {
    gLocale = locale;
  });

  function openAddDialog() {
    gName = '';
    gEmail = '';
    gTelegram = '';
    gLocale = locale;
    addDialog?.showModal();
  }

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
      await closeDialog(addDialog);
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

<div role="tabpanel" aria-labelledby="settings-tab-guardians" class="settings-panel">
  <!-- Internal sub-tabs -->
  <div role="tablist" aria-label={t(locale, 'tabGuardians')} class="subtabs">
    <button
      type="button"
      role="tab"
      class="subtab-btn"
      aria-selected={subTab === 'list'}
      onclick={() => (subTab = 'list')}
    >
      <Users size={15} strokeWidth={1.8} aria-hidden="true" />
      <span>{t(locale, 'subTabList')}</span>
    </button>
    <button
      type="button"
      role="tab"
      class="subtab-btn"
      aria-selected={subTab === 'verify'}
      onclick={() => (subTab = 'verify')}
    >
      <CalendarCheck size={15} strokeWidth={1.8} aria-hidden="true" />
      <span>{t(locale, 'subTabVerify')}</span>
    </button>
  </div>

  {#if subTab === 'list'}
    <div class="settings-row flex flex-wrap items-center justify-between gap-4">
      <div class="space-y-0.5 max-w-2xl">
        <h2 class="text-base font-semibold">{t(locale, 'guardiansTitle')}</h2>
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'guardiansDesc')}</p>
      </div>
      <button type="button" class="btn btn-primary btn-sm shrink-0 w-full sm:w-auto" onclick={openAddDialog}>
        <Plus size={16} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'addGuardian')}</span>
      </button>
    </div>

    <div class="settings-row space-y-4">
      {#if guardians.length > 0}
        <div class="filter-bar">
          <div class="search-input-wrap">
            <Search size={15} strokeWidth={1.85} class="search-icon" aria-hidden="true" />
            <input
              type="search"
              placeholder={t(locale, 'searchPlaceholder')}
              aria-label={t(locale, 'searchPlaceholder')}
              bind:value={query}
            />
          </div>
        </div>
      {/if}

      {#if guardians.length === 0}
        <p class="text-sm py-8 text-center" style="color: var(--ink-muted)">{t(locale, 'noGuardians')}</p>
      {:else if filteredGuardians.length === 0}
        <p class="text-sm py-6 text-center" style="color: var(--ink-muted)">{t(locale, 'noFilterMatches')}</p>
      {:else}
        <div class="divide-y" style="border-color: var(--border)">
          {#each filteredGuardians as g (g.id)}
            <div class="py-4 first:pt-0 last:pb-0 flex flex-wrap items-center justify-between gap-4">
              <div class="flex items-center gap-3.5 min-w-0">
                <span class="avatar w-10 h-10 text-sm" aria-hidden="true">{initials(g.name)}</span>
                <div class="min-w-0 space-y-0.5">
                  <div class="font-semibold text-sm truncate">{g.name}</div>
                  <div class="text-xs truncate" style="color: var(--ink-muted)">
                    {g.email} · {g.locale.toUpperCase()}{#if g.telegram_chat_id} · Telegram{/if}
                  </div>
                  <div
                    class="inline-flex items-center gap-1.5 text-xs pt-0.5"
                    style="color: {g.last_confirmed_at && (!g.last_ping_sent_at || g.last_confirmed_at >= g.last_ping_sent_at) ? 'var(--safe)' : g.last_ping_sent_at ? 'var(--warn)' : 'var(--ink-muted)'}"
                  >
                    <span
                      class="status-dot {g.last_confirmed_at && (!g.last_ping_sent_at || g.last_confirmed_at >= g.last_ping_sent_at) ? 'status-dot-safe' : g.last_ping_sent_at ? 'status-dot-warn' : 'status-dot-neutral'}"
                      aria-hidden="true"
                    ></span>
                    <span>
                      {#if g.last_confirmed_at && (!g.last_ping_sent_at || g.last_confirmed_at >= g.last_ping_sent_at)}
                        {tf(locale, 'guardianStatusConfirmed', { date: formatTimestamp(g.last_confirmed_at, locale) })}
                      {:else if g.last_ping_sent_at}
                        {tf(locale, 'guardianStatusPending', { date: formatTimestamp(g.last_ping_sent_at, locale) })}
                      {:else}
                        {t(locale, 'guardianStatusNever')}
                      {/if}
                    </span>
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
    </div>
  {:else}
    <form onsubmit={saveGuardianPing}>
      <div class="settings-row flex flex-wrap items-start justify-between gap-4">
        <div class="space-y-1 max-w-2xl">
          <h2 class="text-base font-semibold">{t(locale, 'guardianPingTitle')}</h2>
          <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'guardianPingDesc')}</p>
        </div>
        <ToggleSwitch bind:checked={switchCfg.guardian_ping_enabled} label={t(locale, 'guardianPingEnable')} />
      </div>

      <div class="settings-row flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div class="sm:w-72">
          <label for="gp-int" class="field-label">{t(locale, 'guardianPingInterval')}</label>
          <select id="gp-int" bind:value={switchCfg.guardian_ping_interval_days}>
            <option value={90}>{t(locale, 'guardianInterval90')}</option>
            <option value={180}>{t(locale, 'guardianInterval180')}</option>
            <option value={365}>{t(locale, 'guardianInterval365')}</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={busy}>
          {busy ? t(locale, 'saving') : t(locale, 'save')}
        </button>
      </div>
    </form>
  {/if}
</div>

<!-- Add Guardian Dialog -->
<dialog bind:this={addDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="add-guard-title">
  <div class="dialog-header">
    <h1 id="add-guard-title" class="text-lg sm:text-xl font-bold">{t(locale, 'addGuardian')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(addDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={addGuardian}>
    <div class="dialog-body space-y-4">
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
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(addDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        <Plus size={16} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'addGuardian')}</span>
      </button>
    </div>
  </form>
</dialog>
