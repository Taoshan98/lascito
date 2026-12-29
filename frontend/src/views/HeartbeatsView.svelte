<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    HeartPulse,
    Laptop,
    Plus,
    Smartphone,
    Trash2,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import ToggleSwitch from '../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, tf, type Locale } from '../lib/i18n';
  import { formatHeartbeatAction, formatHeartbeatKind } from '../lib/labels';

  let { locale }: { locale: Locale } = $props();

  interface Client {
    id: string;
    name: string;
    kind: 'active_human' | 'passive_automation';
    enabled: boolean;
    last_seen_at: number | null;
    last_seen_ip: string | null;
  }
  interface HbEvent {
    id: number;
    source: string;
    kind: string;
    applied_action: string;
    created_at: number;
  }

  let clients = $state<Client[]>([]);
  let events = $state<HbEvent[]>([]);
  let newName = $state('');
  let newKind = $state<'active_human' | 'passive_automation'>('passive_automation');
  let issuedToken = $state('');
  let snippetTab = $state<'ha' | 'curl' | 'ios'>('ha');
  let addDialog: HTMLDialogElement | undefined = $state();
  let tokenDialog: HTMLDialogElement | undefined = $state();
  let error = $state('');
  let busy = $state(false);

  async function load() {
    try {
      const res = await apiFetch<{ clients: Client[]; events: HbEvent[] }>('/heartbeats');
      clients = res.clients;
      events = res.events;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(load);

  function openAddDialog() {
    newName = '';
    newKind = 'passive_automation';
    addDialog?.showModal();
  }

  async function addClient(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const res = await apiFetch<{ token: string }>('/heartbeats', {
        method: 'POST',
        body: JSON.stringify({ name: newName, kind: newKind }),
      });
      await closeDialog(addDialog);
      newName = '';
      issuedToken = res.token;
      snippetTab = 'ha';
      tokenDialog?.showModal();
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function toggle(c: Client, enabled: boolean) {
    try {
      await apiFetch(`/heartbeats/${c.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      });
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function del(c: Client) {
    try {
      await apiFetch(`/heartbeats/${c.id}`, { method: 'DELETE' });
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://lascito.example.com';

  let snippetHa = $derived(`rest_command:
  lascito_checkin:
    url: "${origin}/api/v1/heartbeat"
    method: POST
    headers:
      Authorization: "Bearer ${issuedToken}"`);

  let snippetCurl = $derived(`curl -X POST ${origin}/api/v1/heartbeat \\
  -H "Authorization: Bearer ${issuedToken}"`);

  let snippetIos = $derived(
    tf(locale, 'iosShortcutSteps', {
      url: `${origin}/api/v1/heartbeat`,
      token: issuedToken,
    }),
  );

  let activeSnippet = $derived(snippetTab === 'ha' ? snippetHa : snippetTab === 'curl' ? snippetCurl : snippetIos);

  let activeCount = $derived(clients.filter((c) => c.enabled).length);
  let lastSignalTs = $derived.by(() => {
    let latest: number | null = null;
    for (const c of clients) {
      if (c.last_seen_at && (!latest || c.last_seen_at > latest)) latest = c.last_seen_at;
    }
    for (const ev of events) {
      if (!latest || ev.created_at > latest) latest = ev.created_at;
    }
    return latest;
  });
</script>

<div class="space-y-6">
  <div class="page-header">
    <div class="space-y-1">
      <h1 class="page-title">{t(locale, 'heartbeatsTitle')}</h1>
      <p class="text-sm max-w-2xl" style="color: var(--ink-muted)">{t(locale, 'heartbeatsSubtitle')}</p>
    </div>
    <button type="button" class="btn btn-primary w-full sm:w-auto shrink-0" onclick={openAddDialog}>
      <Plus size={17} strokeWidth={2} aria-hidden="true" />
      <span>{t(locale, 'addDevice')}</span>
    </button>
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  <!-- Compact 3-column summary strip -->
  <section class="grid grid-cols-1 sm:grid-cols-3 gap-4">
    <div class="card p-5 space-y-1.5">
      <div class="flex items-center justify-between text-xs font-medium" style="color: var(--ink-muted)">
        <span>{t(locale, 'devicesConfiguredStat')}</span>
        <Laptop size={15} strokeWidth={1.8} aria-hidden="true" />
      </div>
      <p class="text-2xl font-semibold tabular-nums">{clients.length}</p>
    </div>
    <div class="card p-5 space-y-1.5">
      <div class="flex items-center justify-between text-xs font-medium" style="color: var(--ink-muted)">
        <span>{t(locale, 'devicesActiveStat')}</span>
        <span class="status-dot {activeCount > 0 ? 'status-dot-safe' : 'status-dot-neutral'}" aria-hidden="true"></span>
      </div>
      <p class="text-2xl font-semibold tabular-nums">{activeCount}</p>
    </div>
    <div class="card p-5 space-y-1.5">
      <div class="flex items-center justify-between text-xs font-medium" style="color: var(--ink-muted)">
        <span>{t(locale, 'devicesLastSignalStat')}</span>
        <Activity size={15} strokeWidth={1.8} aria-hidden="true" />
      </div>
      <p class="text-base font-semibold tabular-nums truncate">
        {lastSignalTs ? formatTimestamp(lastSignalTs, locale) : t(locale, 'never')}
      </p>
    </div>
  </section>

  <!-- Devices Grid -->
  {#if clients.length === 0}
    <div class="card empty-state py-14">
      <div
        class="inline-flex h-12 w-12 items-center justify-center rounded-2xl"
        style="background-color: var(--accent-soft); color: var(--accent)"
        aria-hidden="true"
      >
        <HeartPulse size={24} strokeWidth={1.7} />
      </div>
      <h2 class="text-base font-semibold">{t(locale, 'noDevicesTitle')}</h2>
      <p class="text-sm max-w-sm" style="color: var(--ink-muted)">{t(locale, 'noDevicesDesc')}</p>
      <button type="button" class="btn btn-secondary btn-sm mt-1" onclick={openAddDialog}>
        <Plus size={15} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'addDevice')}</span>
      </button>
    </div>
  {:else}
    <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
      {#each clients as c (c.id)}
        <article class="card p-5 flex flex-col justify-between gap-4">
          <div class="flex items-start justify-between gap-3">
            <div class="flex items-start gap-3 min-w-0">
              <span
                class="inline-flex h-10 w-10 items-center justify-center rounded-xl shrink-0"
                style="background-color: var(--card-muted); color: var(--accent)"
                aria-hidden="true"
              >
                {#if c.kind === 'active_human'}
                  <Smartphone size={19} strokeWidth={1.8} />
                {:else}
                  <Laptop size={19} strokeWidth={1.8} />
                {/if}
              </span>
              <div class="min-w-0 space-y-0.5">
                <h2 class="font-semibold text-base truncate">{c.name}</h2>
                <p class="text-xs" style="color: var(--ink-muted)">
                  {formatHeartbeatKind(c.kind, locale)}
                </p>
              </div>
            </div>

            <div class="shrink-0">
              <ToggleSwitch
                checked={c.enabled}
                ariaLabel={`${t(locale, 'active')}: ${c.name}`}
                onchange={(next) => void toggle(c, next)}
              />
            </div>
          </div>

          <div
            class="pt-3 border-t flex items-center justify-between gap-2 text-xs"
            style="border-color: var(--border)"
          >
            <div class="min-w-0 space-y-0.5">
              <span class="inline-flex items-center gap-1.5" style="color: {c.enabled ? 'var(--safe)' : 'var(--ink-muted)'}">
                <span class="status-dot {c.enabled ? 'status-dot-safe' : 'status-dot-neutral'}" aria-hidden="true"></span>
                <span>{c.enabled ? t(locale, 'active') : t(locale, 'inactive')}</span>
              </span>
              <p class="tabular-nums truncate" style="color: var(--ink-muted)">
                {c.last_seen_at ? formatTimestamp(c.last_seen_at, locale) : t(locale, 'never')}{c.last_seen_ip ? ` · ${c.last_seen_ip}` : ''}
              </p>
            </div>

            <button
              type="button"
              class="btn btn-ghost btn-icon shrink-0"
              style="color: var(--danger)"
              aria-label={t(locale, 'delete')}
              title={t(locale, 'delete')}
              onclick={() => del(c)}
            >
              <Trash2 size={15} strokeWidth={1.85} aria-hidden="true" />
            </button>
          </div>
        </article>
      {/each}
    </div>
  {/if}

  <!-- Recent Signals -->
  {#if events.length > 0}
    <section class="settings-panel">
      <div class="settings-row">
        <h2 class="text-base font-semibold">{t(locale, 'recentSignals')}</h2>
      </div>
      <div class="settings-row pt-0">
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <div tabindex="0" role="region" aria-label={t(locale, 'recentSignals')} class="table-wrapper">
          <table class="responsive-table">
            <thead>
              <tr>
                <th>{t(locale, 'deviceName')}</th>
                <th>{t(locale, 'deviceMode')}</th>
                <th>{t(locale, 'colEvent')}</th>
                <th>{t(locale, 'colDate')}</th>
              </tr>
            </thead>
            <tbody>
              {#each events as ev}
                <tr>
                  <td data-label={t(locale, 'deviceName')} class="font-medium">{ev.source}</td>
                  <td data-label={t(locale, 'deviceMode')} class="text-xs" style="color: var(--ink-muted)">
                    {formatHeartbeatKind(ev.kind, locale)}
                  </td>
                  <td data-label={t(locale, 'colEvent')} class="text-sm">{formatHeartbeatAction(ev.applied_action, locale)}</td>
                  <td data-label={t(locale, 'colDate')} class="text-xs tabular-nums whitespace-nowrap" style="color: var(--ink-muted)">
                    {formatTimestamp(ev.created_at, locale)}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  {/if}
</div>

<!-- Add Device Dialog -->
<dialog bind:this={addDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="add-hb-title">
  <div class="dialog-header">
    <h1 id="add-hb-title" class="text-lg sm:text-xl font-bold">{t(locale, 'addDeviceModalTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(addDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={addClient}>
    <div class="dialog-body space-y-5">
      <div>
        <label for="hb-name" class="field-label">{t(locale, 'deviceName')}</label>
        <input id="hb-name" type="text" required placeholder={t(locale, 'devicePlaceholder')} bind:value={newName} />
      </div>

      <fieldset class="space-y-2.5 border-0 p-0 m-0">
        <legend class="field-label mb-1">{t(locale, 'deviceMode')}</legend>
        <div class="grid gap-2.5 sm:grid-cols-2" role="radiogroup" aria-label={t(locale, 'deviceMode')}>
          <button
            type="button"
            role="radio"
            aria-checked={newKind === 'passive_automation'}
            class="choice-card"
            onclick={() => (newKind = 'passive_automation')}
          >
            <Laptop size={18} strokeWidth={1.8} class="mt-0.5 shrink-0" style="color: var(--accent)" aria-hidden="true" />
            <span class="min-w-0 space-y-0.5">
              <span class="block text-sm font-semibold">{t(locale, 'hbPassive')}</span>
            </span>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={newKind === 'active_human'}
            class="choice-card"
            onclick={() => (newKind = 'active_human')}
          >
            <Smartphone size={18} strokeWidth={1.8} class="mt-0.5 shrink-0" style="color: var(--accent)" aria-hidden="true" />
            <span class="min-w-0 space-y-0.5">
              <span class="block text-sm font-semibold">{t(locale, 'hbActive')}</span>
            </span>
          </button>
        </div>
      </fieldset>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(addDialog)}>
        {t(locale, 'cancel')}
      </button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        <Plus size={16} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'addDevice')}</span>
      </button>
    </div>
  </form>
</dialog>

<!-- Token Created Dialog -->
<dialog bind:this={tokenDialog} {@attach modalDialog({ lightDismiss: false })} class="dialog-wide" aria-labelledby="hb-tok-title">
  <div class="dialog-header">
    <h1 id="hb-tok-title" class="text-lg sm:text-xl font-bold">{t(locale, 'tokenCreatedTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(tokenDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body">
    <div class="grid gap-5 lg:grid-cols-[minmax(0,0.85fr)_minmax(0,1.25fr)] items-start">
      <div class="space-y-4">
        <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'tokenCreatedDesc')}</p>

        <div class="card-muted space-y-2">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'tokenLabel')}</span>
            <CopyButton text={issuedToken} {locale} />
          </div>
          <div class="font-mono text-xs break-all select-all">{issuedToken}</div>
        </div>
      </div>

      <div class="space-y-2.5 min-w-0">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="seg-toggle" role="group" aria-label="Setup examples">
            <button type="button" class="seg-btn" aria-pressed={snippetTab === 'ha'} onclick={() => (snippetTab = 'ha')}>
              Home Assistant
            </button>
            <button type="button" class="seg-btn" aria-pressed={snippetTab === 'curl'} onclick={() => (snippetTab = 'curl')}>
              curl
            </button>
            <button type="button" class="seg-btn" aria-pressed={snippetTab === 'ios'} onclick={() => (snippetTab = 'ios')}>
              iOS Shortcuts
            </button>
          </div>
          <CopyButton text={activeSnippet} {locale} />
        </div>
        <pre class="code-block">{activeSnippet}</pre>
      </div>
    </div>
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-primary w-full sm:w-auto" onclick={() => closeDialog(tokenDialog)}>{t(locale, 'close')}</button>
  </div>
</dialog>
