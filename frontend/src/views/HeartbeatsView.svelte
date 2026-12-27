<script lang="ts">
  import { onMount } from 'svelte';
  import {
    HeartPulse,
    Laptop,
    Plus,
    Smartphone,
    Trash2,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, type Locale } from '../lib/i18n';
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

  async function addClient(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const res = await apiFetch<{ token: string }>('/heartbeats', {
        method: 'POST',
        body: JSON.stringify({ name: newName, kind: newKind }),
      });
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

  async function toggle(c: Client) {
    try {
      await apiFetch(`/heartbeats/${c.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !c.enabled }),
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
    locale === 'it'
      ? `1. Crea una nuova azione "Ottieni contenuto da URL"
2. URL: ${origin}/api/v1/heartbeat
3. Metodo: POST
4. Intestazione: Authorization = Bearer ${issuedToken}`
      : `1. Add action "Get Contents of URL"
2. URL: ${origin}/api/v1/heartbeat
3. Method: POST
4. Header: Authorization = Bearer ${issuedToken}`,
  );

  let activeSnippet = $derived(snippetTab === 'ha' ? snippetHa : snippetTab === 'curl' ? snippetCurl : snippetIos);
</script>

<div class="space-y-6">
  <div class="page-header">
    <div class="space-y-1">
      <h1 class="page-title">{t(locale, 'heartbeatsTitle')}</h1>
      <p class="text-sm max-w-2xl" style="color: var(--ink-muted)">{t(locale, 'heartbeatsSubtitle')}</p>
    </div>
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  <div class="grid gap-6 {events.length > 0 ? 'xl:grid-cols-[minmax(0,1.25fr)_minmax(0,1fr)] items-start' : ''}">
    <div class="space-y-5 min-w-0">
      <form class="card grid gap-4 md:grid-cols-[1fr_1fr_auto] items-end" onsubmit={addClient}>
        <div>
          <label for="hb-name" class="field-label">{t(locale, 'deviceName')}</label>
          <input id="hb-name" type="text" required placeholder={t(locale, 'devicePlaceholder')} bind:value={newName} />
        </div>
        <div>
          <label for="hb-kind" class="field-label">{t(locale, 'deviceMode')}</label>
          <select id="hb-kind" bind:value={newKind}>
            <option value="passive_automation">{t(locale, 'hbPassive')}</option>
            <option value="active_human">{t(locale, 'hbActive')}</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary w-full md:w-auto" disabled={busy}>
          <Plus size={17} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'addDevice')}</span>
        </button>
      </form>

      <div class="space-y-3">
        {#if clients.length === 0}
          <div class="card empty-state">
            <div
              class="inline-flex h-14 w-14 items-center justify-center rounded-2xl mb-1"
              style="background-color: var(--accent-soft); color: var(--accent)"
              aria-hidden="true"
            >
              <HeartPulse size={26} strokeWidth={1.7} />
            </div>
            <h2 class="text-lg font-bold">{t(locale, 'noDevicesTitle')}</h2>
            <p class="text-sm max-w-sm" style="color: var(--ink-muted)">{t(locale, 'noDevicesDesc')}</p>
          </div>
        {:else}
          {#each clients as c}
            <div class="card p-4 sm:p-5 flex flex-wrap items-center justify-between gap-4">
              <div class="flex items-center gap-3.5 min-w-0">
                <span
                  class="inline-flex h-11 w-11 items-center justify-center rounded-2xl shrink-0"
                  style="background-color: var(--card-muted); color: var(--accent)"
                  aria-hidden="true"
                >
                  {#if c.kind === 'active_human'}
                    <Smartphone size={20} strokeWidth={1.8} />
                  {:else}
                    <Laptop size={20} strokeWidth={1.8} />
                  {/if}
                </span>
                <div class="space-y-1 min-w-0">
                  <div class="flex flex-wrap items-center gap-2">
                    <h2 class="font-bold text-base truncate">{c.name}</h2>
                    <span class="pill {c.enabled ? 'pill-safe' : 'pill-neutral'}">
                      {c.enabled ? t(locale, 'active') : t(locale, 'inactive')}
                    </span>
                    <span class="pill pill-accent">{formatHeartbeatKind(c.kind, locale)}</span>
                  </div>
                  <p class="text-xs" style="color: var(--ink-muted)">
                    {c.last_seen_at ? formatTimestamp(c.last_seen_at, locale) : t(locale, 'never')}{c.last_seen_ip ? ` · ${c.last_seen_ip}` : ''}
                  </p>
                </div>
              </div>

              <div class="flex items-center gap-2 shrink-0 w-full sm:w-auto justify-end">
                <button type="button" class="btn btn-secondary btn-sm flex-1 sm:flex-none" onclick={() => toggle(c)}>
                  {c.enabled ? t(locale, 'disable') : t(locale, 'enable')}
                </button>
                <button
                  type="button"
                  class="btn btn-danger-soft btn-icon"
                  aria-label={t(locale, 'delete')}
                  title={t(locale, 'delete')}
                  onclick={() => del(c)}
                >
                  <Trash2 size={15} strokeWidth={1.9} aria-hidden="true" />
                </button>
              </div>
            </div>
          {/each}
        {/if}
      </div>
    </div>

    {#if events.length > 0}
      <section class="card space-y-3 min-w-0">
        <h2 class="text-lg font-bold">{t(locale, 'recentSignals')}</h2>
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
                  <td data-label={t(locale, 'deviceMode')}>
                    <span class="pill pill-neutral">{formatHeartbeatKind(ev.kind, locale)}</span>
                  </td>
                  <td data-label={t(locale, 'colEvent')} class="text-xs">{formatHeartbeatAction(ev.applied_action, locale)}</td>
                  <td data-label={t(locale, 'colDate')} class="text-xs tabular-nums whitespace-nowrap" style="color: var(--ink-muted)">
                    {formatTimestamp(ev.created_at, locale)}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      </section>
    {/if}
  </div>
</div>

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
