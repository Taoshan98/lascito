<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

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
  let tokenDialog: HTMLDialogElement | undefined = $state();
  let error = $state('');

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
    try {
      const res = await apiFetch<{ token: string }>('/heartbeats', {
        method: 'POST',
        body: JSON.stringify({ name: newName, kind: newKind }),
      });
      newName = '';
      issuedToken = res.token;
      tokenDialog?.showModal();
      await load();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  async function toggle(c: Client) {
    await apiFetch(`/heartbeats/${c.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: !c.enabled }),
    });
    await load();
  }

  async function del(c: Client) {
    await apiFetch(`/heartbeats/${c.id}`, { method: 'DELETE' });
    await load();
  }

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://lascito.example.com';
</script>

<div class="space-y-6">
  <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'heartbeatsTitle')}</h1>

  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}

  <form class="card grid gap-4 md:grid-cols-3 items-end" onsubmit={addClient}>
    <div>
      <label for="hb-name" class="block font-medium mb-1">{locale === 'it' ? 'Nome dispositivo / automazione' : 'Device / automation name'}</label>
      <input id="hb-name" type="text" required placeholder="es. Home Assistant / iPhone" bind:value={newName} />
    </div>
    <div>
      <label for="hb-kind" class="block font-medium mb-1">{locale === 'it' ? 'Tipo' : 'Kind'}</label>
      <select id="hb-kind" bind:value={newKind}>
        <option value="passive_automation">{t(locale, 'hbPassive')}</option>
        <option value="active_human">{t(locale, 'hbActive')}</option>
      </select>
    </div>
    <button type="submit" class="btn btn-primary">{t(locale, 'addClient')}</button>
  </form>

  <div class="space-y-3">
    {#each clients as c}
      <div class="card flex flex-wrap items-center justify-between gap-3">
        <div>
          <div class="font-bold">{c.name}</div>
          <div class="text-xs" style="color: var(--ink-muted)">
            {c.kind === 'active_human' ? t(locale, 'hbActive') : t(locale, 'hbPassive')} ·
            {formatTimestamp(c.last_seen_at, locale)} {c.last_seen_ip ? `(${c.last_seen_ip})` : ''}
          </div>
        </div>
        <div class="flex gap-2">
          <button type="button" class="btn btn-secondary" onclick={() => toggle(c)}>
            {c.enabled ? t(locale, 'revoke') : t(locale, 'enable')}
          </button>
          <button type="button" class="btn btn-danger" onclick={() => del(c)}>{t(locale, 'delete')}</button>
        </div>
      </div>
    {/each}
  </div>

  {#if events.length > 0}
    <div class="card space-y-2">
      <h2 class="font-semibold">{locale === 'it' ? 'Ultimi segnali ricevuti' : 'Recent heartbeats'}</h2>
      <div class="overflow-x-auto">
        <table class="w-full text-sm text-left">
          <thead>
            <tr style="color: var(--ink-muted)">
              <th class="py-1 pr-3">Client</th>
              <th class="py-1 pr-3">{locale === 'it' ? 'Tipo' : 'Kind'}</th>
              <th class="py-1 pr-3">{locale === 'it' ? 'Azione' : 'Action'}</th>
              <th class="py-1">UTC</th>
            </tr>
          </thead>
          <tbody>
            {#each events as ev}
              <tr class="border-t" style="border-color: var(--border)">
                <td class="py-1.5 pr-3">{ev.source}</td>
                <td class="py-1.5 pr-3 text-xs">{ev.kind}</td>
                <td class="py-1.5 pr-3 font-mono text-xs">{ev.applied_action}</td>
                <td class="py-1.5 text-xs">{formatTimestamp(ev.created_at, locale)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  {/if}
</div>

<dialog bind:this={tokenDialog} aria-labelledby="hb-tok-title">
  <h1 id="hb-tok-title" class="text-xl font-bold mb-2">
    {locale === 'it' ? 'Token Bearer creato (salvalo subito)' : 'Bearer token created (copy it now)'}
  </h1>
  <p class="text-sm mb-3" style="color: var(--ink-muted)">
    {locale === 'it' ? 'Nel database salviamo solo l’hash SHA-256.' : 'Only the SHA-256 hash is stored in SQLite.'}
  </p>
  <div class="space-y-3 text-xs font-mono">
    <div class="p-3 rounded-lg break-all" style="background: var(--card-muted)">{issuedToken}</div>
    <p class="font-sans font-semibold text-sm">curl:</p>
    <pre class="p-3 rounded-lg overflow-x-auto" style="background: var(--card-muted)">curl -X POST {origin}/api/v1/heartbeat \
  -H "Authorization: Bearer {issuedToken}"</pre>
    <p class="font-sans font-semibold text-sm">Home Assistant (`configuration.yaml`):</p>
    <pre class="p-3 rounded-lg overflow-x-auto" style="background: var(--card-muted)">rest_command:
  lascito_heartbeat:
    url: "{origin}/api/v1/heartbeat"
    method: POST
    headers:
      Authorization: "Bearer {issuedToken}"</pre>
  </div>
  <div class="flex justify-end mt-4">
    <button type="button" class="btn btn-primary" onclick={() => tokenDialog?.close()}>{t(locale, 'close')}</button>
  </div>
</dialog>
