<script lang="ts">
  import { onMount } from 'svelte';
  import {
    Activity,
    HeartPulse,
    Laptop,
    Plus,
    Search,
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

  let subTab = $state<'devices' | 'signals'>('devices');
  let clients = $state<Client[]>([]);
  let events = $state<HbEvent[]>([]);
  let deviceQuery = $state('');
  let deviceFilter = $state<'all' | 'active' | 'inactive' | 'passive_automation' | 'active_human'>('all');
  let signalQuery = $state('');
  let signalKindFilter = $state('all');

  let newName = $state('');
  let newKind = $state<'active_human' | 'passive_automation'>('passive_automation');
  let issuedToken = $state('');
  type SnippetTab = 'ha' | 'curl' | 'ios' | 'linux' | 'windows' | 'macos' | 'android';
  const snippetTabs: ReadonlyArray<{ id: SnippetTab; label: string }> = [
    { id: 'ha', label: 'Home Assistant' },
    { id: 'curl', label: 'curl' },
    { id: 'ios', label: 'iOS Shortcuts' },
    { id: 'linux', label: 'Linux (systemd)' },
    { id: 'windows', label: 'Windows' },
    { id: 'macos', label: 'macOS' },
    { id: 'android', label: 'Android' },
  ];
  let snippetTab = $state<SnippetTab>('ha');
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

  let snippetLinux = $derived(`# 1. Store token safely (mode 600, hidden input so it never enters shell history)
install -d -m 700 ~/.config/lascito
read -rs -p 'Lascito token: ' TOKEN && echo
printf '%s\\n' "$TOKEN" > ~/.config/lascito/token
unset TOKEN
chmod 600 ~/.config/lascito/token

# 2. ~/.local/bin/lascito-ping.sh (chmod +x)
cat <<'EOF' > ~/.local/bin/lascito-ping.sh
#!/usr/bin/env bash
set -euo pipefail
TOKEN="$(cat "$HOME/.config/lascito/token")"
for i in 1 2 3 4 5; do
  printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | \\
    curl -fsS --max-time 10 -X POST --config - "${origin}/api/v1/heartbeat" && exit 0
  sleep 5
done
EOF
chmod +x ~/.local/bin/lascito-ping.sh

# 3. ~/.config/systemd/user/lascito-ping.service
cat <<'EOF' > ~/.config/systemd/user/lascito-ping.service
[Unit]
Description=Lascito device check-in
After=network-online.target

[Service]
Type=oneshot
ExecStart=%h/.local/bin/lascito-ping.sh

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload && systemctl --user enable --now lascito-ping.service

# Optional: GNOME screen-unlock listener with 12h cooldown (private state dir + flock)
# STATE_DIR="\${XDG_STATE_HOME:-\$HOME/.local/state}/lascito"
# install -d -m 700 "$STATE_DIR"
# gdbus monitor --session --dest org.gnome.ScreenSaver --object-path /org/gnome/ScreenSaver | while read -r line; do
#   [[ "$line" == *"ActiveChanged (false"* ]] || continue
#   flock -n "$STATE_DIR/ping.lock" bash -c '
#     TS="'"$STATE_DIR"'/ping.last"; NOW=$(date +%s); LAST=$(cat "$TS" 2>/dev/null || echo 0)
#     (( NOW - LAST >= 43200 )) && ~/.local/bin/lascito-ping.sh && echo "$NOW" > "$TS"
#   '
# done`);

  let snippetWindows = $derived(`# 1. Save token to a user-only file (PowerShell)
$dir = "$env:APPDATA\\Lascito"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$tokFile = "$dir\\token"
$sec = Read-Host -Prompt 'Lascito token' -AsSecureString
$tok = [System.Net.NetworkCredential]::new('', $sec).Password
Set-Content -NoNewline -Path $tokFile -Value $tok
Remove-Variable sec, tok
icacls $tokFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null

# 2. Ping script: $dir\\ping.ps1
$script = @'
$tok = (Get-Content "$env:APPDATA\\Lascito\\token" -Raw).Trim()
Invoke-RestMethod -Method Post -Uri "${origin}/api/v1/heartbeat" -Headers @{ Authorization = "Bearer $tok" } -TimeoutSec 10
'@
Set-Content -Path "$dir\\ping.ps1" -Value $script

# 3. Task Scheduler -> Create Task -> Triggers: At log on & On workstation unlock
#    Action: powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "%APPDATA%\\Lascito\\ping.ps1"`);

  let snippetMacos = $derived(`# 1. Store token safely (mode 600, hidden input so it never enters shell history)
mkdir -p ~/.config/lascito && chmod 700 ~/.config/lascito
read -rs TOKEN && echo
printf '%s\\n' "$TOKEN" > ~/.config/lascito/token
unset TOKEN
chmod 600 ~/.config/lascito/token

# 2. ~/Library/LaunchAgents/io.lascito.ping.plist
cat <<'EOF' > ~/Library/LaunchAgents/io.lascito.ping.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>io.lascito.ping</string>
  <key>ProgramArguments</key><array>
    <string>/bin/sh</string><string>-c</string>
    <string>printf 'header = "Authorization: Bearer %s"\n' "$(cat "$HOME/.config/lascito/token")" | /usr/bin/curl -fsS --max-time 10 -X POST --config - "${origin}/api/v1/heartbeat"</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>43200</integer>
</dict></plist>
EOF
launchctl load ~/Library/LaunchAgents/io.lascito.ping.plist`);

  let snippetAndroid = $derived(
    tf(locale, 'androidMacroSteps', {
      url: `${origin}/api/v1/heartbeat`,
      token: issuedToken,
    }),
  );

  let activeSnippet = $derived.by(() => {
    switch (snippetTab) {
      case 'ha':
        return snippetHa;
      case 'curl':
        return snippetCurl;
      case 'ios':
        return snippetIos;
      case 'linux':
        return snippetLinux;
      case 'windows':
        return snippetWindows;
      case 'macos':
        return snippetMacos;
      case 'android':
        return snippetAndroid;
    }
  });

  function selectSnippetTab(id: SnippetTab) {
    snippetTab = id;
    if (typeof document !== 'undefined') {
      document
        .getElementById(`hb-snip-tab-${id}`)
        ?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    }
  }

  function handleSnippetKeydown(e: KeyboardEvent, id: SnippetTab) {
    const idx = snippetTabs.findIndex((x) => x.id === id);
    if (idx < 0) return;
    let nextIdx = -1;
    if (e.key === 'ArrowRight') nextIdx = (idx + 1) % snippetTabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + snippetTabs.length) % snippetTabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = snippetTabs.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      const next = snippetTabs[nextIdx].id;
      selectSnippetTab(next);
      document.getElementById(`hb-snip-tab-${next}`)?.focus();
    }
  }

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

  let filteredClients = $derived.by(() => {
    const q = deviceQuery.trim().toLowerCase();
    return clients.filter((c) => {
      if (deviceFilter === 'active' && !c.enabled) return false;
      if (deviceFilter === 'inactive' && c.enabled) return false;
      if (deviceFilter === 'passive_automation' && c.kind !== 'passive_automation') return false;
      if (deviceFilter === 'active_human' && c.kind !== 'active_human') return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        (c.last_seen_ip?.toLowerCase().includes(q) ?? false) ||
        formatHeartbeatKind(c.kind, locale).toLowerCase().includes(q)
      );
    });
  });

  let filteredEvents = $derived.by(() => {
    const q = signalQuery.trim().toLowerCase();
    return events.filter((ev) => {
      if (signalKindFilter !== 'all' && ev.kind !== signalKindFilter) return false;
      if (!q) return true;
      return (
        ev.source.toLowerCase().includes(q) ||
        formatHeartbeatAction(ev.applied_action, locale).toLowerCase().includes(q) ||
        formatHeartbeatKind(ev.kind, locale).toLowerCase().includes(q)
      );
    });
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

  <!-- Full-width panel with internal sub-tabs: Devices | Signals -->
  <section class="settings-panel">
    <div role="tablist" aria-label={t(locale, 'heartbeatsTitle')} class="subtabs">
      <button
        type="button"
        role="tab"
        class="subtab-btn"
        aria-selected={subTab === 'devices'}
        onclick={() => (subTab = 'devices')}
      >
        <Laptop size={15} strokeWidth={1.8} aria-hidden="true" />
        <span>{t(locale, 'subTabDevices')}</span>
        <span class="text-xs tabular-nums" style="color: var(--ink-muted)">({clients.length})</span>
      </button>
      <button
        type="button"
        role="tab"
        class="subtab-btn"
        aria-selected={subTab === 'signals'}
        onclick={() => (subTab = 'signals')}
      >
        <Activity size={15} strokeWidth={1.8} aria-hidden="true" />
        <span>{t(locale, 'subTabSignals')}</span>
        <span class="text-xs tabular-nums" style="color: var(--ink-muted)">({events.length})</span>
      </button>
    </div>

    {#if subTab === 'devices'}
      {#if clients.length > 0}
        <div class="settings-row">
          <div class="filter-bar">
            <div class="search-input-wrap">
              <Search size={15} strokeWidth={1.85} class="search-icon" aria-hidden="true" />
              <input
                type="search"
                placeholder={t(locale, 'searchPlaceholder')}
                aria-label={t(locale, 'searchPlaceholder')}
                bind:value={deviceQuery}
              />
            </div>
            <select aria-label={t(locale, 'deviceMode')} bind:value={deviceFilter}>
              <option value="all">{t(locale, 'filterAll')}</option>
              <option value="active">{t(locale, 'active')}</option>
              <option value="inactive">{t(locale, 'inactive')}</option>
              <option value="passive_automation">{t(locale, 'hbPassive')}</option>
              <option value="active_human">{t(locale, 'hbActive')}</option>
            </select>
          </div>
        </div>
      {/if}

      {#if clients.length === 0}
        <div class="empty-state py-14 px-6">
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
      {:else if filteredClients.length === 0}
        <div class="settings-row">
          <p class="text-sm py-6 text-center" style="color: var(--ink-muted)">{t(locale, 'noFilterMatches')}</p>
        </div>
      {:else}
        <div class="settings-row pt-0">
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <div tabindex="0" role="region" aria-label={t(locale, 'subTabDevices')} class="table-wrapper">
            <table class="responsive-table">
              <thead>
                <tr>
                  <th>{t(locale, 'deviceName')}</th>
                  <th>{t(locale, 'deviceMode')}</th>
                  <th>{t(locale, 'devicesLastSignalStat')}</th>
                  <th>{t(locale, 'switchStatus')}</th>
                  <th class="text-right">{t(locale, 'colActions')}</th>
                </tr>
              </thead>
              <tbody>
                {#each filteredClients as c (c.id)}
                  <tr>
                    <td data-label={t(locale, 'deviceName')}>
                      <div class="flex items-center gap-3 min-w-0">
                        <span
                          class="inline-flex h-9 w-9 items-center justify-center rounded-xl shrink-0"
                          style="background-color: var(--card-muted); color: var(--accent)"
                          aria-hidden="true"
                        >
                          {#if c.kind === 'active_human'}
                            <Smartphone size={17} strokeWidth={1.8} />
                          {:else}
                            <Laptop size={17} strokeWidth={1.8} />
                          {/if}
                        </span>
                        <span class="font-semibold text-sm truncate">{c.name}</span>
                      </div>
                    </td>
                    <td data-label={t(locale, 'deviceMode')} class="text-xs" style="color: var(--ink-muted)">
                      {formatHeartbeatKind(c.kind, locale)}
                    </td>
                    <td data-label={t(locale, 'devicesLastSignalStat')} class="text-xs tabular-nums" style="color: var(--ink-muted)">
                      {c.last_seen_at ? formatTimestamp(c.last_seen_at, locale) : t(locale, 'never')}{c.last_seen_ip ? ` · ${c.last_seen_ip}` : ''}
                    </td>
                    <td data-label={t(locale, 'switchStatus')}>
                      <ToggleSwitch
                        checked={c.enabled}
                        ariaLabel={`${t(locale, 'active')}: ${c.name}`}
                        onchange={(next) => void toggle(c, next)}
                      />
                    </td>
                    <td data-label={t(locale, 'colActions')} class="text-right">
                      <button
                        type="button"
                        class="btn btn-ghost btn-icon"
                        style="color: var(--danger)"
                        aria-label={t(locale, 'delete')}
                        title={t(locale, 'delete')}
                        onclick={() => del(c)}
                      >
                        <Trash2 size={15} strokeWidth={1.85} aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        </div>
      {/if}
    {:else}
      {#if events.length > 0}
        <div class="settings-row">
          <div class="filter-bar">
            <div class="search-input-wrap">
              <Search size={15} strokeWidth={1.85} class="search-icon" aria-hidden="true" />
              <input
                type="search"
                placeholder={t(locale, 'searchPlaceholder')}
                aria-label={t(locale, 'searchPlaceholder')}
                bind:value={signalQuery}
              />
            </div>
            <select aria-label={t(locale, 'deviceMode')} bind:value={signalKindFilter}>
              <option value="all">{t(locale, 'filterAll')}</option>
              <option value="passive_automation">{t(locale, 'hbPassive')}</option>
              <option value="active_human">{t(locale, 'hbActive')}</option>
            </select>
          </div>
        </div>
      {/if}

      {#if events.length === 0}
        <div class="settings-row">
          <p class="text-sm py-8 text-center" style="color: var(--ink-muted)">{t(locale, 'noActivity')}</p>
        </div>
      {:else if filteredEvents.length === 0}
        <div class="settings-row">
          <p class="text-sm py-6 text-center" style="color: var(--ink-muted)">{t(locale, 'noFilterMatches')}</p>
        </div>
      {:else}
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
                {#each filteredEvents as ev (ev.id)}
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
      {/if}
    {/if}
  </section>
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
            <span class="min-w-0 space-y-1 text-left">
              <span class="block text-sm font-semibold">{t(locale, 'hbPassive')}</span>
              <span class="block text-xs leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'hbPassiveDesc')}</span>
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
            <span class="min-w-0 space-y-1 text-left">
              <span class="block text-sm font-semibold">{t(locale, 'hbActive')}</span>
              <span class="block text-xs leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'hbActiveDesc')}</span>
            </span>
          </button>
        </div>

        {#if newKind === 'active_human'}
          <p
            class="text-xs leading-relaxed rounded-xl px-3.5 py-2.5"
            style="background-color: var(--warn-soft); color: var(--warn); border: 1px solid color-mix(in oklab, var(--warn) 22%, transparent)"
          >
            {t(locale, 'hbActiveSecurityNote')}
          </p>
        {/if}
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

      <div class="space-y-3 min-w-0">
        <div class="flex items-center justify-between gap-2 min-w-0">
          <div
            role="tablist"
            aria-label="Setup examples"
            class="subtabs flex-1 min-w-0 overflow-x-auto flex-nowrap border-b"
            style="border-color: var(--border); scrollbar-width: none;"
          >
            {#each snippetTabs as tab}
              <button
                type="button"
                role="tab"
                id="hb-snip-tab-{tab.id}"
                class="subtab-btn whitespace-nowrap shrink-0"
                aria-selected={snippetTab === tab.id}
                tabindex={snippetTab === tab.id ? 0 : -1}
                onclick={() => selectSnippetTab(tab.id)}
                onkeydown={(e) => handleSnippetKeydown(e, tab.id)}
              >
                {tab.label}
              </button>
            {/each}
          </div>
          <div class="shrink-0">
            <CopyButton text={activeSnippet} {locale} />
          </div>
        </div>
        <div role="tabpanel" aria-labelledby="hb-snip-tab-{snippetTab}" tabindex="0">
          <pre class="code-block max-h-[22rem] overflow-auto">{activeSnippet}</pre>
        </div>
      </div>
    </div>
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-primary w-full sm:w-auto" onclick={() => closeDialog(tokenDialog)}>{t(locale, 'close')}</button>
  </div>
</dialog>
