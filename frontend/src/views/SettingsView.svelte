<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, formatTimestamp } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

  let { locale }: { locale: Locale } = $props();

  let switchCfg = $state({
    check_in_interval_days: 30,
    reminder_count: 3,
    reminder_interval_days: 7,
    grace_days: 7,
    guardian_wait_days: 7,
    guardian_pause_days: 30,
    guardian_max_pauses: 3,
    max_passive_ext_days: 60,
  });
  let smtp = $state({
    enabled: false,
    host: '',
    port: 587,
    username: '',
    password: '',
    has_password: false,
    from_email: '',
    from_name: 'Lascito',
    tls_mode: 'starttls',
  });
  let tg = $state({ enabled: false, bot_token: '', has_bot_token: false, owner_chat_id: '' });
  let guardians = $state<{ id: string; name: string; email: string; locale: Locale; enabled: boolean }[]>([]);
  let healthLog = $state<{ id: number; ok: boolean; latency_ms: number | null; error_message: string | null; checked_at: number }[]>([]);
  let audit = $state<{ id: number; category: string; action: string; actor: string; created_at: number }[]>([]);

  let gName = $state('');
  let gEmail = $state('');
  let gLocale = $state<Locale>('it');

  let totpData = $state<{ secret_base32: string; qr_png_base64: string; recovery_codes: string[] } | null>(null);
  let totpConfirmCode = $state('');
  let totpDialog: HTMLDialogElement | undefined = $state();

  let feedback = $state('');
  let error = $state('');

  async function loadAll() {
    try {
      const [sw, s, tr, g, hl, au] = await Promise.all([
        apiFetch<{ config: typeof switchCfg }>('/switch'),
        apiFetch<Omit<typeof smtp, 'password'>>('/notifications/smtp'),
        apiFetch<Omit<typeof tg, 'bot_token'>>('/notifications/telegram'),
        apiFetch<{ guardians: typeof guardians }>('/guardians'),
        apiFetch<{ entries: typeof healthLog }>('/notifications/smtp/health-log'),
        apiFetch<{ entries: typeof audit }>('/audit?limit=40'),
      ]);
      switchCfg = sw.config;
      smtp = { ...s, password: '' };
      tg = { ...tr, bot_token: '' };
      guardians = g.guardians;
      healthLog = hl.entries;
      audit = au.entries;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(loadAll);

  async function saveSwitch(e: SubmitEvent) {
    e.preventDefault();
    feedback = ''; error = '';
    try {
      await apiFetch('/switch/config', { method: 'PUT', body: JSON.stringify(switchCfg) });
      feedback = locale === 'it' ? 'Tempistiche salvate.' : 'Timing configuration saved.';
    } catch (err) { error = String(err); }
  }

  async function saveSmtp(e: SubmitEvent) {
    e.preventDefault();
    feedback = ''; error = '';
    try {
      await apiFetch('/notifications/smtp', {
        method: 'PUT',
        body: JSON.stringify({
          ...smtp,
          port: Number(smtp.port),
          password: smtp.password === '' ? undefined : smtp.password,
        }),
      });
      smtp.password = '';
      feedback = locale === 'it' ? 'SMTP salvato.' : 'SMTP saved.';
      await loadAll();
    } catch (err) { error = String(err); }
  }

  async function testSmtp() {
    feedback = ''; error = '';
    try {
      const r = await apiFetch<{ sent_to: string }>('/notifications/smtp/test', { method: 'POST' });
      feedback = `SMTP OK → ${r.sent_to}`;
    } catch (err) { error = err instanceof Error ? err.message : String(err); }
  }

  async function runHealth() {
    feedback = ''; error = '';
    try {
      const r = await apiFetch<{ ok: boolean; error_message: string | null }>('/notifications/smtp/health-check', { method: 'POST' });
      feedback = r.ok ? 'Health check OK' : `Health check failed: ${r.error_message}`;
      await loadAll();
    } catch (err) { error = String(err); }
  }

  async function saveTg(e: SubmitEvent) {
    e.preventDefault();
    feedback = ''; error = '';
    try {
      await apiFetch('/notifications/telegram', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: tg.enabled,
          bot_token: tg.bot_token === '' ? undefined : tg.bot_token,
          owner_chat_id: tg.owner_chat_id,
        }),
      });
      tg.bot_token = '';
      feedback = locale === 'it' ? 'Telegram salvato.' : 'Telegram saved.';
      await loadAll();
    } catch (err) { error = String(err); }
  }

  async function testTg() {
    feedback = ''; error = '';
    try {
      await apiFetch('/notifications/telegram/test', { method: 'POST' });
      feedback = 'Telegram OK';
    } catch (err) { error = err instanceof Error ? err.message : String(err); }
  }

  async function addGuardian(e: SubmitEvent) {
    e.preventDefault();
    await apiFetch('/guardians', {
      method: 'POST',
      body: JSON.stringify({ name: gName, email: gEmail, locale: gLocale, enabled: true }),
    });
    gName = ''; gEmail = '';
    await loadAll();
  }

  async function delGuardian(id: string) {
    await apiFetch(`/guardians/${id}`, { method: 'DELETE' });
    await loadAll();
  }

  async function beginTotp() {
    totpData = await apiFetch('/auth/totp/begin', { method: 'POST' });
    totpDialog?.showModal();
  }

  async function confirmTotp(e: SubmitEvent) {
    e.preventDefault();
    try {
      await apiFetch('/auth/totp/confirm', { method: 'POST', body: JSON.stringify({ code: totpConfirmCode }) });
      totpDialog?.close();
      totpConfirmCode = '';
      feedback = locale === 'it' ? '2FA TOTP attivata! Conserva i codici di recupero offline.' : '2FA TOTP enabled! Store recovery codes offline.';
    } catch (err) { error = err instanceof Error ? err.message : String(err); }
  }
</script>

<div class="space-y-6">
  <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'navSettings')}</h1>

  {#if error}
    <div role="alert" class="card text-sm" style="border-color: var(--danger); color: var(--danger)">{error}</div>
  {/if}
  {#if feedback}
    <div role="status" class="card text-sm" style="border-color: var(--safe); color: var(--safe)">{feedback}</div>
  {/if}

  <form class="card space-y-4" onsubmit={saveSwitch}>
    <h2 class="text-lg font-bold">{locale === 'it' ? 'Tempistiche Dead Man’s Switch' : 'Dead Man’s Switch Timing'}</h2>
    <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <div><label for="sc-int" class="block text-sm mb-1">Check-in (giorni)</label><input id="sc-int" type="number" min="1" bind:value={switchCfg.check_in_interval_days} /></div>
      <div><label for="sc-rc" class="block text-sm mb-1">Solleciti (N)</label><input id="sc-rc" type="number" min="0" bind:value={switchCfg.reminder_count} /></div>
      <div><label for="sc-ri" class="block text-sm mb-1">Intervallo solleciti (g)</label><input id="sc-ri" type="number" min="1" bind:value={switchCfg.reminder_interval_days} /></div>
      <div><label for="sc-gr" class="block text-sm mb-1">Grace period (g)</label><input id="sc-gr" type="number" min="1" bind:value={switchCfg.grace_days} /></div>
      <div><label for="sc-gw" class="block text-sm mb-1">Attesa Guardian (g)</label><input id="sc-gw" type="number" min="1" bind:value={switchCfg.guardian_wait_days} /></div>
      <div><label for="sc-gp" class="block text-sm mb-1">Pausa Guardian (15/30)</label><select id="sc-gp" bind:value={switchCfg.guardian_pause_days}><option value={15}>15</option><option value={30}>30</option></select></div>
      <div><label for="sc-gm" class="block text-sm mb-1">Max pause</label><input id="sc-gm" type="number" min="1" bind:value={switchCfg.guardian_max_pauses} /></div>
      <div><label for="sc-mp" class="block text-sm mb-1">Tetto passive HB (g)</label><input id="sc-mp" type="number" min="0" bind:value={switchCfg.max_passive_ext_days} /></div>
    </div>
    <button type="submit" class="btn btn-primary">{t(locale, 'save')}</button>
  </form>

  <section class="card space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-lg font-bold">2FA TOTP & Recovery Codes</h2>
      <button type="button" class="btn btn-secondary" onclick={beginTotp}>
        {locale === 'it' ? 'Configura / Rigenera 2FA' : 'Setup / Regenerate 2FA'}
      </button>
    </div>
  </section>

  <section class="card space-y-4">
    <h2 class="text-lg font-bold">Guardian ({locale === 'it' ? 'Contatti fidati' : 'Trusted contacts'})</h2>
    <form class="grid gap-3 md:grid-cols-4 items-end" onsubmit={addGuardian}>
      <div><label for="gn" class="block text-sm mb-1">Nome</label><input id="gn" type="text" required bind:value={gName} /></div>
      <div><label for="ge" class="block text-sm mb-1">Email</label><input id="ge" type="email" required bind:value={gEmail} /></div>
      <div><label for="gl" class="block text-sm mb-1">{t(locale, 'language')}</label><select id="gl" bind:value={gLocale}><option value="it">IT</option><option value="en">EN</option></select></div>
      <button type="submit" class="btn btn-primary">+ Guardian</button>
    </form>
    {#each guardians as g}
      <div class="flex items-center justify-between border-t pt-3" style="border-color: var(--border)">
        <span class="text-sm"><strong>{g.name}</strong> · {g.email} ({g.locale.toUpperCase()})</span>
        <button type="button" class="btn btn-danger" onclick={() => delGuardian(g.id)}>{t(locale, 'delete')}</button>
      </div>
    {/each}
  </section>

  <form class="card space-y-4" onsubmit={saveSmtp}>
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-lg font-bold">SMTP & Health Monitor</h2>
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={smtp.enabled} /> {t(locale, 'configured')}</label>
    </div>
    <div class="grid gap-3 sm:grid-cols-3">
      <div><label for="sh" class="block text-sm mb-1">Host</label><input id="sh" type="text" bind:value={smtp.host} /></div>
      <div><label for="sp" class="block text-sm mb-1">Port</label><input id="sp" type="number" bind:value={smtp.port} /></div>
      <div><label for="st" class="block text-sm mb-1">TLS</label><select id="st" bind:value={smtp.tls_mode}><option value="starttls">STARTTLS</option><option value="smtps">SMTPS</option><option value="none">None (local dev)</option></select></div>
      <div><label for="su" class="block text-sm mb-1">Username</label><input id="su" type="text" bind:value={smtp.username} /></div>
      <div><label for="spw" class="block text-sm mb-1">Password {smtp.has_password ? '(saved)' : ''}</label><input id="spw" type="password" bind:value={smtp.password} placeholder={smtp.has_password ? '••••••' : ''} /></div>
      <div><label for="sf" class="block text-sm mb-1">From email</label><input id="sf" type="email" bind:value={smtp.from_email} /></div>
    </div>
    <div class="flex flex-wrap gap-2">
      <button type="submit" class="btn btn-primary">{t(locale, 'save')}</button>
      <button type="button" class="btn btn-secondary" onclick={testSmtp}>Test Email</button>
      <button type="button" class="btn btn-secondary" onclick={runHealth}>Health Check</button>
    </div>
    {#if healthLog.length > 0}
      <div class="text-xs space-y-1 pt-2 border-t" style="border-color: var(--border)">
        {#each healthLog.slice(0, 5) as h}
          <div style="color: {h.ok ? 'var(--safe)' : 'var(--danger)'}">
            {formatTimestamp(h.checked_at, locale)} — {h.ok ? `OK (${h.latency_ms}ms)` : h.error_message}
          </div>
        {/each}
      </div>
    {/if}
  </form>

  <form class="card space-y-4" onsubmit={saveTg}>
    <div class="flex flex-wrap items-center justify-between gap-2">
      <h2 class="text-lg font-bold">Telegram Bot (1-Tap Check-in & Alert SMTP)</h2>
      <label class="flex items-center gap-2 text-sm"><input type="checkbox" bind:checked={tg.enabled} /> {t(locale, 'configured')}</label>
    </div>
    <div class="grid gap-3 sm:grid-cols-2">
      <div><label for="tgt" class="block text-sm mb-1">Bot Token {tg.has_bot_token ? '(saved)' : ''}</label><input id="tgt" type="password" bind:value={tg.bot_token} placeholder={tg.has_bot_token ? '••••••' : ''} /></div>
      <div><label for="tgc" class="block text-sm mb-1">Owner Chat ID</label><input id="tgc" type="text" bind:value={tg.owner_chat_id} /></div>
    </div>
    <div class="flex flex-wrap gap-2">
      <button type="submit" class="btn btn-primary">{t(locale, 'save')}</button>
      <button type="button" class="btn btn-secondary" onclick={testTg}>Test Telegram</button>
    </div>
  </form>

  <section class="card space-y-2">
    <h2 class="text-lg font-bold">{t(locale, 'auditLog')}</h2>
    <div class="overflow-x-auto max-h-72 overflow-y-auto">
      <table class="w-full text-xs text-left">
        <thead><tr style="color: var(--ink-muted)"><th class="py-1 pr-3">UTC</th><th class="py-1 pr-3">Category</th><th class="py-1 pr-3">Action</th><th class="py-1">Actor</th></tr></thead>
        <tbody>
          {#each audit as a}
            <tr class="border-t" style="border-color: var(--border)">
              <td class="py-1.5 pr-3 whitespace-nowrap">{formatTimestamp(a.created_at, locale)}</td>
              <td class="py-1.5 pr-3">{a.category}</td>
              <td class="py-1.5 pr-3 font-mono">{a.action}</td>
              <td class="py-1.5">{a.actor}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
</div>

<dialog bind:this={totpDialog} aria-labelledby="totp-dlg-title">
  <h1 id="totp-dlg-title" class="text-xl font-bold mb-2">2FA TOTP Setup</h1>
  {#if totpData}
    <div class="space-y-4">
      <div class="flex justify-center bg-white p-3 rounded-lg">
        <img src="data:image/png;base64,{totpData.qr_png_base64}" alt="TOTP QR code" class="w-44 h-44" />
      </div>
      <div class="text-xs font-mono break-all p-2 rounded" style="background: var(--card-muted)">{totpData.secret_base32}</div>
      <div>
        <p class="text-sm font-semibold mb-1">{locale === 'it' ? 'Stampa o salva offline questi 10 codici monouso:' : 'Print or store these 10 single-use recovery codes offline:'}</p>
        <div class="grid grid-cols-2 gap-1 text-xs font-mono p-2 rounded" style="background: var(--card-muted)">
          {#each totpData.recovery_codes as c}<span>{c}</span>{/each}
        </div>
      </div>
      <form class="space-y-3" onsubmit={confirmTotp}>
        <div>
          <label for="totp-verify" class="block font-medium mb-1">{t(locale, 'totpCode')}</label>
          <input id="totp-verify" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="\d{6}" maxlength="6" required bind:value={totpConfirmCode} />
        </div>
        <div class="flex justify-end gap-2">
          <button type="button" class="btn btn-secondary" onclick={() => totpDialog?.close()}>{t(locale, 'cancel')}</button>
          <button type="submit" class="btn btn-primary">{locale === 'it' ? 'Attiva 2FA' : 'Enable 2FA'}</button>
        </div>
      </form>
    </div>
  {/if}
</dialog>
