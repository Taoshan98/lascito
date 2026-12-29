<script lang="ts">
  import { ChevronRight, Mail, MessageCircle, Pencil, Plus, Send, Trash2, X } from '@lucide/svelte';
  import AlertBanner from '../../components/AlertBanner.svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import ToggleSwitch from '../../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp } from '../../lib/api';
  import { closeDialog, modalDialog } from '../../lib/dialog';
  import { t, tf, type Locale } from '../../lib/i18n';
  import { toast } from '../../lib/toast';
  import {
    CHANNEL_KINDS,
    EVENT_OPTIONS,
    type ChannelKind,
    type ChannelView,
    type HealthLogItem,
    type SmtpCfg,
    type TgCfg,
  } from './types';

  let {
    locale,
    smtp = $bindable(),
    tg = $bindable(),
    channels,
    healthLog,
    onReload,
    onError,
  }: {
    locale: Locale;
    smtp: SmtpCfg;
    tg: TgCfg;
    channels: ChannelView[];
    healthLog: HealthLogItem[];
    onReload: () => void | Promise<void>;
    onError: (msg: string) => void;
  } = $props();

  let busy = $state(false);
  let smtpDetailsOpen = $state(false);
  let tgDetailsOpen = $state(false);
  let disclosuresInitialized = $state(false);

  // Open technical forms by default only when not yet configured
  $effect(() => {
    if (!disclosuresInitialized) {
      smtpDetailsOpen = !smtp.host;
      tgDetailsOpen = !tg.has_bot_token && !tg.owner_chat_id;
      if (smtp.host || tg.has_bot_token || tg.owner_chat_id) {
        disclosuresInitialized = true;
      }
    }
  });

  // Multi-channel modal state
  let channelDialog: HTMLDialogElement | undefined = $state();
  let editingChannelId = $state<string | null>(null);
  let chName = $state('');
  let chKind = $state<ChannelKind>('ntfy');
  let chEnabled = $state(true);
  let chEvents = $state<string[]>(EVENT_OPTIONS.map((e) => e.id));
  let chServerUrl = $state('');
  let chTopic = $state('');
  let chBearerToken = $state('');
  let chUsername = $state('');
  let chPassword = $state('');
  let chPriority = $state<number>(3);
  let chAppToken = $state('');
  let chUserKey = $state('');
  let chWebhookUrl = $state('');
  let chUrl = $state('');
  let chAuthHeader = $state('');
  let chHmacSecret = $state('');
  let chEndpointUrl = $state('');
  let chUrls = $state('');
  let chTag = $state('');
  let chNotifyType = $state('');
  let chExistingSecrets = $state<ChannelView['config']>({});
  let chError = $state('');
  let chFeedback = $state('');

  function smtpTestPayload() {
    return {
      host: smtp.host,
      port: Number(smtp.port),
      username: smtp.username,
      password: smtp.password || undefined,
      from_email: smtp.from_email,
      from_name: smtp.from_name,
      tls_mode: smtp.tls_mode,
    };
  }

  async function saveSmtp(e: SubmitEvent) {
    e.preventDefault();
    onError('');
    busy = true;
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
      toast.success(t(locale, 'smtpSaved'));
      smtpDetailsOpen = false;
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
    }
  }

  async function toggleSmtpEnabled(next: boolean) {
    smtp.enabled = next;
    if (!smtp.host) {
      smtpDetailsOpen = true;
      return;
    }
    try {
      await apiFetch('/notifications/smtp', {
        method: 'PUT',
        body: JSON.stringify({
          ...smtp,
          enabled: next,
          port: Number(smtp.port),
          password: smtp.password === '' ? undefined : smtp.password,
        }),
      });
      toast.success(t(locale, 'smtpSaved'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function testSmtp() {
    onError('');
    try {
      const r = await apiFetch<{ sent_to: string }>('/notifications/smtp/test', {
        method: 'POST',
        body: JSON.stringify(smtpTestPayload()),
      });
      toast.success(tf(locale, 'smtpTestSent', { email: r.sent_to }));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function runHealth() {
    onError('');
    try {
      const r = await apiFetch<{ ok: boolean; error_message: string | null }>('/notifications/smtp/health-check', {
        method: 'POST',
        body: JSON.stringify(smtpTestPayload()),
      });
      if (r.ok) {
        toast.success(t(locale, 'smtpHealthOk'));
      } else {
        onError(r.error_message || t(locale, 'smtpHealthFail'));
      }
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function saveTg(e: SubmitEvent) {
    e.preventDefault();
    onError('');
    busy = true;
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
      toast.success(t(locale, 'telegramSaved'));
      tgDetailsOpen = false;
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    } finally {
      busy = false;
    }
  }

  async function toggleTgEnabled(next: boolean) {
    tg.enabled = next;
    if (!tg.has_bot_token && !tg.bot_token) {
      tgDetailsOpen = true;
      return;
    }
    try {
      await apiFetch('/notifications/telegram', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: next,
          bot_token: tg.bot_token === '' ? undefined : tg.bot_token,
          owner_chat_id: tg.owner_chat_id,
        }),
      });
      toast.success(t(locale, 'telegramSaved'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function testTg() {
    onError('');
    try {
      await apiFetch('/notifications/telegram/test', {
        method: 'POST',
        body: JSON.stringify({
          bot_token: tg.bot_token || undefined,
          owner_chat_id: tg.owner_chat_id || undefined,
        }),
      });
      toast.success(t(locale, 'telegramTestSent'));
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  // --- Multi-channel helpers ---
  function resetChannelForm() {
    editingChannelId = null;
    chName = '';
    chKind = 'ntfy';
    chEnabled = true;
    chEvents = EVENT_OPTIONS.map((e) => e.id);
    chServerUrl = 'https://ntfy.sh';
    chTopic = '';
    chBearerToken = '';
    chUsername = '';
    chPassword = '';
    chPriority = 3;
    chAppToken = '';
    chUserKey = '';
    chWebhookUrl = '';
    chUrl = '';
    chAuthHeader = '';
    chHmacSecret = '';
    chEndpointUrl = '';
    chUrls = '';
    chTag = '';
    chNotifyType = '';
    chExistingSecrets = {};
    chError = '';
    chFeedback = '';
  }

  function openNewChannel() {
    resetChannelForm();
    channelDialog?.showModal();
  }

  function openEditChannel(ch: ChannelView) {
    resetChannelForm();
    editingChannelId = ch.id;
    chName = ch.name;
    chKind = ch.kind;
    chEnabled = ch.enabled;
    chEvents = [...ch.events];
    chServerUrl = ch.config.server_url ?? '';
    chTopic = ch.config.topic ?? '';
    chUsername = ch.config.username ?? '';
    chPriority = ch.config.priority ?? 3;
    chUrl = ch.config.url ?? '';
    chEndpointUrl = ch.config.endpoint_url ?? '';
    chTag = ch.config.tag ?? '';
    chNotifyType = ch.config.notify_type ?? '';
    chExistingSecrets = ch.config;
    channelDialog?.showModal();
  }

  function buildChannelConfigPayload() {
    return {
      server_url: chServerUrl || undefined,
      topic: chTopic || undefined,
      bearer_token: chBearerToken || undefined,
      username: chUsername || undefined,
      password: chPassword || undefined,
      priority: Number(chPriority) || undefined,
      app_token: chAppToken || undefined,
      user_key: chUserKey || undefined,
      webhook_url: chWebhookUrl || undefined,
      url: chUrl || undefined,
      auth_header: chAuthHeader || undefined,
      hmac_secret: chHmacSecret || undefined,
      endpoint_url: chEndpointUrl || undefined,
      urls: chUrls || undefined,
      tag: chTag || undefined,
      notify_type: chNotifyType || undefined,
    };
  }

  function toggleChannelEvent(evId: string) {
    if (chEvents.includes(evId)) {
      chEvents = chEvents.filter((x) => x !== evId);
    } else {
      chEvents = [...chEvents, evId];
    }
  }

  async function saveChannel(e: SubmitEvent) {
    e.preventDefault();
    chError = '';
    chFeedback = '';
    busy = true;
    try {
      const body = JSON.stringify({
        name: chName,
        kind: chKind,
        enabled: chEnabled,
        events: chEvents,
        config: buildChannelConfigPayload(),
      });
      if (editingChannelId) {
        await apiFetch(`/notifications/channels/${editingChannelId}`, { method: 'PUT', body });
      } else {
        await apiFetch('/notifications/channels', { method: 'POST', body });
      }
      await closeDialog(channelDialog);
      toast.success(t(locale, 'channelSaved'));
      await onReload();
    } catch (err) {
      chError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function testChannelFromModal() {
    chError = '';
    chFeedback = '';
    try {
      await apiFetch('/notifications/channels/test', {
        method: 'POST',
        body: JSON.stringify({
          id: editingChannelId || undefined,
          kind: chKind,
          name: chName || chKind,
          config: buildChannelConfigPayload(),
        }),
      });
      chFeedback = t(locale, 'channelTestOk');
    } catch (err) {
      chError = err instanceof Error ? err.message : String(err);
    }
  }

  async function testSavedChannel(id: string) {
    onError('');
    try {
      await apiFetch('/notifications/channels/test', {
        method: 'POST',
        body: JSON.stringify({ id }),
      });
      toast.success(t(locale, 'channelTestOk'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
      await onReload();
    }
  }

  async function delChannel(id: string) {
    onError('');
    try {
      await apiFetch(`/notifications/channels/${id}`, { method: 'DELETE' });
      toast.success(t(locale, 'channelDeleted'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-notifications" class="space-y-5">
  <!-- 1. Email (SMTP) -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <Mail size={18} strokeWidth={1.85} />
        </span>
        <div class="min-w-0 space-y-0.5">
          <h2 class="text-base font-semibold">{t(locale, 'smtpTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">
            {#if smtp.host}
              {smtp.host}{smtp.from_email ? ` · ${smtp.from_email}` : ''}
            {:else}
              {t(locale, 'smtpSectionDesc')}
            {/if}
          </p>
          <p class="text-xs pt-0.5" style="color: {smtp.enabled && smtp.host ? 'var(--safe)' : 'var(--ink-muted)'}">
            {smtp.enabled && smtp.host ? t(locale, 'active') : smtp.host ? t(locale, 'inactive') : t(locale, 'notConfigured')}
          </p>
        </div>
      </div>
      <div class="shrink-0">
        <ToggleSwitch
          checked={smtp.enabled}
          label={t(locale, 'active')}
          onchange={(checked) => void toggleSmtpEnabled(checked)}
        />
      </div>
    </div>

    <details class="disclosure" bind:open={smtpDetailsOpen}>
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{smtpDetailsOpen ? t(locale, 'hideConfigBtn') : smtp.host ? t(locale, 'editConfigBtn') : t(locale, 'configureBtn')}</span>
      </summary>
      <form class="disclosure-body pt-4 space-y-4" onsubmit={saveSmtp}>
        <div class="grid gap-4 sm:grid-cols-2">
          <div class="sm:col-span-2">
            <label for="sh" class="field-label">{t(locale, 'smtpHost')}</label>
            <input id="sh" type="text" autocorrect="off" autocapitalize="none" placeholder="smtp.example.com" bind:value={smtp.host} />
          </div>
          <div>
            <label for="sp" class="field-label">{t(locale, 'smtpPort')}</label>
            <input id="sp" type="number" bind:value={smtp.port} />
          </div>
          <div>
            <label for="st" class="field-label">{t(locale, 'smtpTls')}</label>
            <select id="st" bind:value={smtp.tls_mode}>
              <option value="starttls">STARTTLS</option>
              <option value="smtps">SSL / TLS</option>
              <option value="none">{t(locale, 'smtpTlsNone')}</option>
            </select>
          </div>
          <div>
            <label for="su" class="field-label">{t(locale, 'smtpUser')}</label>
            <input id="su" type="text" autocorrect="off" autocapitalize="none" bind:value={smtp.username} />
          </div>
          <div>
            <label for="spw" class="field-label">
              {t(locale, 'smtpPassword')} {smtp.has_password ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="spw" placeholder={smtp.has_password ? '••••••••' : ''} {locale} bind:value={smtp.password} />
          </div>
          <div>
            <label for="sf" class="field-label">{t(locale, 'smtpFromEmail')}</label>
            <input id="sf" type="email" autocorrect="off" autocapitalize="none" bind:value={smtp.from_email} />
          </div>
          <div>
            <label for="sfn" class="field-label">{t(locale, 'smtpFromName')}</label>
            <input id="sfn" type="text" bind:value={smtp.from_name} />
          </div>
        </div>

        <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5 pt-2 border-t" style="border-color: var(--border)">
          <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
          <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" onclick={testSmtp}>{t(locale, 'smtpTest')}</button>
          <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" onclick={runHealth}>{t(locale, 'smtpVerify')}</button>
        </div>

        {#if healthLog.length > 0}
          <div class="pt-3 border-t space-y-2" style="border-color: var(--border)">
            <p class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'smtpHistory')}</p>
            <div class="space-y-1.5 text-xs">
              {#each healthLog.slice(0, 3) as h}
                <div class="flex flex-wrap items-center gap-2">
                  <span style="color: {h.ok ? 'var(--safe)' : 'var(--danger)'}" class="font-semibold">
                    {h.ok ? t(locale, 'healthy') : t(locale, 'failing')}
                  </span>
                  <span class="tabular-nums" style="color: var(--ink-muted)">{formatTimestamp(h.checked_at, locale)}</span>
                  {#if !h.ok && h.error_message}
                    <span style="color: var(--danger)">{h.error_message}</span>
                  {/if}
                </div>
              {/each}
            </div>
          </div>
        {/if}
      </form>
    </details>
  </section>

  <!-- 2. Telegram (1-tap check-in) -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <MessageCircle size={18} strokeWidth={1.85} />
        </span>
        <div class="min-w-0 space-y-0.5">
          <h2 class="text-base font-semibold">{t(locale, 'telegramTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">
            {#if tg.has_bot_token && tg.owner_chat_id}
              Chat ID {tg.owner_chat_id}
            {:else}
              {t(locale, 'telegramSectionDesc')}
            {/if}
          </p>
          <p class="text-xs pt-0.5" style="color: {tg.enabled && tg.has_bot_token ? 'var(--safe)' : 'var(--ink-muted)'}">
            {tg.enabled && tg.has_bot_token ? t(locale, 'active') : tg.has_bot_token ? t(locale, 'inactive') : t(locale, 'notConfigured')}
          </p>
        </div>
      </div>
      <div class="shrink-0">
        <ToggleSwitch
          checked={tg.enabled}
          label={t(locale, 'active')}
          onchange={(checked) => void toggleTgEnabled(checked)}
        />
      </div>
    </div>

    <details class="disclosure" bind:open={tgDetailsOpen}>
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{tgDetailsOpen ? t(locale, 'hideConfigBtn') : tg.has_bot_token ? t(locale, 'editConfigBtn') : t(locale, 'configureBtn')}</span>
      </summary>
      <form class="disclosure-body pt-4 space-y-4" onsubmit={saveTg}>
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'telegramDesc')}</p>
        <div class="grid gap-4 sm:grid-cols-2">
          <div>
            <label for="tgt" class="field-label">
              {t(locale, 'telegramToken')} {tg.has_bot_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="tgt" placeholder={tg.has_bot_token ? '••••••••' : ''} {locale} bind:value={tg.bot_token} />
          </div>
          <div>
            <label for="tgc" class="field-label">{t(locale, 'telegramChatId')}</label>
            <input id="tgc" type="text" autocorrect="off" autocapitalize="none" bind:value={tg.owner_chat_id} />
          </div>
        </div>
        <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5 pt-2 border-t" style="border-color: var(--border)">
          <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
          <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" onclick={testTg}>{t(locale, 'telegramTest')}</button>
        </div>
      </form>
    </details>
  </section>

  <!-- 3. More channels & Apprise -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <Send size={18} strokeWidth={1.85} />
        </span>
        <div class="min-w-0 space-y-0.5">
          <h2 class="text-base font-semibold">{t(locale, 'channelsTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'channelsDesc')}</p>
        </div>
      </div>
      <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto shrink-0" onclick={openNewChannel}>
        <Plus size={16} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'addChannel')}</span>
      </button>
    </div>

    {#if channels.length === 0}
      <p class="text-sm pt-1" style="color: var(--ink-muted)">{t(locale, 'noChannels')}</p>
    {:else}
      <div class="divide-y border-t" style="border-color: var(--border)">
        {#each channels as ch}
          <div class="py-3.5 last:pb-0 flex flex-wrap items-center justify-between gap-3">
            <div class="space-y-0.5 min-w-0">
              <div class="flex flex-wrap items-center gap-2">
                <strong class="text-sm">{ch.name}</strong>
                <span class="text-xs" style="color: var(--ink-muted)">· {ch.kind}</span>
                <span class="text-xs" style="color: {ch.enabled ? 'var(--safe)' : 'var(--ink-muted)'}">
                  · {ch.enabled ? t(locale, 'active') : t(locale, 'inactive')}
                </span>
              </div>
              {#if ch.last_error}
                <p class="text-xs" style="color: var(--danger)">{ch.last_error}</p>
              {:else if ch.last_test_at}
                <p class="text-xs tabular-nums" style="color: var(--ink-muted)">
                  {t(locale, 'channelLastTest')}: {formatTimestamp(ch.last_test_at, locale)}
                  {#if ch.last_test_ok !== null}
                    · {ch.last_test_ok ? t(locale, 'healthy') : t(locale, 'failing')}
                  {/if}
                </p>
              {/if}
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <button type="button" class="btn btn-secondary btn-sm" onclick={() => testSavedChannel(ch.id)}>
                {t(locale, 'smtpTest')}
              </button>
              <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'edit')} onclick={() => openEditChannel(ch)}>
                <Pencil size={15} strokeWidth={1.85} aria-hidden="true" />
              </button>
              <button type="button" class="btn btn-danger-soft btn-icon" aria-label={t(locale, 'delete')} onclick={() => delChannel(ch.id)}>
                <Trash2 size={15} strokeWidth={1.85} aria-hidden="true" />
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </section>
</div>

<!-- Multi-channel Notification Dialog -->
<dialog bind:this={channelDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="ch-dlg-title">
  <div class="dialog-header">
    <h1 id="ch-dlg-title" class="text-lg sm:text-xl font-bold">
      {editingChannelId ? t(locale, 'editChannel') : t(locale, 'addChannel')}
    </h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(channelDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={saveChannel}>
    <div class="dialog-body space-y-4">
      {#if chError}
        <AlertBanner kind="error" message={chError} {locale} onDismiss={() => (chError = '')} />
      {/if}
      {#if chFeedback}
        <AlertBanner kind="success" message={chFeedback} {locale} onDismiss={() => (chFeedback = '')} />
      {/if}

      <div class="grid gap-5 lg:grid-cols-[minmax(0,1.25fr)_minmax(0,0.85fr)] items-start">
        <div class="space-y-4">
          <div class="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label for="ch-name" class="field-label">{t(locale, 'channelName')}</label>
              <input id="ch-name" type="text" required bind:value={chName} placeholder="iPhone Push" />
            </div>
            <div>
              <label for="ch-kind" class="field-label">{t(locale, 'channelProvider')}</label>
              <select id="ch-kind" bind:value={chKind}>
                {#each CHANNEL_KINDS as k}
                  <option value={k.value}>{k.label}</option>
                {/each}
              </select>
            </div>
          </div>

          {#if chKind === 'ntfy'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label for="ch-ntfy-url" class="field-label">{t(locale, 'channelServerUrl')}</label>
                <input id="ch-ntfy-url" type="url" placeholder="https://ntfy.sh" bind:value={chServerUrl} />
              </div>
              <div>
                <label for="ch-ntfy-topic" class="field-label">{t(locale, 'channelTopic')}</label>
                <input id="ch-ntfy-topic" type="text" required bind:value={chTopic} />
              </div>
              <div>
                <label for="ch-ntfy-tok" class="field-label">
                  {t(locale, 'channelBearerToken')} {chExistingSecrets.has_bearer_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-ntfy-tok" {locale} placeholder={chExistingSecrets.has_bearer_token ? '••••••••' : ''} bind:value={chBearerToken} />
              </div>
              <div>
                <label for="ch-ntfy-prio" class="field-label">{t(locale, 'channelPriority')} (1–5)</label>
                <input id="ch-ntfy-prio" type="number" min="1" max="5" bind:value={chPriority} />
              </div>
              <div>
                <label for="ch-ntfy-user" class="field-label">{t(locale, 'smtpUser')} ({t(locale, 'optional')})</label>
                <input id="ch-ntfy-user" type="text" bind:value={chUsername} />
              </div>
              <div>
                <label for="ch-ntfy-pw" class="field-label">
                  {t(locale, 'smtpPassword')} {chExistingSecrets.has_password ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-ntfy-pw" {locale} placeholder={chExistingSecrets.has_password ? '••••••••' : ''} bind:value={chPassword} />
              </div>
            </div>
          {:else if chKind === 'gotify'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div class="sm:col-span-2">
                <label for="ch-got-url" class="field-label">{t(locale, 'channelServerUrl')}</label>
                <input id="ch-got-url" type="url" required placeholder="https://gotify.example.com" bind:value={chServerUrl} />
              </div>
              <div>
                <label for="ch-got-tok" class="field-label">
                  {t(locale, 'channelAppToken')} {chExistingSecrets.has_app_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-got-tok" {locale} placeholder={chExistingSecrets.has_app_token ? '••••••••' : ''} bind:value={chAppToken} />
              </div>
              <div>
                <label for="ch-got-prio" class="field-label">{t(locale, 'channelPriority')} (0–10)</label>
                <input id="ch-got-prio" type="number" min="0" max="10" bind:value={chPriority} />
              </div>
            </div>
          {:else if chKind === 'discord' || chKind === 'slack'}
            <div>
              <label for="ch-wh-url" class="field-label">
                {t(locale, 'channelWebhookUrl')} {chExistingSecrets.has_webhook_url ? `(${t(locale, 'smtpSavedPw')})` : ''}
              </label>
              <PasswordInput id="ch-wh-url" {locale} placeholder={chExistingSecrets.has_webhook_url ? '••••••••' : 'https://...'} bind:value={chWebhookUrl} />
            </div>
          {:else if chKind === 'pushover'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label for="ch-po-user" class="field-label">
                  {t(locale, 'channelUserKey')} {chExistingSecrets.has_user_key ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-po-user" {locale} placeholder={chExistingSecrets.has_user_key ? '••••••••' : ''} bind:value={chUserKey} />
              </div>
              <div>
                <label for="ch-po-tok" class="field-label">
                  {t(locale, 'channelAppToken')} {chExistingSecrets.has_app_token ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-po-tok" {locale} placeholder={chExistingSecrets.has_app_token ? '••••••••' : ''} bind:value={chAppToken} />
              </div>
              <div>
                <label for="ch-po-prio" class="field-label">{t(locale, 'channelPriority')} (-2..1)</label>
                <input id="ch-po-prio" type="number" min="-2" max="1" bind:value={chPriority} />
              </div>
            </div>
          {:else if chKind === 'webhook'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div class="sm:col-span-2">
                <label for="ch-gen-url" class="field-label">URL</label>
                <input id="ch-gen-url" type="url" required placeholder="https://example.com/hook" bind:value={chUrl} />
              </div>
              <div>
                <label for="ch-gen-auth" class="field-label">
                  {t(locale, 'channelAuthHeader')} {chExistingSecrets.has_auth_header ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-gen-auth" {locale} placeholder={chExistingSecrets.has_auth_header ? '••••••••' : ''} bind:value={chAuthHeader} />
              </div>
              <div>
                <label for="ch-gen-hmac" class="field-label">
                  {t(locale, 'channelHmacSecret')} {chExistingSecrets.has_hmac_secret ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-gen-hmac" {locale} placeholder={chExistingSecrets.has_hmac_secret ? '••••••••' : ''} bind:value={chHmacSecret} />
              </div>
            </div>
          {:else if chKind === 'apprise_api'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div class="sm:col-span-2">
                <label for="ch-ap-ep" class="field-label">{t(locale, 'channelEndpointUrl')}</label>
                <input id="ch-ap-ep" type="url" required placeholder="http://apprise:8000/notify" bind:value={chEndpointUrl} />
              </div>
              <div class="sm:col-span-2">
                <label for="ch-ap-urls" class="field-label">
                  {t(locale, 'channelAppriseUrls')} {chExistingSecrets.has_urls ? `(${t(locale, 'smtpSavedPw')})` : ''}
                </label>
                <PasswordInput id="ch-ap-urls" {locale} placeholder={chExistingSecrets.has_urls ? '••••••••' : 'mailto://..., gotify://...'} bind:value={chUrls} />
              </div>
              <div>
                <label for="ch-ap-tag" class="field-label">{t(locale, 'channelAppriseTag')}</label>
                <input id="ch-ap-tag" type="text" bind:value={chTag} />
              </div>
              <div>
                <label for="ch-ap-type" class="field-label">{t(locale, 'channelNotifyType')}</label>
                <select id="ch-ap-type" bind:value={chNotifyType}>
                  <option value="">auto</option>
                  <option value="info">info</option>
                  <option value="success">success</option>
                  <option value="warning">warning</option>
                  <option value="failure">failure</option>
                </select>
              </div>
            </div>
          {/if}
        </div>

        <fieldset class="card-muted space-y-2.5 border-0 m-0">
          <legend class="field-label mb-1">{t(locale, 'channelEvents')}</legend>
          {#each EVENT_OPTIONS as ev}
            <label class="flex items-center gap-2.5 text-sm cursor-pointer">
              <input type="checkbox" checked={chEvents.includes(ev.id)} onchange={() => toggleChannelEvent(ev.id)} />
              <span>{t(locale, ev.key)}</span>
            </label>
          {/each}
          <div class="pt-3 mt-2 border-t" style="border-color: var(--border)">
            <ToggleSwitch bind:checked={chEnabled} label={t(locale, 'active')} />
          </div>
        </fieldset>
      </div>
    </div>

    <div class="dialog-footer justify-between">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={testChannelFromModal}>
        {t(locale, 'smtpTest')}
      </button>
      <div class="flex flex-col sm:flex-row gap-2 w-full sm:w-auto">
        <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(channelDialog)}>{t(locale, 'cancel')}</button>
        <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>{t(locale, 'save')}</button>
      </div>
    </div>
  </form>
</dialog>
