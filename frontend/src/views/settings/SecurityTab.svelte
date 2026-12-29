<script lang="ts">
  import { ChevronRight, CircleCheck, KeyRound, Lock, Pencil, Plus, ShieldCheck, Trash2, Unlink, X } from '@lucide/svelte';
  import AlertBanner from '../../components/AlertBanner.svelte';
  import CopyButton from '../../components/CopyButton.svelte';
  import PasswordInput from '../../components/PasswordInput.svelte';
  import ToggleSwitch from '../../components/ToggleSwitch.svelte';
  import { apiFetch, formatTimestamp } from '../../lib/api';
  import { closeDialog, modalDialog } from '../../lib/dialog';
  import { t, tf, type Locale } from '../../lib/i18n';
  import { toast } from '../../lib/toast';
  import {
    parseCreationOptions,
    serializeRegistrationCredential,
    signalAllAcceptedCredentials,
  } from '../../lib/webauthn';
  import type { OidcCfg, OwnerInfo, PasskeyView } from './types';

  let {
    locale,
    owner,
    passkeysSupported,
    passkeyRpId,
    passkeyUserId,
    passkeys,
    oidcCfg = $bindable(),
    onAuthChange,
    onReload,
    onError,
  }: {
    locale: Locale;
    owner: OwnerInfo | null;
    passkeysSupported: boolean;
    passkeyRpId: string;
    passkeyUserId: string;
    passkeys: PasskeyView[];
    oidcCfg: OidcCfg;
    onAuthChange: () => void | Promise<void>;
    onReload: () => void | Promise<void>;
    onError: (msg: string) => void;
  } = $props();

  // Password change
  let pwOpen = $state(false);
  let curPassword = $state('');
  let newPassword = $state('');
  let confirmPassword = $state('');
  let pwError = $state('');
  let pwBusy = $state(false);

  // 2FA TOTP dialogs
  let totpData = $state<{ secret_base32: string; qr_png_base64: string; recovery_codes: string[] } | null>(null);
  let totpConfirmCode = $state('');
  let totpError = $state('');
  let totpDialog: HTMLDialogElement | undefined = $state();
  let disablePw = $state('');
  let disableCode = $state('');
  let disableError = $state('');
  let disableDialog: HTMLDialogElement | undefined = $state();

  // Passkey dialog
  let newPasskeyName = $state('');
  let passkeyDialog: HTMLDialogElement | undefined = $state();
  let passkeyBusy = $state(false);
  let passkeyError = $state('');

  // OIDC disclosure
  let oidcOpen = $state(false);
  let oidcBusy = $state(false);
  let oidcError = $state('');
  let oidcFeedback = $state('');

  async function submitChangePassword(e: SubmitEvent) {
    e.preventDefault();
    pwError = '';
    if (newPassword !== confirmPassword) {
      pwError = t(locale, 'passwordsMismatch');
      return;
    }
    pwBusy = true;
    try {
      await apiFetch('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: curPassword, new_password: newPassword }),
      });
      curPassword = '';
      newPassword = '';
      confirmPassword = '';
      pwOpen = false;
      toast.success(t(locale, 'passwordChanged'));
      await onReload();
    } catch (err) {
      pwError = err instanceof Error ? err.message : String(err);
    } finally {
      pwBusy = false;
    }
  }

  async function beginTotp() {
    totpError = '';
    try {
      totpData = await apiFetch('/auth/totp/begin', { method: 'POST' });
      totpConfirmCode = '';
      totpDialog?.showModal();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function confirmTotp(e: SubmitEvent) {
    e.preventDefault();
    totpError = '';
    try {
      await apiFetch('/auth/totp/confirm', {
        method: 'POST',
        body: JSON.stringify({ code: totpConfirmCode }),
      });
      await closeDialog(totpDialog);
      totpConfirmCode = '';
      toast.success(t(locale, 'twoFactorEnabledFeedback'));
      await onAuthChange();
      await onReload();
    } catch (err) {
      totpError = err instanceof Error ? err.message : String(err);
    }
  }

  async function submitDisableTotp(e: SubmitEvent) {
    e.preventDefault();
    disableError = '';
    try {
      await apiFetch('/auth/totp/disable', {
        method: 'POST',
        body: JSON.stringify({ password: disablePw, totp_code: disableCode }),
      });
      await closeDialog(disableDialog);
      disablePw = '';
      disableCode = '';
      toast.success(t(locale, 'twoFactorDisabledFeedback'));
      await onAuthChange();
      await onReload();
    } catch (err) {
      disableError = err instanceof Error ? err.message : String(err);
    }
  }

  async function syncPasskeySignals() {
    await signalAllAcceptedCredentials(
      passkeyRpId,
      passkeyUserId,
      passkeys.map((p) => p.credential_id),
    );
  }

  async function registerPasskey(e: SubmitEvent) {
    e.preventDefault();
    passkeyError = '';
    passkeyBusy = true;
    try {
      const start = await apiFetch<{ challenge_id: string; publicKey: Record<string, unknown> }>(
        '/auth/passkeys/register/start',
        { method: 'POST' },
      );
      const cred = (await navigator.credentials.create({
        publicKey: parseCreationOptions(start.publicKey),
      })) as PublicKeyCredential | null;
      if (!cred) {
        passkeyError = t(locale, 'passkeyFailed');
        return;
      }
      await apiFetch('/auth/passkeys/register/finish', {
        method: 'POST',
        body: JSON.stringify({
          challenge_id: start.challenge_id,
          name: newPasskeyName.trim() || 'Passkey',
          credential: serializeRegistrationCredential(cred),
        }),
      });
      await closeDialog(passkeyDialog);
      newPasskeyName = '';
      toast.success(t(locale, 'passkeyRegistered'));
      await onAuthChange();
      await onReload();
      await syncPasskeySignals();
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        passkeyError = err instanceof Error ? err.message : String(err);
      }
    } finally {
      passkeyBusy = false;
    }
  }

  async function renamePasskey(pk: PasskeyView) {
    const next = window.prompt(t(locale, 'passkeyRenamePrompt'), pk.name)?.trim();
    if (!next || next === pk.name) return;
    try {
      await apiFetch(`/auth/passkeys/${pk.id}`, {
        method: 'PUT',
        body: JSON.stringify({ name: next }),
      });
      toast.success(t(locale, 'passkeyRenamed'));
      await onReload();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function deletePasskey(id: string) {
    try {
      await apiFetch(`/auth/passkeys/${id}`, { method: 'DELETE' });
      toast.success(t(locale, 'passkeyDeleted'));
      await onAuthChange();
      await onReload();
      await syncPasskeySignals();
    } catch (err) {
      onError(err instanceof Error ? err.message : String(err));
    }
  }

  async function saveOidc(e: SubmitEvent) {
    e.preventDefault();
    oidcError = '';
    oidcFeedback = '';
    oidcBusy = true;
    try {
      await apiFetch('/auth/oidc/config', {
        method: 'PUT',
        body: JSON.stringify({
          enabled: oidcCfg.enabled,
          provider_name: oidcCfg.provider_name,
          issuer_url: oidcCfg.issuer_url,
          client_id: oidcCfg.client_id,
          client_secret: oidcCfg.client_secret === '' ? undefined : oidcCfg.client_secret,
          scopes: oidcCfg.scopes,
          allow_email_match: oidcCfg.allow_email_match,
        }),
      });
      oidcCfg.client_secret = '';
      oidcFeedback = t(locale, 'oidcSaved');
      toast.success(t(locale, 'oidcSaved'));
      await onAuthChange();
      await onReload();
    } catch (err) {
      oidcError = err instanceof Error ? err.message : String(err);
    } finally {
      oidcBusy = false;
    }
  }

  async function testOidc() {
    oidcError = '';
    oidcFeedback = '';
    oidcBusy = true;
    try {
      const r = await apiFetch<{ keys_count: number }>('/auth/oidc/test', {
        method: 'POST',
        body: JSON.stringify({ issuer_url: oidcCfg.issuer_url || undefined }),
      });
      oidcFeedback = tf(locale, 'oidcTestOk', { n: r.keys_count });
    } catch (err) {
      oidcError = err instanceof Error ? err.message : String(err);
    } finally {
      oidcBusy = false;
    }
  }

  async function unlinkOidc() {
    oidcError = '';
    oidcFeedback = '';
    oidcBusy = true;
    try {
      await apiFetch('/auth/oidc/unlink', { method: 'POST' });
      oidcFeedback = t(locale, 'oidcUnlinked');
      await onReload();
    } catch (err) {
      oidcError = err instanceof Error ? err.message : String(err);
    } finally {
      oidcBusy = false;
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-security" class="space-y-5">
  <!-- 1. Account Password -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <Lock size={18} strokeWidth={1.85} />
        </span>
        <div class="space-y-0.5 min-w-0">
          <h2 class="text-base font-semibold">{t(locale, 'changePasswordTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'passwordSectionDesc')}</p>
        </div>
      </div>
    </div>

    <details class="disclosure" bind:open={pwOpen}>
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{pwOpen ? t(locale, 'hideConfigBtn') : t(locale, 'changePasswordTitle')}</span>
      </summary>
      <form class="disclosure-body pt-4 space-y-4" onsubmit={submitChangePassword}>
        {#if pwError}
          <AlertBanner kind="error" message={pwError} {locale} onDismiss={() => (pwError = '')} />
        {/if}
        <div class="grid gap-4 sm:grid-cols-2">
          <div class="sm:col-span-2">
            <label for="cp-cur" class="field-label">{t(locale, 'currentPassword')}</label>
            <PasswordInput id="cp-cur" autocomplete="current-password" required {locale} bind:value={curPassword} />
          </div>
          <div>
            <label for="cp-new" class="field-label">{t(locale, 'newPassword')}</label>
            <PasswordInput id="cp-new" autocomplete="new-password" minlength={10} required ariaDescribedby="cp-hint" {locale} bind:value={newPassword} />
            <span id="cp-hint" class="field-hint">{t(locale, 'passwordHint')}</span>
          </div>
          <div>
            <label for="cp-conf" class="field-label">{t(locale, 'confirmPassword')}</label>
            <PasswordInput id="cp-conf" autocomplete="new-password" minlength={10} required {locale} bind:value={confirmPassword} />
          </div>
        </div>
        <div class="flex justify-end pt-2 border-t" style="border-color: var(--border)">
          <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={pwBusy}>
            {pwBusy ? t(locale, 'saving') : t(locale, 'save')}
          </button>
        </div>
      </form>
    </details>
  </section>

  <!-- 2. Two-Factor Authentication (2FA TOTP) -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0 max-w-xl">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <ShieldCheck size={18} strokeWidth={1.85} />
        </span>
        <div class="space-y-0.5 min-w-0">
          <h2 class="text-base font-semibold">{t(locale, 'twoFactorTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'totpSectionDesc')}</p>
          <p class="text-xs pt-0.5 flex flex-wrap items-center gap-1.5" style="color: {owner?.totp_enabled ? 'var(--safe)' : 'var(--ink-muted)'}">
            {#if owner?.totp_enabled}
              <CircleCheck size={13} strokeWidth={2.2} aria-hidden="true" />
              <span>{t(locale, 'twoFactorEnabled')}</span>
              <span style="color: var(--ink-muted)">
                · {t(locale, 'recoveryCodesLeft')}: <strong class="tabular-nums" style="color: var(--ink)">{owner.recovery_codes_remaining}</strong>
              </span>
            {:else}
              <span>{t(locale, 'twoFactorDisabled')}</span>
            {/if}
          </p>
        </div>
      </div>

      <div class="flex flex-wrap gap-2 shrink-0">
        <button type="button" class="btn btn-primary btn-sm" onclick={beginTotp}>
          {owner?.totp_enabled ? t(locale, 'regen2fa') : t(locale, 'setup2fa')}
        </button>
        {#if owner?.totp_enabled}
          <button type="button" class="btn btn-danger-soft btn-sm" onclick={() => { disableError = ''; disableDialog?.showModal(); }}>
            {t(locale, 'disable2fa')}
          </button>
        {/if}
      </div>
    </div>
  </section>

  <!-- 3. Passkeys / Biometric Sign-In -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0 max-w-xl">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <KeyRound size={18} strokeWidth={1.85} />
        </span>
        <div class="space-y-0.5 min-w-0">
          <h2 class="text-base font-semibold">{t(locale, 'passkeysTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'passkeySectionDesc')}</p>
        </div>
      </div>

      {#if passkeysSupported}
        <button
          type="button"
          class="btn btn-secondary btn-sm shrink-0"
          onclick={() => { passkeyError = ''; newPasskeyName = ''; passkeyDialog?.showModal(); }}
        >
          <Plus size={15} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'passkeyAddBtn')}</span>
        </button>
      {/if}
    </div>

    {#if !passkeysSupported}
      <p class="text-xs" style="color: var(--ink-muted)">{t(locale, 'passkeyNotSupported')}</p>
    {:else if passkeys.length === 0}
      <p class="text-sm pt-1" style="color: var(--ink-muted)">{t(locale, 'passkeysEmpty')}</p>
    {:else}
      <div class="divide-y border-t" style="border-color: var(--border)">
        {#each passkeys as pk}
          <div class="py-3 last:pb-0 flex items-center justify-between gap-3">
            <div class="min-w-0 space-y-0.5">
              <div class="text-sm font-semibold truncate">{pk.name}</div>
              <div class="text-xs tabular-nums" style="color: var(--ink-muted)">
                {t(locale, 'passkeyCreatedLabel')}: {formatTimestamp(pk.created_at, locale)} ·
                {t(locale, 'passkeyLastUsedLabel')}: {pk.last_used_at ? formatTimestamp(pk.last_used_at, locale) : t(locale, 'passkeyNeverUsed')}
              </div>
            </div>
            <div class="flex items-center gap-1.5 shrink-0">
              <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'edit')} onclick={() => renamePasskey(pk)}>
                <Pencil size={15} strokeWidth={1.85} aria-hidden="true" />
              </button>
              <button type="button" class="btn btn-danger-soft btn-icon" aria-label={t(locale, 'delete')} onclick={() => deletePasskey(pk.id)}>
                <Trash2 size={15} strokeWidth={1.85} aria-hidden="true" />
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </section>

  <!-- 4. SSO / OIDC (collapsed by default) -->
  <section class="settings-section space-y-4">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex items-start gap-3 min-w-0 max-w-xl">
        <span class="brand-mark w-10 h-10 rounded-xl shrink-0" aria-hidden="true">
          <ShieldCheck size={18} strokeWidth={1.85} />
        </span>
        <div class="space-y-0.5 min-w-0">
          <h2 class="text-base font-semibold">{t(locale, 'oidcTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">
            {#if oidcCfg.enabled && oidcCfg.provider_name}
              {oidcCfg.provider_name}{oidcCfg.linked_subject ? ` · ${oidcCfg.linked_subject}` : ''}
            {:else}
              {t(locale, 'oidcSectionDesc')}
            {/if}
          </p>
          <p class="text-xs pt-0.5" style="color: {oidcCfg.enabled ? 'var(--safe)' : 'var(--ink-muted)'}">
            {oidcCfg.enabled ? t(locale, 'active') : t(locale, 'notConfigured')}
          </p>
        </div>
      </div>
    </div>

    <details class="disclosure" bind:open={oidcOpen}>
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{oidcOpen ? t(locale, 'hideConfigBtn') : oidcCfg.issuer_url ? t(locale, 'editConfigBtn') : t(locale, 'configureBtn')}</span>
      </summary>
      <form class="disclosure-body pt-4 space-y-4" onsubmit={saveOidc}>
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'oidcDesc')}</p>

        {#if oidcError}
          <AlertBanner kind="error" message={oidcError} {locale} onDismiss={() => (oidcError = '')} />
        {/if}
        {#if oidcFeedback}
          <AlertBanner kind="success" message={oidcFeedback} {locale} onDismiss={() => (oidcFeedback = '')} />
        {/if}

        <ToggleSwitch bind:checked={oidcCfg.enabled} label={t(locale, 'active')} />

        <div class="card-muted space-y-1.5">
          <div class="flex items-center justify-between gap-2">
            <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'oidcRedirectUri')}</span>
            <CopyButton text={oidcCfg.redirect_uri} {locale} />
          </div>
          <div class="font-mono text-xs break-all select-all">{oidcCfg.redirect_uri}</div>
        </div>

        <div class="grid gap-3.5 sm:grid-cols-2">
          <div>
            <label for="oidc-prov" class="field-label">{t(locale, 'oidcProviderName')}</label>
            <input id="oidc-prov" type="text" bind:value={oidcCfg.provider_name} placeholder="Pocket ID" />
          </div>
          <div>
            <label for="oidc-scopes" class="field-label">{t(locale, 'oidcScopes')}</label>
            <input id="oidc-scopes" type="text" bind:value={oidcCfg.scopes} placeholder="openid email profile" />
          </div>
          <div class="sm:col-span-2">
            <label for="oidc-iss" class="field-label">{t(locale, 'oidcIssuerUrl')}</label>
            <input id="oidc-iss" type="url" autocorrect="off" autocapitalize="none" bind:value={oidcCfg.issuer_url} placeholder="https://auth.example.com" />
          </div>
          <div>
            <label for="oidc-cid" class="field-label">{t(locale, 'oidcClientId')}</label>
            <input id="oidc-cid" type="text" autocorrect="off" autocapitalize="none" bind:value={oidcCfg.client_id} />
          </div>
          <div>
            <label for="oidc-csec" class="field-label">
              {t(locale, 'oidcClientSecret')} {oidcCfg.has_client_secret ? `(${t(locale, 'smtpSavedPw')})` : ''}
            </label>
            <PasswordInput id="oidc-csec" placeholder={oidcCfg.has_client_secret ? '••••••••' : ''} {locale} bind:value={oidcCfg.client_secret} />
          </div>
        </div>

        <ToggleSwitch bind:checked={oidcCfg.allow_email_match} label={t(locale, 'oidcAllowEmailMatch')} />

        <div class="card-muted flex flex-wrap items-center justify-between gap-2 text-xs">
          <div>
            <span style="color: var(--ink-muted)">{t(locale, 'oidcLinkedLabel')}: </span>
            <strong>{oidcCfg.linked_subject ?? t(locale, 'oidcNotLinked')}</strong>
          </div>
          {#if oidcCfg.linked_subject}
            <button type="button" class="btn btn-danger-soft btn-sm" disabled={oidcBusy} onclick={unlinkOidc}>
              <Unlink size={14} strokeWidth={1.85} aria-hidden="true" />
              <span>{t(locale, 'oidcUnlinkBtn')}</span>
            </button>
          {/if}
        </div>

        <div class="flex flex-col sm:flex-row sm:flex-wrap gap-2.5 pt-2 border-t justify-end" style="border-color: var(--border)">
          <button type="button" class="btn btn-secondary btn-sm w-full sm:w-auto" disabled={oidcBusy} onclick={testOidc}>
            {t(locale, 'oidcTestDiscovery')}
          </button>
          <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={oidcBusy}>{t(locale, 'save')}</button>
        </div>
      </form>
    </details>
  </section>
</div>

<!-- 2FA Setup Dialog -->
<dialog bind:this={totpDialog} {@attach modalDialog({ lightDismiss: false })} class="dialog-wide" aria-labelledby="totp-dlg-title">
  <div class="dialog-header">
    <h1 id="totp-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'twoFactorTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(totpDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  {#if totpData}
    <form class="dialog-form" onsubmit={confirmTotp}>
      <div class="dialog-body">
        <div class="grid gap-6 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.25fr)] items-start">
          <div class="space-y-4">
            <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'scanQrHint')}</p>
            <div class="flex justify-center bg-white p-3.5 rounded-2xl border mx-auto w-fit" style="border-color: var(--border)">
              <img src="data:image/png;base64,{totpData.qr_png_base64}" alt="QR code" class="w-40 h-40" />
            </div>
            <div class="card-muted space-y-1.5">
              <div class="flex items-center justify-between gap-2">
                <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'manualKeyLabel')}</span>
                <CopyButton text={totpData.secret_base32} {locale} />
              </div>
              <div class="font-mono text-xs break-all select-all">{totpData.secret_base32}</div>
            </div>
          </div>

          <div class="space-y-4">
            <div class="card-muted space-y-2.5">
              <div class="flex items-center justify-between gap-2">
                <div>
                  <p class="text-xs font-semibold">{t(locale, 'recoveryCodesTitle')}</p>
                  <p class="text-xs" style="color: var(--ink-muted)">{t(locale, 'recoveryCodesHint')}</p>
                </div>
                <CopyButton text={totpData.recovery_codes.join('\n')} {locale} />
              </div>
              <div class="grid grid-cols-2 gap-1.5 text-xs font-mono">
                {#each totpData.recovery_codes as c}
                  <span class="px-2.5 py-1.5 rounded-lg select-all text-center" style="background-color: var(--card)">{c}</span>
                {/each}
              </div>
            </div>

            {#if totpError}
              <AlertBanner kind="error" message={totpError} {locale} onDismiss={() => (totpError = '')} />
            {/if}

            <div>
              <label for="totp-verify" class="field-label">{t(locale, 'totpCode')}</label>
              <p id="totp-verify-hint" class="field-hint mb-1.5 mt-0">{t(locale, 'totpFormatHint')}</p>
              <input
                id="totp-verify"
                type="text"
                inputmode="numeric"
                autocomplete="one-time-code"
                pattern={"[0-9]{6}"}
                maxlength="12"
                placeholder="000000"
                aria-describedby="totp-verify-hint"
                class="tabular-nums tracking-widest text-center text-lg font-mono"
                required
                bind:value={totpConfirmCode}
                oninput={() => (totpConfirmCode = totpConfirmCode.replace(/\D/g, '').slice(0, 6))}
              />
            </div>
          </div>
        </div>
      </div>

      <div class="dialog-footer">
        <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(totpDialog)}>{t(locale, 'cancel')}</button>
        <button type="submit" class="btn btn-primary w-full sm:w-auto">{t(locale, 'verifyAndEnable')}</button>
      </div>
    </form>
  {/if}
</dialog>

<!-- Disable 2FA Dialog -->
<dialog bind:this={disableDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="disable-totp-title">
  <div class="dialog-header">
    <h1 id="disable-totp-title" class="text-lg sm:text-xl font-bold">{t(locale, 'disable2faTitle')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(disableDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={submitDisableTotp}>
    <div class="dialog-body space-y-4">
      {#if disableError}
        <AlertBanner kind="error" message={disableError} {locale} onDismiss={() => (disableError = '')} />
      {/if}

      <div class="grid gap-4 sm:grid-cols-2 items-end">
        <div>
          <label for="dis-pw" class="field-label">{t(locale, 'password')}</label>
          <PasswordInput id="dis-pw" autocomplete="current-password" required {locale} bind:value={disablePw} />
        </div>
        <div>
          <label for="dis-totp" class="field-label">{t(locale, 'totpCode')}</label>
          <input
            id="dis-totp"
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern={"[0-9]{6}"}
            maxlength="12"
            placeholder="000000"
            class="tabular-nums tracking-widest text-center text-lg font-mono"
            required
            bind:value={disableCode}
            oninput={() => (disableCode = disableCode.replace(/\D/g, '').slice(0, 6))}
          />
        </div>
      </div>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(disableDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-danger w-full sm:w-auto">{t(locale, 'disable2fa')}</button>
    </div>
  </form>
</dialog>

<!-- Register Passkey Dialog -->
<dialog bind:this={passkeyDialog} {@attach modalDialog()} class="dialog-compact" aria-labelledby="pk-dlg-title">
  <div class="dialog-header">
    <h1 id="pk-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'passkeyAddBtn')}</h1>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={() => closeDialog(passkeyDialog)}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={registerPasskey}>
    <div class="dialog-body space-y-4">
      <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'passkeysDesc')}</p>
      {#if passkeyError}
        <AlertBanner kind="error" message={passkeyError} {locale} onDismiss={() => (passkeyError = '')} />
      {/if}
      <div>
        <label for="pk-name" class="field-label">{t(locale, 'passkeyNameLabel')}</label>
        <input id="pk-name" type="text" maxlength="64" required placeholder={t(locale, 'passkeyNamePlaceholder')} bind:value={newPasskeyName} />
      </div>
    </div>
    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(passkeyDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={passkeyBusy}>
        <KeyRound size={16} strokeWidth={1.85} aria-hidden="true" />
        <span>{passkeyBusy ? t(locale, 'loading') : t(locale, 'passkeyAddBtn')}</span>
      </button>
    </div>
  </form>
</dialog>
