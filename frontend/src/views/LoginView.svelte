<script lang="ts">
  import { onDestroy, onMount, tick } from 'svelte';
  import { ArrowLeft, KeyRound, ShieldCheck } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import LascitoLogo from '../components/LascitoLogo.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import ThemeSwitcher from '../components/ThemeSwitcher.svelte';
  import { ApiError, apiFetch, setCsrfToken } from '../lib/api';
  import { SUPPORTED_LOCALES, t, tf, type Locale } from '../lib/i18n';
  import {
    detectPasskeyCapabilities,
    parseRequestOptions,
    serializeAuthenticationCredential,
    signalUnknownCredential,
  } from '../lib/webauthn';

  let {
    locale,
    totpRequired = false,
    passkeysEnabled = false,
    oidcEnabled = false,
    oidcProviderName = 'SSO',
    onLocaleChange,
    onLogin,
  }: {
    locale: Locale;
    totpRequired?: boolean;
    passkeysEnabled?: boolean;
    oidcEnabled?: boolean;
    oidcProviderName?: string;
    onLocaleChange: (next: Locale) => void;
    onLogin: () => void;
  } = $props();

  let webauthnSupported = $state(false);
  let conditionalAbort: AbortController | null = null;

  function oidcErrorMessage(code: string): string {
    switch (code) {
      case 'disabled':
        return t(locale, 'oidcErrorDisabled');
      case 'discovery_failed':
        return t(locale, 'oidcErrorDiscovery');
      case 'expired_state':
      case 'invalid_state':
      case 'missing_state':
        return t(locale, 'oidcErrorState');
      case 'invalid_token':
      case 'missing_id_token':
        return t(locale, 'oidcErrorToken');
      case 'unauthorized':
        return t(locale, 'oidcErrorUnauthorized');
      default:
        return t(locale, 'oidcErrorGeneric');
    }
  }

  function stopConditionalUi() {
    conditionalAbort?.abort();
    conditionalAbort = null;
  }

  async function finishPasskeyAssertion(
    challengeId: string,
    rpId: string,
    cred: PublicKeyCredential,
  ) {
    const serialized = serializeAuthenticationCredential(cred);
    try {
      const res = await apiFetch<{ csrf_token?: string }>('/auth/passkeys/login/finish', {
        method: 'POST',
        body: JSON.stringify({ challenge_id: challengeId, credential: serialized }),
      });
      if (res.csrf_token) setCsrfToken(res.csrf_token);
      onLogin();
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        void signalUnknownCredential(rpId, cred.id);
      }
      throw err;
    }
  }

  async function loginWithPasskey() {
    stopConditionalUi();
    error = '';
    busy = true;
    try {
      const start = await apiFetch<{
        challenge_id: string;
        publicKey: Record<string, unknown>;
      }>('/auth/passkeys/login/start', { method: 'POST' });
      const rpId = String(start.publicKey.rpId ?? window.location.hostname);
      const cred = (await navigator.credentials.get({
        publicKey: parseRequestOptions(start.publicKey),
      })) as PublicKeyCredential | null;
      if (!cred) {
        error = t(locale, 'passkeyFailed');
        return;
      }
      await finishPasskeyAssertion(start.challenge_id, rpId, cred);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      error = err instanceof Error ? err.message : t(locale, 'passkeyFailed');
    } finally {
      busy = false;
    }
  }

  onMount(() => {
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const oidcErr = params.get('oidc_error');
      if (oidcErr) {
        error = oidcErrorMessage(oidcErr);
        params.delete('oidc_error');
        const nextSearch = params.toString();
        window.history.replaceState({}, '', window.location.pathname + (nextSearch ? `?${nextSearch}` : ''));
      }
    }

    void (async () => {
      const caps = await detectPasskeyCapabilities();
      webauthnSupported = caps.supported;
      if (passkeysEnabled && caps.supported && caps.conditionalMediation && step === 1) {
        conditionalAbort = new AbortController();
        try {
          const start = await apiFetch<{
            challenge_id: string;
            publicKey: Record<string, unknown>;
          }>('/auth/passkeys/login/start', { method: 'POST' });
          const rpId = String(start.publicKey.rpId ?? window.location.hostname);
          const cred = (await navigator.credentials.get({
            publicKey: parseRequestOptions(start.publicKey),
            mediation: 'conditional',
            signal: conditionalAbort.signal,
          })) as PublicKeyCredential | null;
          if (cred) {
            busy = true;
            await finishPasskeyAssertion(start.challenge_id, rpId, cred);
          }
        } catch {
          // Conditional UI silently aborts on cancellation or fallback to password
        } finally {
          busy = false;
        }
      }
    })();
  });

  onDestroy(stopConditionalUi);

  let username = $state('');
  let password = $state('');
  let totpCode = $state('');
  let step = $state<1 | 2>(1);
  let challengeToken = $state('');
  let otpInputEl: HTMLInputElement | undefined = $state();
  let error = $state('');
  let busy = $state(false);

  async function submitStep1(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const res = await apiFetch<{
        ok?: boolean;
        totp_required?: boolean;
        login_challenge_token?: string;
        csrf_token?: string;
      }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });
      if (res.totp_required && res.login_challenge_token) {
        challengeToken = res.login_challenge_token;
        password = '';
        totpCode = '';
        step = 2;
        await tick();
        otpInputEl?.focus();
        return;
      }
      if (res.csrf_token) {
        setCsrfToken(res.csrf_token);
        onLogin();
      }
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function verifyOtp() {
    if (busy || totpCode.length !== 6 || !challengeToken) return;
    error = '';
    busy = true;
    try {
      const res = await apiFetch<{ csrf_token: string }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          login_challenge_token: challengeToken,
          totp_code: totpCode,
        }),
      });
      setCsrfToken(res.csrf_token);
      challengeToken = '';
      onLogin();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
      totpCode = '';
      await tick();
      otpInputEl?.focus();
    } finally {
      busy = false;
    }
  }

  async function submitStep2(e: SubmitEvent) {
    e.preventDefault();
    await verifyOtp();
  }

  function handleOtpInput(raw: string) {
    totpCode = raw.replace(/\D/g, '').slice(0, 6);
    if (totpCode.length === 6) {
      void verifyOtp();
    }
  }

  function handleOtpPaste(e: ClipboardEvent) {
    const pasted = e.clipboardData?.getData('text') ?? '';
    const digits = pasted.replace(/\D/g, '').slice(0, 6);
    if (digits.length > 0) {
      e.preventDefault();
      handleOtpInput(digits);
    }
  }

  function backToStep1() {
    step = 1;
    challengeToken = '';
    totpCode = '';
    error = '';
  }
</script>

<main class="auth-backdrop min-h-dvh flex items-center justify-center px-4 py-8 sm:py-12">
  <div class="w-full max-w-md space-y-6">
    <div class="flex items-center justify-between gap-2">
      <div class="inline-flex items-center gap-2.5 text-lg font-bold tracking-tight">
        <span class="brand-mark">
          <LascitoLogo size={20} />
        </span>
        <span>{t(locale, 'brand')}</span>
      </div>
      <div class="flex items-center gap-2">
        <ThemeSwitcher {locale} compact />
        <div class="w-32">
          <label for="login-lang" class="visually-hidden">{t(locale, 'language')}</label>
          <select
            id="login-lang"
            aria-label={t(locale, 'language')}
            value={locale}
            onchange={(e) => onLocaleChange((e.currentTarget as HTMLSelectElement).value as Locale)}
          >
            {#each SUPPORTED_LOCALES as item}
              <option value={item.code}>{item.nativeName}</option>
            {/each}
          </select>
        </div>
      </div>
    </div>

    <div class="card p-6 sm:p-8 space-y-6">
      <div class="space-y-1.5">
        <h1 id="login-heading" class="text-2xl font-bold">
          {step === 2 ? t(locale, 'loginStep2Title') : t(locale, 'loginTitle')}
        </h1>
        <p id="login-desc" class="text-sm" style="color: var(--ink-muted)">
          {step === 2 ? t(locale, 'loginStep2Desc') : t(locale, 'tagline')}
        </p>
      </div>

      {#if error}
        <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
      {/if}

      {#if step === 1}
        <form class="space-y-4" onsubmit={submitStep1}>
          <div>
            <label for="login-user" class="field-label">{t(locale, 'username')}</label>
            <!-- svelte-ignore a11y_autofocus -->
            <input
              id="login-user"
              name="username"
              type="text"
              autocomplete="username webauthn"
              aria-describedby="login-desc"
              autocorrect="off"
              autocapitalize="none"
              spellcheck="false"
              autofocus
              required
              bind:value={username}
            />
          </div>

          <div>
            <label for="login-pw" class="field-label">{t(locale, 'password')}</label>
            <PasswordInput
              id="login-pw"
              name="password"
              autocomplete="current-password"
              required
              {locale}
              bind:value={password}
            />
          </div>

          <button type="submit" class="btn btn-primary w-full mt-2" disabled={busy}>
            {busy ? t(locale, 'loading') : t(locale, 'loginBtn')}
          </button>
          {#if totpRequired}
            <p class="text-xs text-center m-0" style="color: var(--ink-muted)">
              {t(locale, 'loginStep2Title')}
            </p>
          {/if}
        </form>

        {#if (passkeysEnabled && webauthnSupported) || oidcEnabled}
          <div class="space-y-3 pt-1">
            <div class="flex items-center gap-3 text-xs" style="color: var(--ink-muted)">
              <span class="h-px flex-1" style="background-color: var(--border)"></span>
              <span>{t(locale, 'authOrDivider')}</span>
              <span class="h-px flex-1" style="background-color: var(--border)"></span>
            </div>

            <div class="grid gap-2.5">
              {#if passkeysEnabled && webauthnSupported}
                <button type="button" class="btn btn-secondary w-full" disabled={busy} onclick={loginWithPasskey}>
                  <KeyRound size={17} strokeWidth={1.9} aria-hidden="true" />
                  <span>{t(locale, 'signInWithPasskey')}</span>
                </button>
              {/if}
              {#if oidcEnabled}
                <a href="/api/v1/auth/oidc/start" class="btn btn-secondary w-full">
                  <ShieldCheck size={17} strokeWidth={1.9} aria-hidden="true" />
                  <span>{tf(locale, 'signInWithProvider', { provider: oidcProviderName })}</span>
                </a>
              {/if}
            </div>
          </div>
        {/if}
      {:else}
        <form class="space-y-4" onsubmit={submitStep2}>
          <div>
            <label for="login-totp" class="field-label">{t(locale, 'totpCode')}</label>
            <p id="login-totp-hint" class="field-hint mb-1.5 mt-0">{t(locale, 'totpFormatHint')}</p>
            <input
              bind:this={otpInputEl}
              id="login-totp"
              name="totp_code"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              pattern={"[0-9]{6}"}
              maxlength="12"
              placeholder="000000"
              aria-describedby="login-totp-hint"
              class="tabular-nums tracking-[0.35em] text-center text-2xl font-mono"
              required
              value={totpCode}
              oninput={(e) => handleOtpInput((e.currentTarget as HTMLInputElement).value)}
              onpaste={handleOtpPaste}
            />
          </div>

          <div class="flex flex-col gap-2 pt-1">
            <button type="submit" class="btn btn-primary w-full" disabled={busy || totpCode.length !== 6}>
              {busy ? t(locale, 'loading') : t(locale, 'loginVerifyBtn')}
            </button>
            <button type="button" class="btn btn-ghost w-full" disabled={busy} onclick={backToStep1}>
              <ArrowLeft size={16} strokeWidth={1.9} aria-hidden="true" />
              <span>{t(locale, 'loginBackBtn')}</span>
            </button>
          </div>
        </form>
      {/if}
    </div>
  </div>
</main>
