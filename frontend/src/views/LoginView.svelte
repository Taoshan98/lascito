<script lang="ts">
  import { Feather } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch, setCsrfToken } from '../lib/api';
  import { SUPPORTED_LOCALES, t, type Locale } from '../lib/i18n';

  let {
    locale,
    totpRequired = false,
    onLocaleChange,
    onLogin,
  }: {
    locale: Locale;
    totpRequired: boolean;
    onLocaleChange: (next: Locale) => void;
    onLogin: () => void;
  } = $props();

  let username = $state('');
  let password = $state('');
  let totpCode = $state('');
  let error = $state('');
  let busy = $state(false);

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const res = await apiFetch<{ csrf_token: string }>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username,
          password,
          totp_code: totpRequired ? totpCode : undefined,
        }),
      });
      setCsrfToken(res.csrf_token);
      onLogin();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<main class="min-h-dvh flex items-center justify-center px-4 py-8 sm:py-12">
  <div class="w-full max-w-md space-y-6">
    <div class="flex items-center justify-between">
      <div class="inline-flex items-center gap-2.5 text-lg font-bold tracking-tight">
        <span class="brand-mark">
          <Feather size={18} strokeWidth={1.9} aria-hidden="true" />
        </span>
        <span>{t(locale, 'brand')}</span>
      </div>
      <div class="w-36">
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

    <div class="card p-5 sm:p-8 space-y-6">
      <div class="space-y-1.5">
        <h1 class="text-2xl font-bold">{t(locale, 'loginTitle')}</h1>
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'tagline')}</p>
      </div>

      {#if error}
        <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
      {/if}

      <form class="space-y-4" onsubmit={handleSubmit}>
        <div>
          <label for="login-user" class="field-label">{t(locale, 'username')}</label>
          <input
            id="login-user"
            name="username"
            type="text"
            autocomplete="username"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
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

        {#if totpRequired}
          <div>
            <label for="login-totp" class="field-label">{t(locale, 'totpCode')}</label>
            <p id="login-totp-hint" class="field-hint mb-1.5 mt-0">{t(locale, 'totpFormatHint')}</p>
            <input
              id="login-totp"
              name="totp_code"
              type="text"
              inputmode="numeric"
              autocomplete="one-time-code"
              pattern={"[0-9]{6}"}
              maxlength="12"
              placeholder="000000"
              aria-describedby="login-totp-hint"
              class="tabular-nums tracking-widest text-center text-lg font-mono"
              required
              bind:value={totpCode}
              oninput={() => (totpCode = totpCode.replace(/\D/g, '').slice(0, 6))}
            />
          </div>
        {/if}

        <button type="submit" class="btn btn-primary w-full mt-2" disabled={busy}>
          {busy ? t(locale, 'loading') : t(locale, 'loginBtn')}
        </button>
      </form>
    </div>
  </div>
</main>
