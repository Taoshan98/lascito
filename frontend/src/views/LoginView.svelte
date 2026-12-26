<script lang="ts">
  import { apiFetch, setCsrfToken } from '../lib/api';
  import { t, type Locale } from '../lib/i18n';

  let {
    locale,
    totpRequired = false,
    onLogin,
  }: { locale: Locale; totpRequired: boolean; onLogin: () => void } = $props();

  let username = $state('');
  let password = $state('');
  let totpCode = $state('');
  let showPw = $state(false);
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

<main class="max-w-md mx-auto px-4 py-14">
  <div class="card space-y-5">
    <div>
      <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'loginTitle')}</h1>
      <p class="text-sm mt-1" style="color: var(--ink-muted)">{t(locale, 'tagline')}</p>
    </div>

    {#if error}
      <div role="alert" class="rounded-lg border px-4 py-3 text-sm" style="border-color: var(--danger); color: var(--danger)">
        {error}
      </div>
    {/if}

    <form class="space-y-4" onsubmit={handleSubmit}>
      <div>
        <label for="login-user" class="block font-medium mb-1">{t(locale, 'username')}</label>
        <input id="login-user" name="username" type="text" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" required bind:value={username} />
      </div>

      <div>
        <label for="login-pw" class="block font-medium mb-1">{t(locale, 'password')}</label>
        <div class="flex gap-2">
          <input
            id="login-pw"
            name="password"
            type={showPw ? 'text' : 'password'}
            autocomplete="current-password"
            required
            bind:value={password}
          />
          <button
            type="button"
            class="btn btn-secondary shrink-0"
            aria-pressed={showPw}
            onclick={() => (showPw = !showPw)}
          >
            {showPw ? (locale === 'it' ? 'Nascondi' : 'Hide') : (locale === 'it' ? 'Mostra' : 'Show')}
          </button>
        </div>
      </div>

      {#if totpRequired}
        <div>
          <label for="login-totp" class="block font-medium mb-1">{t(locale, 'totpCode')}</label>
          <input
            id="login-totp"
            name="totp_code"
            type="text"
            inputmode="numeric"
            autocomplete="one-time-code"
            pattern="\d{6}"
            maxlength="6"
            required
            bind:value={totpCode}
          />
        </div>
      {/if}

      <button type="submit" class="btn btn-primary w-full" disabled={busy}>
        {busy ? t(locale, 'loading') : t(locale, 'loginBtn')}
      </button>
    </form>
  </div>
</main>
