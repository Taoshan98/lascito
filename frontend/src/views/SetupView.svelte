<script lang="ts">
  import { ChevronRight } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import LascitoLogo from '../components/LascitoLogo.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import ThemeSwitcher from '../components/ThemeSwitcher.svelte';
  import { apiFetch, setCsrfToken } from '../lib/api';
  import { applyHtmlLang, SUPPORTED_LOCALES, t, type Locale } from '../lib/i18n';

  let { locale = $bindable<Locale>('it'), onComplete }: { locale: Locale; onComplete: () => void } = $props();

  let username = $state('owner');
  let email = $state('');
  let simulationEmail = $state('');
  let password = $state('');
  let error = $state('');
  let busy = $state(false);

  async function handleSubmit(e: SubmitEvent) {
    e.preventDefault();
    error = '';
    busy = true;
    try {
      const res = await apiFetch<{ csrf_token: string; locale: Locale }>('/auth/setup', {
        method: 'POST',
        body: JSON.stringify({
          username,
          email,
          simulation_email: simulationEmail || email,
          password,
          locale,
        }),
      });
      setCsrfToken(res.csrf_token);
      locale = res.locale;
      applyHtmlLang(locale);
      onComplete();
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  function setLocale(next: Locale) {
    locale = next;
    applyHtmlLang(next);
  }
</script>

<main class="auth-backdrop min-h-dvh flex items-center justify-center px-4 py-8 sm:py-12">
  <div class="w-full max-w-lg space-y-6">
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
          <label for="setup-lang" class="visually-hidden">{t(locale, 'language')}</label>
          <select
            id="setup-lang"
            aria-label={t(locale, 'language')}
            value={locale}
            onchange={(e) => setLocale((e.currentTarget as HTMLSelectElement).value as Locale)}
          >
            {#each SUPPORTED_LOCALES as item}
              <option value={item.code}>{item.nativeName}</option>
            {/each}
          </select>
        </div>
      </div>
    </div>

    <div class="card p-5 sm:p-8 space-y-6">
      <div class="space-y-1.5">
        <h1 class="text-2xl font-bold">{t(locale, 'setupTitle')}</h1>
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'setupDesc')}</p>
      </div>

      {#if error}
        <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
      {/if}

      <form class="space-y-4" onsubmit={handleSubmit}>
        <div>
          <label for="setup-user" class="field-label">{t(locale, 'username')}</label>
          <input
            id="setup-user"
            name="username"
            type="text"
            autocomplete="username"
            autocorrect="off"
            autocapitalize="none"
            spellcheck="false"
            minlength="2"
            required
            bind:value={username}
          />
        </div>

        <div>
          <label for="setup-email" class="field-label">{t(locale, 'email')}</label>
          <input
            id="setup-email"
            name="email"
            type="email"
            autocomplete="email"
            autocorrect="off"
            autocapitalize="none"
            required
            bind:value={email}
          />
        </div>

        <div>
          <label for="setup-pw" class="field-label">{t(locale, 'password')}</label>
          <PasswordInput
            id="setup-pw"
            name="password"
            autocomplete="new-password"
            minlength={10}
            ariaDescribedby="pw-hint"
            required
            {locale}
            bind:value={password}
          />
          <span id="pw-hint" class="field-hint">{t(locale, 'passwordHint')}</span>
        </div>

        <details class="disclosure">
          <summary>
            <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
            <span>{t(locale, 'simEmail')} ({t(locale, 'optional')})</span>
          </summary>
          <div class="disclosure-body pt-3">
            <label for="setup-sim-email" class="field-label">{t(locale, 'simEmail')}</label>
            <input
              id="setup-sim-email"
              name="simulation_email"
              type="email"
              placeholder={email || 'you@example.com'}
              bind:value={simulationEmail}
            />
            <span class="field-hint">{t(locale, 'simEmailHint')}</span>
          </div>
        </details>

        <button type="submit" class="btn btn-primary w-full mt-2" disabled={busy}>
          {busy ? t(locale, 'loading') : t(locale, 'createAccount')}
        </button>
      </form>
    </div>
  </div>
</main>
