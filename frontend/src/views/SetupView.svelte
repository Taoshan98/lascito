<script lang="ts">
  import { apiFetch, setCsrfToken } from '../lib/api';
  import { applyHtmlLang, t, type Locale } from '../lib/i18n';

  let { locale = $bindable<Locale>('it'), onComplete }: { locale: Locale; onComplete: () => void } = $props();

  let username = $state('owner');
  let email = $state('');
  let simulationEmail = $state('');
  let password = $state('');
  let showPw = $state(false);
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
</script>

<main class="max-w-lg mx-auto px-4 py-12">
  <div class="card space-y-5">
    <div class="space-y-1">
      <div class="flex items-center justify-between gap-2">
        <h1 class="text-2xl font-bold tracking-tight">{t(locale, 'setupTitle')}</h1>
        <select
          aria-label={t(locale, 'language')}
          class="!w-auto"
          bind:value={locale}
          onchange={() => applyHtmlLang(locale)}
        >
          <option value="it">IT</option>
          <option value="en">EN</option>
        </select>
      </div>
      <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'setupDesc')}</p>
    </div>

    {#if error}
      <div role="alert" class="rounded-lg border px-4 py-3 text-sm" style="border-color: var(--danger); color: var(--danger)">
        {error}
      </div>
    {/if}

    <form class="space-y-4" onsubmit={handleSubmit}>
      <div>
        <label for="setup-user" class="block font-medium mb-1">{t(locale, 'username')}</label>
        <input id="setup-user" name="username" type="text" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false" minlength="2" required bind:value={username} />
      </div>

      <div>
        <label for="setup-email" class="block font-medium mb-1">{t(locale, 'email')}</label>
        <input id="setup-email" name="email" type="email" autocomplete="email" autocorrect="off" autocapitalize="none" required bind:value={email} />
      </div>

      <div>
        <label for="setup-sim-email" class="block font-medium mb-1">{t(locale, 'simEmail')}</label>
        <input id="setup-sim-email" name="simulation_email" type="email" placeholder={email || 'you@example.com'} bind:value={simulationEmail} />
        <p class="text-xs mt-1" style="color: var(--ink-muted)">
          {locale === 'it'
            ? 'Le email in modalità Simulazione verranno inviate esclusivamente a questo indirizzo.'
            : 'Dry-run simulation emails will be delivered exclusively to this address.'}
        </p>
      </div>

      <div>
        <label for="setup-pw" class="block font-medium mb-1">{t(locale, 'password')}</label>
        <div class="flex gap-2">
          <input
            id="setup-pw"
            name="password"
            type={showPw ? 'text' : 'password'}
            autocomplete="new-password"
            minlength="10"
            aria-describedby="pw-hint"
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
        <p id="pw-hint" class="text-xs mt-1" style="color: var(--ink-muted)">
          {locale === 'it' ? 'Minimo 10 caratteri. Cifrata con Argon2id.' : 'Minimum 10 characters. Hashed with Argon2id.'}
        </p>
      </div>

      <button type="submit" class="btn btn-primary w-full" disabled={busy}>
        {busy ? t(locale, 'loading') : t(locale, 'createAccount')}
      </button>
    </form>
  </div>
</main>
