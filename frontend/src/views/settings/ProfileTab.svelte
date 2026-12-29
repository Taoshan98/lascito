<script lang="ts">
  import { Download, ShieldCheck } from '@lucide/svelte';
  import AlertBanner from '../../components/AlertBanner.svelte';
  import ThemeSwitcher from '../../components/ThemeSwitcher.svelte';
  import { apiFetch } from '../../lib/api';
  import { localeNativeName, SUPPORTED_LOCALES, t, type Locale } from '../../lib/i18n';
  import { initials } from '../../lib/labels';
  import { toast } from '../../lib/toast';
  import type { OwnerInfo, TabId } from './types';

  let {
    locale,
    owner,
    onLocaleChange,
    onAuthChange,
    onSaved,
    onSelectTab,
    onOpenKit,
  }: {
    locale: Locale;
    owner: OwnerInfo | null;
    onLocaleChange?: (next: Locale) => void;
    onAuthChange: () => void | Promise<void>;
    onSaved: () => void | Promise<void>;
    onSelectTab: (tab: TabId) => void;
    onOpenKit: () => void;
  } = $props();

  let profEmail = $state('');
  let profSimEmail = $state('');
  let profLocale = $state<Locale>('it');
  let profError = $state('');
  let profileHydrated = $state(false);
  let busy = $state(false);

  $effect(() => {
    if (owner && !profileHydrated) {
      profEmail = owner.email;
      profSimEmail = owner.simulation_email;
      profLocale = owner.locale;
      profileHydrated = true;
    }
  });

  async function submitProfile(e: SubmitEvent) {
    e.preventDefault();
    profError = '';
    busy = true;
    try {
      const res = await apiFetch<{ ok: boolean; locale: Locale }>('/auth/profile', {
        method: 'PUT',
        body: JSON.stringify({
          email: profEmail,
          simulation_email: profSimEmail,
          locale: profLocale,
        }),
      });
      onLocaleChange?.(res.locale);
      toast.success(t(res.locale, 'profileSaved'));
      await onAuthChange();
      await onSaved();
    } catch (err) {
      profError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<div role="tabpanel" aria-labelledby="settings-tab-profile">
  <form class="settings-panel" onsubmit={submitProfile}>
    <!-- Identity header -->
    <div class="settings-row flex flex-wrap items-center justify-between gap-4">
      <div class="flex items-center gap-4 min-w-0">
        <span class="avatar w-12 h-12 text-base" aria-hidden="true">{initials(owner?.username ?? 'U')}</span>
        <div class="min-w-0">
          <h2 class="text-lg font-semibold truncate">{owner?.username ?? t(locale, 'profileTitle')}</h2>
          <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'profileDesc')}</p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs" style="color: var(--ink-muted)">
        <span class="inline-flex items-center gap-1.5">
          <span class="status-dot {owner?.totp_enabled ? 'status-dot-safe' : 'status-dot-warn'}" aria-hidden="true"></span>
          <span>2FA: <strong style="color: var(--ink)">{owner?.totp_enabled ? t(locale, 'twoFactorEnabled') : t(locale, 'twoFactorDisabled')}</strong></span>
        </span>
        {#if owner?.totp_enabled}
          <span>
            {t(locale, 'recoveryCodesLeft')}: <strong class="tabular-nums" style="color: var(--ink)">{owner.recovery_codes_remaining}</strong>
          </span>
        {/if}
      </div>
    </div>

    <!-- Contacts & Language -->
    <div class="settings-row space-y-4">
      {#if profError}
        <AlertBanner kind="error" message={profError} {locale} onDismiss={() => (profError = '')} />
      {/if}

      <div class="grid gap-4 md:grid-cols-2 lg:grid-cols-3 items-start">
        <div>
          <label for="prof-email" class="field-label">{t(locale, 'email')}</label>
          <input id="prof-email" type="email" autocomplete="email" required bind:value={profEmail} />
          <span class="field-hint">{t(locale, 'ownerEmailHint')}</span>
        </div>
        <div>
          <label for="prof-sim-email" class="field-label">{t(locale, 'simEmail')}</label>
          <input id="prof-sim-email" type="email" required bind:value={profSimEmail} />
          <span class="field-hint">{t(locale, 'simEmailHint')}</span>
        </div>
        <div class="md:col-span-2 lg:col-span-1">
          <label for="prof-lang" class="field-label">{t(locale, 'language')}</label>
          <select id="prof-lang" bind:value={profLocale}>
            {#each SUPPORTED_LOCALES as item}
              <option value={item.code}>{item.nativeName}</option>
            {/each}
          </select>
          <span class="field-hint">{t(locale, 'languageHint')}</span>
        </div>
      </div>
    </div>

    <!-- Appearance -->
    <div class="settings-row flex flex-wrap items-center justify-between gap-4">
      <div class="space-y-0.5">
        <h3 class="text-sm font-semibold">{t(locale, 'themeLabel')}</h3>
        <p class="text-xs" style="color: var(--ink-muted)">
          {t(locale, 'activeLanguageLabel')}: {localeNativeName(owner?.locale ?? locale)}
        </p>
      </div>
      <div class="w-full sm:w-72">
        <ThemeSwitcher {locale} />
      </div>
    </div>

    <!-- Unified footer with shortcuts + Save -->
    <div class="settings-row flex flex-wrap items-center justify-between gap-3" style="background-color: var(--surface-elevated)">
      <div class="flex flex-wrap gap-2 w-full sm:w-auto">
        <button type="button" class="btn btn-secondary btn-sm flex-1 sm:flex-none" onclick={() => onSelectTab('security')}>
          <ShieldCheck size={15} strokeWidth={1.85} aria-hidden="true" />
          <span>{t(locale, 'manageSecurity')}</span>
        </button>
        <button type="button" class="btn btn-secondary btn-sm flex-1 sm:flex-none" onclick={onOpenKit}>
          <Download size={15} strokeWidth={1.85} aria-hidden="true" />
          <span>{t(locale, 'kitExportBtn')}</span>
        </button>
      </div>

      <button type="submit" class="btn btn-primary btn-sm w-full sm:w-auto" disabled={busy}>
        {busy ? t(locale, 'saving') : t(locale, 'save')}
      </button>
    </div>
  </form>
</div>
