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

<div role="tabpanel" aria-labelledby="settings-tab-profile" class="space-y-5">
  <form class="settings-section space-y-6" onsubmit={submitProfile}>
    <div class="flex items-center gap-4 pb-4 border-b" style="border-color: var(--border)">
      <span class="avatar w-12 h-12 text-base" aria-hidden="true">{initials(owner?.username ?? 'U')}</span>
      <div class="min-w-0">
        <h2 class="text-base font-semibold truncate">{owner?.username ?? t(locale, 'profileTitle')}</h2>
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'profileDesc')}</p>
      </div>
    </div>

    {#if profError}
      <AlertBanner kind="error" message={profError} {locale} onDismiss={() => (profError = '')} />
    {/if}

    <div class="grid gap-4 sm:grid-cols-2 items-start">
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
      <div class="sm:col-span-2">
        <label for="prof-lang" class="field-label">{t(locale, 'language')}</label>
        <select id="prof-lang" bind:value={profLocale}>
          {#each SUPPORTED_LOCALES as item}
            <option value={item.code}>{item.nativeName}</option>
          {/each}
        </select>
        <span class="field-hint">{t(locale, 'languageHint')}</span>
      </div>
    </div>

    <div class="flex justify-end pt-2 border-t" style="border-color: var(--border)">
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        {busy ? t(locale, 'saving') : t(locale, 'save')}
      </button>
    </div>
  </form>

  <section class="settings-section space-y-5" style="background-color: var(--surface-elevated)">
    <div class="space-y-1">
      <h2 class="text-base font-semibold">{t(locale, 'accountSummaryTitle')}</h2>
    </div>

    <dl class="space-y-3 text-sm border-t pt-4" style="border-color: var(--border)">
      <div class="flex items-center justify-between gap-2">
        <dt style="color: var(--ink-muted)">{t(locale, 'username')}</dt>
        <dd class="font-semibold truncate">{owner?.username ?? '—'}</dd>
      </div>
      <div class="flex items-center justify-between gap-2">
        <dt style="color: var(--ink-muted)">{t(locale, 'activeLanguageLabel')}</dt>
        <dd class="font-semibold">{localeNativeName(owner?.locale ?? locale)}</dd>
      </div>
      <div class="flex items-center justify-between gap-2">
        <dt style="color: var(--ink-muted)">{t(locale, 'twoFactorTitle')}</dt>
        <dd>
          <span class="pill py-0 px-2.5 text-xs {owner?.totp_enabled ? 'pill-safe' : 'pill-warn'}">
            {owner?.totp_enabled ? t(locale, 'twoFactorEnabled') : t(locale, 'twoFactorDisabled')}
          </span>
        </dd>
      </div>
      {#if owner?.totp_enabled}
        <div class="flex items-center justify-between gap-2">
          <dt style="color: var(--ink-muted)">{t(locale, 'recoveryCodesLeft')}</dt>
          <dd class="font-semibold tabular-nums">{owner.recovery_codes_remaining}</dd>
        </div>
      {/if}
    </dl>

    <div class="space-y-2 pt-3 border-t" style="border-color: var(--border)">
      <p class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'themeLabel')}</p>
      <ThemeSwitcher {locale} />
    </div>

    <div class="flex flex-col sm:flex-row gap-2.5 pt-2 border-t" style="border-color: var(--border)">
      <button type="button" class="btn btn-secondary btn-sm flex-1" onclick={() => onSelectTab('security')}>
        <ShieldCheck size={16} strokeWidth={1.85} aria-hidden="true" />
        <span>{t(locale, 'manageSecurity')}</span>
      </button>
      <button type="button" class="btn btn-secondary btn-sm flex-1" onclick={onOpenKit}>
        <Download size={16} strokeWidth={1.85} aria-hidden="true" />
        <span>{t(locale, 'kitExportBtn')}</span>
      </button>
    </div>
  </section>
</div>
