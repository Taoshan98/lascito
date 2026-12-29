<script lang="ts">
  import { onMount } from 'svelte';
  import { Monitor, Moon, Sun } from '@lucide/svelte';
  import { t, type Locale } from '../lib/i18n';
  import { applyTheme, getStoredTheme, subscribeThemeSync, type ThemePreference } from '../lib/theme';

  let {
    locale,
    compact = false,
    iconOnly = false,
  }: {
    locale: Locale;
    compact?: boolean;
    iconOnly?: boolean;
  } = $props();

  let pref = $state<ThemePreference>(getStoredTheme());
  let hideLabels = $derived(compact || iconOnly);
  let iconSize = $derived(iconOnly ? 17 : compact ? 15 : 16);

  onMount(() => {
    return subscribeThemeSync((next) => {
      pref = next;
    });
  });

  function select(next: ThemePreference) {
    pref = next;
    applyTheme(next);
  }
</script>

<div
  class="theme-switcher {compact ? 'theme-switcher-compact' : ''}"
  role="group"
  aria-label={t(locale, 'themeLabel')}
>
  <button
    type="button"
    class="theme-btn"
    aria-pressed={pref === 'system'}
    aria-label={t(locale, 'themeSystem')}
    title={t(locale, 'themeSystem')}
    onclick={() => select('system')}
  >
    <Monitor size={iconSize} strokeWidth={1.9} class="shrink-0" aria-hidden="true" />
    {#if !hideLabels}<span>{t(locale, 'themeSystem')}</span>{/if}
  </button>
  <button
    type="button"
    class="theme-btn"
    aria-pressed={pref === 'light'}
    aria-label={t(locale, 'themeLight')}
    title={t(locale, 'themeLight')}
    onclick={() => select('light')}
  >
    <Sun size={iconSize} strokeWidth={1.9} class="shrink-0" aria-hidden="true" />
    {#if !hideLabels}<span>{t(locale, 'themeLight')}</span>{/if}
  </button>
  <button
    type="button"
    class="theme-btn"
    aria-pressed={pref === 'dark'}
    aria-label={t(locale, 'themeDark')}
    title={t(locale, 'themeDark')}
    onclick={() => select('dark')}
  >
    <Moon size={iconSize} strokeWidth={1.9} class="shrink-0" aria-hidden="true" />
    {#if !hideLabels}<span>{t(locale, 'themeDark')}</span>{/if}
  </button>
</div>
