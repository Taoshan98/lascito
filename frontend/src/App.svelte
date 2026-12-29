<script lang="ts">
  import { onMount } from 'svelte';
  import {
    HeartPulse,
    LogOut,
    PanelLeftClose,
    PanelLeftOpen,
    Play,
    Settings,
    ShieldCheck,
    Users,
  } from '@lucide/svelte';
  import LascitoLogo from './components/LascitoLogo.svelte';
  import ThemeSwitcher from './components/ThemeSwitcher.svelte';
  import ToastContainer from './components/ToastContainer.svelte';
  import { apiFetch, setCsrfToken } from './lib/api';
  import { clearSessionKeys } from './lib/sessionKeys';
  import { applyHtmlLang, getInitialLocale, t, type Locale } from './lib/i18n';
  import { initials } from './lib/labels';
  import SetupView from './views/SetupView.svelte';
  import LoginView from './views/LoginView.svelte';
  import DashboardView from './views/DashboardView.svelte';
  import RecipientsView from './views/RecipientsView.svelte';
  import RecipientEditorView from './views/RecipientEditorView.svelte';
  import LetterEditorView from './views/LetterEditorView.svelte';
  import HeartbeatsView from './views/HeartbeatsView.svelte';
  import SettingsView from './views/SettingsView.svelte';
  import SimulationView from './views/SimulationView.svelte';
  import RecipientPortalView from './views/RecipientPortalView.svelte';
  import GuardianView from './views/GuardianView.svelte';
  import InviteView from './views/InviteView.svelte';
  import QuickCheckinView from './views/QuickCheckinView.svelte';

  export interface OwnerInfo {
    username: string;
    email: string;
    simulation_email: string;
    totp_enabled: boolean;
    recovery_codes_remaining: number;
    locale: Locale;
  }

  let urlPath = $state(typeof window !== 'undefined' ? window.location.pathname : '/');
  let urlSearch = $state(typeof window !== 'undefined' ? window.location.search : '');
  let locale = $state<Locale>(getInitialLocale());
  let loading = $state(true);
  let initialized = $state(false);
  let authenticated = $state(false);
  let totpRequired = $state(false);
  let passkeysEnabled = $state(false);
  let oidcEnabled = $state(false);
  let oidcProviderName = $state('SSO');
  let appVersion = $state('');
  let updateAvailable = $state(false);
  let latestVersion = $state<string | null>(null);
  let owner = $state<OwnerInfo | null>(null);
  let sidebarCollapsed = $state(false);

  function toggleSidebar() {
    sidebarCollapsed = !sidebarCollapsed;
    try {
      localStorage.setItem('lascito_sidebar_collapsed', sidebarCollapsed ? '1' : '0');
    } catch {
      // ignore storage errors
    }
  }

  function navigate(next: string) {
    const u = new URL(next, window.location.origin);
    window.history.pushState({}, '', u.pathname + u.search);
    urlPath = u.pathname;
    urlSearch = u.search;
    window.scrollTo({ top: 0, behavior: 'instant' });
    document.querySelector('.app-main')?.scrollTo({ top: 0, behavior: 'instant' });
  }

  function changeLocale(next: Locale) {
    locale = next;
    applyHtmlLang(next);
  }

  function isPublicRoute(pathname: string): boolean {
    return /^\/(p|g|invite|checkin)\/[^/]+$/.test(pathname);
  }

  async function refreshStatus() {
    try {
      const st = await apiFetch<{
        initialized: boolean;
        authenticated: boolean;
        totp_required?: boolean;
        passkeys_enabled?: boolean;
        oidc_enabled?: boolean;
        oidc_provider_name?: string;
        version?: string;
        update_available?: boolean;
        latest_version?: string | null;
        csrf_token?: string;
        locale: Locale;
        owner?: OwnerInfo;
      }>('/auth/status');
      initialized = st.initialized;
      authenticated = st.authenticated;
      totpRequired = Boolean(st.totp_required);
      passkeysEnabled = Boolean(st.passkeys_enabled);
      oidcEnabled = Boolean(st.oidc_enabled);
      oidcProviderName = st.oidc_provider_name || 'SSO';
      appVersion = st.version ?? '';
      updateAvailable = Boolean(st.update_available);
      latestVersion = st.latest_version ?? null;
      owner = st.owner ?? null;
      if (st.csrf_token) setCsrfToken(st.csrf_token);
      if (st.initialized) {
        locale = st.owner?.locale ?? st.locale ?? getInitialLocale();
      }
      applyHtmlLang(locale);
    } catch {
      initialized = true;
      authenticated = false;
      owner = null;
    } finally {
      loading = false;
    }
  }

  async function logout() {
    try {
      await apiFetch('/auth/logout', { method: 'POST' });
    } finally {
      clearSessionKeys();
      setCsrfToken(null);
      authenticated = false;
      owner = null;
      await refreshStatus();
      navigate('/');
    }
  }

  onMount(() => {
    try {
      sidebarCollapsed = localStorage.getItem('lascito_sidebar_collapsed') === '1';
    } catch {
      // ignore storage errors
    }
    const onPop = () => {
      urlPath = window.location.pathname;
      urlSearch = window.location.search;
    };
    window.addEventListener('popstate', onPop);
    if (isPublicRoute(window.location.pathname)) {
      loading = false;
    } else {
      void refreshStatus();
    }
    return () => window.removeEventListener('popstate', onPop);
  });

  // Public token-based routes bypass admin login
  let portalMatch = $derived(urlPath.match(/^\/p\/([^/]+)$/));
  let guardianMatch = $derived(urlPath.match(/^\/g\/([^/]+)$/));
  let inviteMatch = $derived(urlPath.match(/^\/invite\/([^/]+)$/));
  let checkinMatch = $derived(urlPath.match(/^\/checkin\/([^/]+)$/));
  let letterNewMatch = $derived(urlPath.match(/^\/recipients\/([^/]+)\/letter\/new$/));
  let letterEditMatch = $derived(urlPath.match(/^\/recipients\/([^/]+)\/letter\/([^/]+)$/));
  let recipientEditMatch = $derived(urlPath.match(/^\/recipients\/([^/]+)$/));
  let letterTemplateParam = $derived(new URLSearchParams(urlSearch).get('template'));
  let settingsTab = $derived(new URLSearchParams(urlSearch).get('tab') || 'timing');

  let navItems = $derived([
    { p: '/', label: t(locale, 'navDashboard'), active: urlPath === '/', icon: ShieldCheck },
    {
      p: '/recipients',
      label: t(locale, 'navRecipients'),
      active:
        urlPath === '/recipients' ||
        Boolean(recipientEditMatch) ||
        Boolean(letterNewMatch) ||
        Boolean(letterEditMatch),
      icon: Users,
    },
    { p: '/heartbeats', label: t(locale, 'navHeartbeats'), active: urlPath === '/heartbeats', icon: HeartPulse },
    { p: '/simulation', label: t(locale, 'navSimulation'), active: urlPath === '/simulation', icon: Play },
    { p: '/settings', label: t(locale, 'navSettings'), active: urlPath === '/settings', icon: Settings },
  ]);
</script>

{#if portalMatch}
  <RecipientPortalView token={portalMatch[1]} />
{:else if guardianMatch}
  <GuardianView token={guardianMatch[1]} />
{:else if inviteMatch}
  <InviteView token={inviteMatch[1]} />
{:else if checkinMatch}
  <QuickCheckinView token={checkinMatch[1]} {locale} />
{:else if loading}
  <main class="auth-backdrop min-h-dvh flex flex-col items-center justify-center px-4 gap-3">
    <div class="brand-mark w-12 h-12 rounded-2xl">
      <LascitoLogo size={24} />
    </div>
    <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'loading')}</p>
  </main>
{:else if !initialized}
  <SetupView bind:locale onComplete={refreshStatus} />
{:else if !authenticated}
  <LoginView
    {locale}
    {totpRequired}
    {passkeysEnabled}
    {oidcEnabled}
    {oidcProviderName}
    onLogin={refreshStatus}
  />
{:else}
  <div class={['app-shell', sidebarCollapsed && 'sidebar-collapsed']}>
    <!-- Desktop sticky full-height sidebar -->
    <aside class="app-sidebar">
      <div class="space-y-6 w-full">
        <div class="sidebar-brand-row flex items-center justify-between gap-1 px-1">
          <button
            type="button"
            class="inline-flex items-center gap-2.5 text-lg font-bold tracking-tight cursor-pointer bg-transparent border-0 px-1.5 py-1 rounded-xl min-w-0"
            style="color: var(--ink)"
            title={t(locale, 'brand')}
            onclick={() => navigate('/')}
          >
            <span class="brand-mark">
              <LascitoLogo size={20} />
            </span>
            <span class="sidebar-text truncate">{t(locale, 'brand')}</span>
          </button>

          <button
            type="button"
            class="btn btn-ghost btn-icon shrink-0"
            style="min-width: 34px; min-height: 34px; padding: 0.35rem;"
            aria-label={sidebarCollapsed ? t(locale, 'expandSidebar') : t(locale, 'collapseSidebar')}
            title={sidebarCollapsed ? t(locale, 'expandSidebar') : t(locale, 'collapseSidebar')}
            onclick={toggleSidebar}
          >
            {#if sidebarCollapsed}
              <PanelLeftOpen size={16} strokeWidth={1.8} aria-hidden="true" />
            {:else}
              <PanelLeftClose size={16} strokeWidth={1.8} aria-hidden="true" />
            {/if}
          </button>
        </div>

        <nav aria-label="Primary" class="space-y-1">
          {#each navItems as item}
            {const Icon = $derived(item.icon)}
            <button
              type="button"
              class="sidebar-link"
              aria-current={item.active ? 'page' : undefined}
              aria-label={item.label}
              title={sidebarCollapsed ? item.label : undefined}
              onclick={() => navigate(item.p)}
            >
              <Icon size={18} strokeWidth={1.8} class="shrink-0" aria-hidden="true" />
              <span class="sidebar-text truncate">{item.label}</span>
            </button>
          {/each}
        </nav>
      </div>

      <div class="sidebar-footer space-y-3">
        {#if !sidebarCollapsed}
          <ThemeSwitcher {locale} iconOnly />
        {/if}
        <div class="sidebar-profile">
          <button
            type="button"
            class="sidebar-profile-btn"
            aria-current={urlPath === '/settings' && settingsTab === 'profile' ? 'page' : undefined}
            aria-label={t(locale, 'openProfile')}
            title={t(locale, 'tabProfile')}
            onclick={() => navigate('/settings?tab=profile')}
          >
            <span class="avatar w-9 h-9 text-xs" aria-hidden="true">{initials(owner?.username ?? 'U')}</span>
            <span class="sidebar-text min-w-0 flex-1">
              <span class="block text-sm font-semibold truncate" style="color: var(--ink)">{owner?.username ?? ''}</span>
              <span class="block text-xs truncate" style="color: var(--ink-muted)">{owner?.email ?? ''}</span>
            </span>
          </button>

          <button
            type="button"
            class="btn btn-ghost btn-icon shrink-0"
            aria-label={t(locale, 'logout')}
            title={t(locale, 'logout')}
            onclick={logout}
          >
            <LogOut size={17} strokeWidth={1.8} aria-hidden="true" />
          </button>
        </div>
        {#if appVersion}
          <button
            type="button"
            class="sidebar-version-btn"
            aria-current={urlPath === '/settings' && settingsTab === 'about' ? 'page' : undefined}
            title={updateAvailable && latestVersion
              ? `v${appVersion} — ${t(locale, 'aboutUpdateAvailable')}: v${latestVersion}`
              : `Lascito v${appVersion}`}
            onclick={() => navigate('/settings?tab=about')}
          >
            <span class="tabular-nums">v{appVersion}</span>
            {#if updateAvailable}
              <span class="status-dot status-dot-warn" aria-hidden="true"></span>
            {/if}
          </button>
        {/if}
      </div>
    </aside>

    <!-- Mobile/tablet compact topbar -->
    <header class="mobile-topbar">
      <button
        type="button"
        class="inline-flex items-center gap-2 text-base font-bold tracking-tight cursor-pointer bg-transparent border-0 p-1 rounded-xl shrink-0"
        style="color: var(--ink)"
        onclick={() => navigate('/')}
      >
        <span class="brand-mark w-8 h-8 rounded-lg">
          <LascitoLogo size={17} />
        </span>
        <span>{t(locale, 'brand')}</span>
      </button>

      <div class="flex items-center gap-1.5 shrink-0">
        <ThemeSwitcher {locale} compact />
        <button
          type="button"
          class="avatar w-9 h-9 text-xs border-0 cursor-pointer"
          aria-label={t(locale, 'openProfile')}
          title={t(locale, 'tabProfile')}
          onclick={() => navigate('/settings?tab=profile')}
        >
          {initials(owner?.username ?? 'U')}
        </button>

        <button
          type="button"
          class="btn btn-ghost btn-icon"
          aria-label={t(locale, 'logout')}
          title={t(locale, 'logout')}
          onclick={logout}
        >
          <LogOut size={18} strokeWidth={1.8} aria-hidden="true" />
        </button>
      </div>
    </header>

    <!-- Full-width main workspace -->
    <main class="app-main">
      {#key urlPath + urlSearch}
        <div class="view-enter">
          {#if letterNewMatch}
            <LetterEditorView
              {locale}
              recipientId={letterNewMatch[1]}
              initialTemplateId={letterTemplateParam}
              {navigate}
            />
          {:else if letterEditMatch}
            <LetterEditorView
              {locale}
              recipientId={letterEditMatch[1]}
              itemId={letterEditMatch[2]}
              {navigate}
            />
          {:else if recipientEditMatch}
            <RecipientEditorView {locale} recipientId={recipientEditMatch[1]} {navigate} />
          {:else if urlPath === '/recipients'}
            <RecipientsView {locale} {navigate} />
          {:else if urlPath === '/heartbeats'}
            <HeartbeatsView {locale} />
          {:else if urlPath === '/simulation'}
            <SimulationView {locale} />
          {:else if urlPath === '/settings'}
            <SettingsView
              {locale}
              initialTab={settingsTab}
              {owner}
              onLocaleChange={changeLocale}
              onAuthChange={refreshStatus}
            />
          {:else}
            <DashboardView {locale} {navigate} totpEnabled={Boolean(owner?.totp_enabled)} />
          {/if}
        </div>
      {/key}
    </main>

    <!-- Mobile/tablet fixed bottom tab navigation -->
    <nav aria-label="Mobile navigation" class="mobile-bottom-nav">
      {#each navItems as item}
        {const Icon = $derived(item.icon)}
        <button
          type="button"
          class="bottom-nav-item"
          aria-current={item.active ? 'page' : undefined}
          onclick={() => navigate(item.p)}
        >
          <Icon size={19} strokeWidth={item.active ? 2.1 : 1.75} aria-hidden="true" />
          <span>{item.label}</span>
        </button>
      {/each}
    </nav>
  </div>
{/if}

<ToastContainer {locale} />
