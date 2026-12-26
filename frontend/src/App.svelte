<script lang="ts">
  import { onMount } from 'svelte';
  import { apiFetch, setCsrfToken } from './lib/api';
  import { applyHtmlLang, t, type Locale } from './lib/i18n';
  import SetupView from './views/SetupView.svelte';
  import LoginView from './views/LoginView.svelte';
  import DashboardView from './views/DashboardView.svelte';
  import RecipientsView from './views/RecipientsView.svelte';
  import RecipientEditorView from './views/RecipientEditorView.svelte';
  import HeartbeatsView from './views/HeartbeatsView.svelte';
  import SettingsView from './views/SettingsView.svelte';
  import SimulationView from './views/SimulationView.svelte';
  import RecipientPortalView from './views/RecipientPortalView.svelte';
  import GuardianView from './views/GuardianView.svelte';
  import InviteView from './views/InviteView.svelte';
  import QuickCheckinView from './views/QuickCheckinView.svelte';

  let path = $state(typeof window !== 'undefined' ? window.location.pathname : '/');
  let locale = $state<Locale>('it');
  let loading = $state(true);
  let initialized = $state(false);
  let authenticated = $state(false);
  let totpRequired = $state(false);
  let totpEnabled = $state(false);

  function navigate(nextPath: string) {
    window.history.pushState({}, '', nextPath);
    path = nextPath;
  }

  async function refreshStatus() {
    try {
      const st = await apiFetch<{
        initialized: boolean;
        authenticated: boolean;
        totp_required?: boolean;
        csrf_token?: string;
        locale: Locale;
        owner?: { totp_enabled: boolean };
      }>('/auth/status');
      initialized = st.initialized;
      authenticated = st.authenticated;
      totpRequired = Boolean(st.totp_required);
      totpEnabled = Boolean(st.owner?.totp_enabled);
      if (st.csrf_token) setCsrfToken(st.csrf_token);
      locale = st.locale || 'it';
      applyHtmlLang(locale);
    } finally {
      loading = false;
    }
  }

  async function logout() {
    await apiFetch('/auth/logout', { method: 'POST' });
    setCsrfToken(null);
    authenticated = false;
    navigate('/');
  }

  onMount(() => {
    const onPop = () => {
      path = window.location.pathname;
    };
    window.addEventListener('popstate', onPop);
    void refreshStatus();
    return () => window.removeEventListener('popstate', onPop);
  });

  // Public token-based routes bypass admin login
  let portalMatch = $derived(path.match(/^\/p\/([^/]+)$/));
  let guardianMatch = $derived(path.match(/^\/g\/([^/]+)$/));
  let inviteMatch = $derived(path.match(/^\/invite\/([^/]+)$/));
  let checkinMatch = $derived(path.match(/^\/checkin\/([^/]+)$/));
  let recipientEditMatch = $derived(path.match(/^\/recipients\/([^/]+)$/));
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
  <main class="max-w-lg mx-auto py-16 text-center" style="color: var(--ink-muted)">{t(locale, 'loading')}</main>
{:else if !initialized}
  <SetupView bind:locale onComplete={refreshStatus} />
{:else if !authenticated}
  <LoginView {locale} {totpRequired} onLogin={refreshStatus} />
{:else}
  <header class="border-b" style="background: var(--card); border-color: var(--border)">
    <div class="max-w-5xl mx-auto px-4 py-3 flex flex-wrap items-center justify-between gap-3">
      <div class="flex flex-wrap items-center gap-4">
        <button type="button" class="text-xl font-bold tracking-tight cursor-pointer" onclick={() => navigate('/')}>
          {t(locale, 'brand')}
        </button>
        <nav aria-label="Primary" class="flex flex-wrap gap-2 text-sm">
          {#each [
            { p: '/', label: t(locale, 'navDashboard') },
            { p: '/recipients', label: t(locale, 'navRecipients') },
            { p: '/heartbeats', label: t(locale, 'navHeartbeats') },
            { p: '/simulation', label: t(locale, 'navSimulation') },
            { p: '/settings', label: t(locale, 'navSettings') },
          ] as item}
            <button
              type="button"
              class="px-3 py-1.5 rounded-lg cursor-pointer font-medium"
              style="background: {path === item.p || (item.p === '/recipients' && recipientEditMatch) ? 'var(--card-muted)' : 'transparent'}"
              onclick={() => navigate(item.p)}
            >
              {item.label}
            </button>
          {/each}
        </nav>
      </div>
      <div class="flex items-center gap-2">
        <button
          type="button"
          class="px-2.5 py-1 text-xs rounded border cursor-pointer"
          style="border-color: var(--border)"
          onclick={() => {
            locale = locale === 'it' ? 'en' : 'it';
            applyHtmlLang(locale);
          }}
        >
          {locale.toUpperCase()}
        </button>
        <button type="button" class="text-sm px-3 py-1.5 rounded-lg cursor-pointer border" style="border-color: var(--border)" onclick={logout}>
          {t(locale, 'logout')}
        </button>
      </div>
    </div>
  </header>

  <main class="max-w-5xl mx-auto px-4 py-8">
    {#if recipientEditMatch}
      <RecipientEditorView {locale} recipientId={recipientEditMatch[1]} {navigate} />
    {:else if path === '/recipients'}
      <RecipientsView {locale} {navigate} />
    {:else if path === '/heartbeats'}
      <HeartbeatsView {locale} />
    {:else if path === '/simulation'}
      <SimulationView {locale} />
    {:else if path === '/settings'}
      <SettingsView {locale} />
    {:else}
      <DashboardView {locale} {navigate} {totpEnabled} />
    {/if}
  </main>
{/if}
