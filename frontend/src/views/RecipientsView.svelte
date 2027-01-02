<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ChevronRight,
    Clock,
    FileText,
    Globe,
    KeyRound,
    Layers,
    Mail,
    Plus,
    Printer,
    Search,
    Share2,
    Shield,
    Users,
    X,
  } from '@lucide/svelte';
  import AlertBanner from '../components/AlertBanner.svelte';
  import CopyButton from '../components/CopyButton.svelte';
  import PasswordInput from '../components/PasswordInput.svelte';
  import { apiFetch } from '../lib/api';
  import { encryptItemField, randomBytes, wrapDekWithPassphrase } from '../lib/crypto';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { SUPPORTED_LOCALES, t, tf, type Locale } from '../lib/i18n';
  import { formatRecipientStatus, formatTier, initials } from '../lib/labels';
  import { setSessionDek } from '../lib/sessionKeys';
  import { SHAMIR_KEY_CHECK_VALUE, splitSecret } from '../lib/shamir';

  let { locale, navigate }: { locale: Locale; navigate: (p: string) => void } = $props();

  interface RecipientRow {
    id: string;
    name: string;
    email: string;
    locale: Locale;
    security_tier: string;
    delivery_delay_days: number;
    status: string;
    item_count: number;
    pending_shared_count?: number;
    has_xwing_pubkey: boolean;
    has_wrapped_dek: boolean;
  }

  let rows = $state<RecipientRow[]>([]);
  let searchQuery = $state('');
  let tierFilter = $state('all');
  let statusFilter = $state('all');
  let error = $state('');
  let createError = $state('');
  let createDialog: HTMLDialogElement | undefined = $state();
  let splitDialog: HTMLDialogElement | undefined = $state();
  let shamirDialog: HTMLDialogElement | undefined = $state();

  let newName = $state('');
  let newEmail = $state('');
  let newLocale = $state<Locale>('it');
  let newTier = $state('silent_link');
  let newDeliveryMode = $state<'portal' | 'email_direct'>('portal');
  let newDelay = $state(0);
  let newIntro = $state('');
  let newPin = $state('');
  let newPartBHint = $state('');
  let newPassphrase = $state('');
  let newPassHint = $state('');
  let shamirK = $state(2);
  let shamirN = $state(3);
  let shamirHints = $state<string[]>(['', '', '']);
  let busy = $state(false);

  let issuedSplitA = $state('');
  let issuedSplitB = $state('');
  let issuedShamirShares = $state<string[]>([]);
  let issuedShamirHints = $state<string[]>([]);
  let issuedShamirK = $state(2);
  let issuedShamirName = $state('');
  let issuedShamirRecipientId = $state('');

  $effect(() => {
    newLocale = locale;
  });

  $effect(() => {
    const n = Math.min(10, Math.max(2, Number(shamirN) || 3));
    if (shamirN !== n) shamirN = n;
    if (shamirK > n) shamirK = n;
    if (shamirK < 2) shamirK = 2;
    if (shamirHints.length !== n) {
      const next = shamirHints.slice(0, n);
      while (next.length < n) next.push('');
      shamirHints = next;
    }
  });

  async function load() {
    try {
      const res = await apiFetch<{ recipients: RecipientRow[] }>('/recipients');
      rows = res.recipients;
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    }
  }

  onMount(load);

  function openCreate() {
    createError = '';
    createDialog?.showModal();
  }

  async function handleCreate(e: SubmitEvent) {
    e.preventDefault();
    busy = true;
    createError = '';
    try {
      const id = crypto.randomUUID();
      let key_envelope: unknown = undefined;
      let introPayload: string | undefined = undefined;
      let createdShamirShares: string[] = [];
      let createdShamirDek: Uint8Array | null = null;
      const createdName = newName.trim();
      const k = Math.min(10, Math.max(2, Number(shamirK) || 2));
      const n = Math.min(10, Math.max(k, Number(shamirN) || 3));
      const hints = shamirHints.slice(0, n).map((h) => h.trim());

      if (newTier === 'e2ee_passphrase') {
        const dek = randomBytes(32);
        key_envelope = await wrapDekWithPassphrase(newPassphrase, id, dek, newPassHint || undefined);
        if (newIntro.trim()) {
          introPayload = encryptItemField(dek, id, 'intro', newIntro.trim());
        }
      } else if (newTier === 'shamir_threshold') {
        const dek = randomBytes(32);
        createdShamirDek = dek;
        createdShamirShares = splitSecret(dek, k, n);
        const key_check = encryptItemField(dek, id, 'shamir:verify', SHAMIR_KEY_CHECK_VALUE);
        key_envelope = {
          v: 1,
          tier: 'shamir_threshold',
          threshold: k,
          total_shares: n,
          field: 'gf256',
          share_hints: hints,
          key_check,
        };
        if (newIntro.trim()) {
          introPayload = encryptItemField(dek, id, 'intro', newIntro.trim());
        }
      } else if (newTier !== 'e2ee_invite_xwing' && newIntro.trim()) {
        introPayload = newIntro.trim();
      }

      const res = await apiFetch<{ id: string; split_part_a?: string; split_part_b?: string }>('/recipients', {
        method: 'POST',
        body: JSON.stringify({
          id,
          name: newName,
          email: newEmail,
          locale: newLocale,
          security_tier: newTier,
          delivery_mode: newTier === 'silent_link' ? newDeliveryMode : 'portal',
          delivery_delay_days: Number(newDelay) || 0,
          intro_message: introPayload,
          soft_pin: newTier === 'silent_link' && newPin ? newPin : undefined,
          part_b_hint: newTier === 'split_channel' && newPartBHint ? newPartBHint : undefined,
          key_envelope,
        }),
      });
      await closeDialog(createDialog);
      newName = '';
      newEmail = '';
      newDeliveryMode = 'portal';
      newDelay = 0;
      newIntro = '';
      newPin = '';
      newPartBHint = '';
      newPassphrase = '';
      newPassHint = '';
      shamirK = 2;
      shamirN = 3;
      shamirHints = ['', '', ''];
      await load();

      if (res.split_part_a && res.split_part_b) {
        issuedSplitA = res.split_part_a;
        issuedSplitB = res.split_part_b;
        splitDialog?.showModal();
      } else if (createdShamirShares.length > 0 && createdShamirDek) {
        setSessionDek(res.id, createdShamirDek);
        issuedShamirShares = createdShamirShares;
        issuedShamirHints = hints;
        issuedShamirK = k;
        issuedShamirName = createdName;
        issuedShamirRecipientId = res.id;
        shamirDialog?.showModal();
      } else {
        navigate(`/recipients/${res.id}`);
      }
    } catch (err) {
      createError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function finishShamirModal() {
    const rid = issuedShamirRecipientId;
    await closeDialog(shamirDialog);
    if (rid) navigate(`/recipients/${rid}`);
  }

  function printShareCards() {
    window.print();
  }

  function tierIcon(tier: string) {
    switch (tier) {
      case 'e2ee_passphrase':
        return KeyRound;
      case 'split_channel':
        return Layers;
      case 'e2ee_invite_xwing':
        return Mail;
      case 'shamir_threshold':
        return Share2;
      default:
        return Shield;
    }
  }

  let tierOptions = $derived([
    {
      val: 'silent_link',
      icon: Shield,
      recommended: true,
      ...formatTier('silent_link', locale),
    },
    {
      val: 'e2ee_passphrase',
      icon: KeyRound,
      recommended: false,
      ...formatTier('e2ee_passphrase', locale),
    },
    {
      val: 'split_channel',
      icon: Layers,
      recommended: false,
      ...formatTier('split_channel', locale),
    },
    {
      val: 'e2ee_invite_xwing',
      icon: Mail,
      recommended: false,
      ...formatTier('e2ee_invite_xwing', locale),
    },
    {
      val: 'shamir_threshold',
      icon: Share2,
      recommended: false,
      ...formatTier('shamir_threshold', locale),
    },
  ]);

  function itemsLabel(count: number): string {
    return `${count} ${count === 1 ? t(locale, 'itemsCountOne') : t(locale, 'itemsCountMany')}`;
  }

  function delayLabel(days: number): string {
    return tf(locale, days === 1 ? 'delayDaysOne' : 'delayDaysMany', { n: days });
  }

  let totalPendingShared = $derived(
    rows.reduce((acc, r) => acc + (r.pending_shared_count ?? 0), 0),
  );

  let statusOptions = $derived(Array.from(new Set(rows.map((r) => r.status))).sort());

  let filteredRows = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return rows.filter((r) => {
      if (tierFilter !== 'all' && r.security_tier !== tierFilter) return false;
      if (statusFilter !== 'all' && r.status !== statusFilter) return false;
      if (!q) return true;
      return r.name.toLowerCase().includes(q) || r.email.toLowerCase().includes(q);
    });
  });
</script>

<div class="space-y-6">
  <div class="page-header">
    <div class="space-y-1">
      <h1 class="page-title">{t(locale, 'recipientsTitle')}</h1>
      <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'recipientsSubtitle')}</p>
    </div>
    <button type="button" class="btn btn-primary w-full sm:w-auto" onclick={openCreate}>
      <Plus size={18} strokeWidth={2} aria-hidden="true" />
      <span>{t(locale, 'newRecipient')}</span>
    </button>
  </div>

  {#if error}
    <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
  {/if}

  {#if totalPendingShared > 0}
    <div
      class="card px-4 py-3 flex items-center gap-2.5 text-sm"
      style="background-color: var(--warn-soft); border-color: color-mix(in oklab, var(--warn) 26%, transparent); color: var(--warn)"
    >
      <Share2 size={15} strokeWidth={1.9} class="shrink-0" aria-hidden="true" />
      <span>
        {totalPendingShared === 1
          ? t(locale, 'sharePendingCountOne')
          : tf(locale, 'sharePendingCountBanner', { n: totalPendingShared })}
      </span>
    </div>
  {/if}

  {#if rows.length === 0}
    <div class="card empty-state">
      <div
        class="inline-flex h-14 w-14 items-center justify-center rounded-2xl mb-1"
        style="background-color: var(--accent-soft); color: var(--accent)"
        aria-hidden="true"
      >
        <Users size={26} strokeWidth={1.7} />
      </div>
      <h2 class="text-lg font-bold">{t(locale, 'noRecipientsTitle')}</h2>
      <p class="text-sm max-w-sm" style="color: var(--ink-muted)">{t(locale, 'noRecipientsDesc')}</p>
      <button type="button" class="btn btn-primary mt-2" onclick={openCreate}>
        <Plus size={18} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'addFirstRecipient')}</span>
      </button>
    </div>
  {:else}
    <div class="card p-4">
      <div class="filter-bar">
        <div class="search-input-wrap">
          <Search size={15} strokeWidth={1.85} class="search-icon" aria-hidden="true" />
          <input
            type="search"
            placeholder={t(locale, 'searchPlaceholder')}
            aria-label={t(locale, 'searchPlaceholder')}
            bind:value={searchQuery}
          />
        </div>
        <select aria-label={t(locale, 'protectionLevel')} bind:value={tierFilter}>
          <option value="all">{t(locale, 'filterAll')}</option>
          {#each tierOptions as opt}
            <option value={opt.val}>{opt.name}</option>
          {/each}
        </select>
        {#if statusOptions.length > 1}
          <select aria-label={t(locale, 'switchStatus')} bind:value={statusFilter}>
            <option value="all">{t(locale, 'filterAll')}</option>
            {#each statusOptions as stVal}
              <option value={stVal}>{formatRecipientStatus(stVal, locale).label}</option>
            {/each}
          </select>
        {/if}
      </div>
    </div>

    {#if filteredRows.length === 0}
      <div class="card empty-state py-10">
        <p class="text-sm" style="color: var(--ink-muted)">{t(locale, 'noFilterMatches')}</p>
      </div>
    {:else}
      <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {#each filteredRows as r (r.id)}
          {const tier = $derived(formatTier(r.security_tier, locale))}
          {const st = $derived(formatRecipientStatus(r.status, locale))}
          {const TIcon = $derived(tierIcon(r.security_tier))}
          <button
            type="button"
            class="card-interactive recipient-card group text-left flex flex-col justify-between gap-4 w-full"
            onclick={() => navigate(`/recipients/${r.id}`)}
          >
            <div class="flex items-start justify-between gap-3 w-full">
              <div class="flex items-center gap-3.5 min-w-0">
                <span class="avatar" aria-hidden="true">{initials(r.name)}</span>
                <div class="min-w-0">
                  <h2 class="font-semibold text-base truncate" style="color: var(--ink)">{r.name}</h2>
                  <p class="text-xs truncate" style="color: var(--ink-muted)">{r.email}</p>
                </div>
              </div>
              <span class="inline-flex items-center gap-1.5 text-xs shrink-0 pt-1" style="color: var(--ink-muted)">
                <span class="status-dot status-dot-{st.tone}" aria-hidden="true"></span>
                <span>{st.label}</span>
              </span>
            </div>

            <div class="pt-3 border-t flex items-center justify-between gap-3 w-full" style="border-color: var(--border)">
              <div class="space-y-1.5 min-w-0">
                <div class="inline-flex items-center gap-1.5 text-xs font-medium" style="color: var(--ink)">
                  <TIcon size={13} strokeWidth={1.85} style="color: var(--accent)" aria-hidden="true" />
                  <span class="truncate">{tier.name}</span>
                </div>

                <div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs" style="color: var(--ink-muted)">
                  <span class="inline-flex items-center gap-1 tabular-nums">
                    <FileText size={12} strokeWidth={1.8} aria-hidden="true" />
                    <span>{itemsLabel(r.item_count)}</span>
                  </span>
                  {#if r.delivery_delay_days > 0}
                    <span class="inline-flex items-center gap-1 tabular-nums">
                      <Clock size={12} strokeWidth={1.8} aria-hidden="true" />
                      <span>{delayLabel(r.delivery_delay_days)}</span>
                    </span>
                  {/if}
                  <span class="inline-flex items-center gap-1 uppercase">
                    <Globe size={12} strokeWidth={1.8} aria-hidden="true" />
                    <span>{r.locale}</span>
                  </span>
                  {#if (r.pending_shared_count ?? 0) > 0}
                    <span class="inline-flex items-center gap-1 font-medium" style="color: var(--warn)">
                      <Share2 size={11} strokeWidth={2} aria-hidden="true" />
                      <span>{t(locale, 'sharePendingBadge')} ({r.pending_shared_count})</span>
                    </span>
                  {/if}
                </div>
              </div>

              <ChevronRight
                size={16}
                strokeWidth={1.9}
                class="shrink-0 transition-transform duration-150 group-hover:translate-x-0.5"
                style="color: var(--ink-muted)"
                aria-hidden="true"
              />
            </div>
          </button>
        {/each}
      </div>
    {/if}
  {/if}
</div>

<dialog bind:this={createDialog} {@attach modalDialog()} class="dialog-wide" aria-labelledby="new-rec-title">
  <div class="dialog-header">
    <h1 id="new-rec-title" class="text-lg sm:text-xl font-bold">{t(locale, 'newRecipient')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(createDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <form class="dialog-form" onsubmit={handleCreate}>
    <div class="dialog-body space-y-4">
      {#if createError}
        <AlertBanner kind="error" message={createError} {locale} onDismiss={() => (createError = '')} />
      {/if}

      <div class="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)] items-start">
        <div class="space-y-4">
          <div class="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label for="nr-name" class="field-label">{t(locale, 'recipientName')}</label>
              <input id="nr-name" type="text" required bind:value={newName} />
            </div>
            <div>
              <label for="nr-email" class="field-label">{t(locale, 'recipientEmail')}</label>
              <input id="nr-email" type="email" autocorrect="off" autocapitalize="none" required bind:value={newEmail} />
            </div>
          </div>

          <div class="grid gap-3.5 sm:grid-cols-2">
            <div>
              <label for="nr-locale" class="field-label">{t(locale, 'envelopeLanguage')}</label>
              <select id="nr-locale" bind:value={newLocale}>
                {#each SUPPORTED_LOCALES as item}
                  <option value={item.code}>{item.nativeName}</option>
                {/each}
              </select>
            </div>
            <div>
              <label for="nr-delay" class="field-label">{t(locale, 'deliveryDelay')}</label>
              <input id="nr-delay" type="number" min="0" max="365" bind:value={newDelay} />
              <span class="field-hint">{t(locale, 'deliveryDelayHint')}</span>
            </div>
          </div>

          {#if newTier === 'silent_link'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label for="nr-pin" class="field-label">{t(locale, 'softPin')}</label>
                <input id="nr-pin" type="text" inputmode="numeric" placeholder="1995" bind:value={newPin} />
                <span class="field-hint">{t(locale, 'softPinHint')}</span>
              </div>
              <div>
                <label for="nr-mode" class="field-label">{t(locale, 'deliveryMode')}</label>
                <select id="nr-mode" bind:value={newDeliveryMode}>
                  <option value="portal">{t(locale, 'deliveryPortal')}</option>
                  <option value="email_direct">{t(locale, 'deliveryEmailDirect')}</option>
                </select>
                <span class="field-hint">{t(locale, 'deliveryEmailDirectHint')}</span>
              </div>
            </div>
          {:else if newTier === 'split_channel'}
            <div>
              <label for="nr-hint" class="field-label">{t(locale, 'partBHint')}</label>
              <input id="nr-hint" type="text" placeholder={t(locale, 'partBHintPlaceholder')} bind:value={newPartBHint} />
            </div>
          {:else if newTier === 'e2ee_passphrase'}
            <div class="grid gap-3.5 sm:grid-cols-2">
              <div>
                <label for="nr-pass" class="field-label">{t(locale, 'secretPhrase')}</label>
                <PasswordInput
                  id="nr-pass"
                  minlength={8}
                  required
                  ariaDescribedby="nr-pass-hint"
                  {locale}
                  bind:value={newPassphrase}
                />
                <span id="nr-pass-hint" class="field-hint">{t(locale, 'secretPhraseMin')}</span>
              </div>
              <div>
                <label for="nr-phint" class="field-label">{t(locale, 'secretPhraseHint')}</label>
                <input id="nr-phint" type="text" bind:value={newPassHint} />
              </div>
            </div>
          {:else if newTier === 'shamir_threshold'}
            <div class="card-muted space-y-3">
              <div class="grid gap-3 sm:grid-cols-2">
                <div>
                  <label for="nr-shamir-k" class="field-label">{t(locale, 'shamirThresholdLabel')}</label>
                  <input id="nr-shamir-k" type="number" min="2" max={shamirN} bind:value={shamirK} />
                </div>
                <div>
                  <label for="nr-shamir-n" class="field-label">{t(locale, 'shamirTotalLabel')}</label>
                  <input id="nr-shamir-n" type="number" min="2" max="10" bind:value={shamirN} />
                </div>
              </div>
              <div class="space-y-2">
                <span class="field-label mb-0">{t(locale, 'shamirHintsLabel')}</span>
                <div class="grid gap-2 sm:grid-cols-2">
                  {#each shamirHints as _, i}
                    <input
                      type="text"
                      aria-label={tf(locale, 'shamirShareCardTitle', { i: i + 1, n: shamirN })}
                      placeholder={t(locale, 'shamirHintPlaceholder')}
                      bind:value={shamirHints[i]}
                    />
                  {/each}
                </div>
              </div>
            </div>
          {/if}

          {#if newTier !== 'e2ee_invite_xwing'}
            <div>
              <label for="nr-intro" class="field-label">{t(locale, 'introMessage')}</label>
              <textarea id="nr-intro" rows="2" bind:value={newIntro}></textarea>
              <span class="field-hint">{t(locale, 'introMessageHint')}</span>
            </div>
          {/if}
        </div>

        <fieldset class="space-y-2.5 border-0 p-0 m-0">
          <legend class="field-label mb-2">{t(locale, 'protectionLevel')}</legend>
          <div class="grid gap-2.5 sm:grid-cols-2">
            {#each tierOptions as opt}
              {const Icon = $derived(opt.icon)}
              {const selected = $derived(newTier === opt.val)}
              <label
                class="flex items-start gap-3 p-3.5 rounded-2xl border cursor-pointer transition-colors"
                style="border-color: {selected ? 'var(--accent)' : 'var(--border)'}; background-color: {selected ? 'var(--accent-soft)' : 'var(--surface-elevated)'}"
              >
                <input type="radio" name="tier" value={opt.val} bind:group={newTier} class="mt-0.5" />
                <span class="space-y-1 min-w-0">
                  <span class="flex flex-wrap items-center gap-1.5">
                    <Icon size={15} strokeWidth={1.9} style="color: var(--accent)" aria-hidden="true" />
                    <strong class="text-sm">{opt.name}</strong>
                    {#if opt.recommended}
                      <span class="pill pill-safe py-0 px-2 text-[0.7rem]">{t(locale, 'recommended')}</span>
                    {/if}
                  </span>
                  <span class="block text-xs leading-relaxed" style="color: var(--ink-muted)">{opt.shortDesc}</span>
                </span>
              </label>
            {/each}
          </div>
        </fieldset>
      </div>
    </div>

    <div class="dialog-footer">
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={() => closeDialog(createDialog)}>{t(locale, 'cancel')}</button>
      <button type="submit" class="btn btn-primary w-full sm:w-auto" disabled={busy}>
        {busy ? t(locale, 'saving') : t(locale, 'save')}
      </button>
    </div>
  </form>
</dialog>

<dialog bind:this={splitDialog} {@attach modalDialog({ lightDismiss: false })} class="dialog-compact" aria-labelledby="split-title">
  <div class="dialog-header">
    <h1 id="split-title" class="text-lg sm:text-xl font-bold">{t(locale, 'saveCodeTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={() => closeDialog(splitDialog)}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body space-y-4">
    <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">{t(locale, 'saveCodeDesc')}</p>

    <div class="card-muted space-y-2.5" style="border-color: color-mix(in oklab, var(--warn) 45%, transparent); background-color: var(--warn-soft)">
      <div class="flex items-center justify-between gap-2">
        <span class="text-xs font-semibold" style="color: var(--warn)">{t(locale, 'personalCodeLabel')}</span>
        <CopyButton text={issuedSplitB} {locale} />
      </div>
      <div class="font-mono text-xs break-all select-all">{issuedSplitB}</div>
    </div>

    <details class="disclosure">
      <summary>
        <ChevronRight size={16} strokeWidth={2} class="disclosure-chevron" aria-hidden="true" />
        <span>{t(locale, 'advancedLinkCode')}</span>
      </summary>
      <div class="disclosure-body pt-3 space-y-2">
        <div class="flex items-center justify-between gap-2">
          <span class="text-xs font-semibold" style="color: var(--ink-muted)">{t(locale, 'linkCodeLabel')}</span>
          <CopyButton text={issuedSplitA} {locale} />
        </div>
        <div class="font-mono text-xs break-all select-all p-2.5 rounded-lg" style="background-color: var(--card-muted)">{issuedSplitA}</div>
      </div>
    </details>
  </div>

  <div class="dialog-footer">
    <button type="button" class="btn btn-primary w-full sm:w-auto" onclick={() => closeDialog(splitDialog)}>{t(locale, 'close')}</button>
  </div>
</dialog>

<dialog bind:this={shamirDialog} {@attach modalDialog({ lightDismiss: false })} class="dialog-wide shamir-print-dialog" aria-labelledby="shamir-title">
  <div class="dialog-header no-print">
    <h1 id="shamir-title" class="text-lg sm:text-xl font-bold">{t(locale, 'shamirSharesTitle')}</h1>
    <button
      type="button"
      class="btn btn-ghost btn-icon"
      aria-label={t(locale, 'close')}
      onclick={finishShamirModal}
    >
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body space-y-4">
    <p class="text-sm leading-relaxed" style="color: var(--ink-muted)">
      {tf(locale, 'shamirSharesDesc', { k: issuedShamirK, n: issuedShamirShares.length })}
    </p>
    <div class="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 shamir-print-grid">
      {#each issuedShamirShares as share, idx}
        <div class="card-muted shamir-share-card space-y-2">
          <div class="flex items-center justify-between gap-2">
            <div class="min-w-0">
              <strong class="text-xs block">{tf(locale, 'shamirShareCardTitle', { i: idx + 1, n: issuedShamirShares.length })}</strong>
              {#if issuedShamirName || issuedShamirHints[idx]}
                <span class="text-xs block truncate" style="color: var(--ink-muted)">
                  {issuedShamirName}{issuedShamirHints[idx] ? ` · ${issuedShamirHints[idx]}` : ''}
                </span>
              {/if}
            </div>
            <span class="no-print"><CopyButton text={share} {locale} /></span>
          </div>
          <div class="font-mono text-xs break-all select-all p-2 rounded-lg" style="background-color: var(--card)">{share}</div>
        </div>
      {/each}
    </div>
  </div>

  <div class="dialog-footer no-print">
    <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={printShareCards}>
      <Printer size={16} strokeWidth={1.9} aria-hidden="true" />
      <span>{t(locale, 'shamirPrintBtn')}</span>
    </button>
    <button type="button" class="btn btn-primary w-full sm:w-auto" onclick={finishShamirModal}>{t(locale, 'close')}</button>
  </div>
</dialog>
