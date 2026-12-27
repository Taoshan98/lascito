<script lang="ts">
  import { onMount } from 'svelte';
  import {
    ChevronRight,
    Clock,
    KeyRound,
    Layers,
    Mail,
    Plus,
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
  import { t, type Locale } from '../lib/i18n';
  import { formatRecipientStatus, formatTier, initials } from '../lib/labels';

  let { locale, navigate }: { locale: Locale; navigate: (p: string) => void } = $props();

  interface RecipientRow {
    id: string;
    name: string;
    email: string;
    locale: 'it' | 'en';
    security_tier: string;
    delivery_delay_days: number;
    status: string;
    item_count: number;
    has_xwing_pubkey: boolean;
    has_wrapped_dek: boolean;
  }

  let rows = $state<RecipientRow[]>([]);
  let error = $state('');
  let createError = $state('');
  let createDialog: HTMLDialogElement | undefined = $state();
  let splitDialog: HTMLDialogElement | undefined = $state();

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
  let busy = $state(false);

  let issuedSplitA = $state('');
  let issuedSplitB = $state('');

  $effect(() => {
    newLocale = locale;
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
      if (newTier === 'e2ee_passphrase') {
        const dek = randomBytes(32);
        key_envelope = await wrapDekWithPassphrase(newPassphrase, id, dek, newPassHint || undefined);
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
      await load();

      if (res.split_part_a && res.split_part_b) {
        issuedSplitA = res.split_part_a;
        issuedSplitB = res.split_part_b;
        splitDialog?.showModal();
      } else {
        navigate(`/recipients/${res.id}`);
      }
    } catch (err) {
      createError = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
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
  ]);

  function itemsLabel(count: number): string {
    return `${count} ${count === 1 ? t(locale, 'itemsCountOne') : t(locale, 'itemsCountMany')}`;
  }

  function delayLabel(days: number): string {
    const unit = locale === 'it' ? (days === 1 ? 'giorno' : 'giorni') : (days === 1 ? 'day' : 'days');
    return `+${days} ${unit}`;
  }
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
    <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-4">
      {#each rows as r}
        {const tier = $derived(formatTier(r.security_tier, locale))}
        {const st = $derived(formatRecipientStatus(r.status, locale))}
        <button type="button" class="card-interactive text-left space-y-4 w-full" onclick={() => navigate(`/recipients/${r.id}`)}>
          <div class="flex items-start justify-between gap-3">
            <div class="flex items-center gap-3.5 min-w-0">
              <span class="avatar" aria-hidden="true">{initials(r.name)}</span>
              <div class="min-w-0">
                <h2 class="font-bold text-base truncate">{r.name}</h2>
                <p class="text-sm truncate" style="color: var(--ink-muted)">{r.email}</p>
              </div>
            </div>
            <span class="pill pill-neutral shrink-0">{r.locale.toUpperCase()}</span>
          </div>

          <div class="flex flex-wrap items-center gap-2">
            <span class="pill pill-accent">{tier.name}</span>
            <span class="pill pill-neutral tabular-nums">{itemsLabel(r.item_count)}</span>
            {#if r.delivery_delay_days > 0}
              <span class="pill pill-neutral tabular-nums">
                <Clock size={12} strokeWidth={2} aria-hidden="true" />
                <span>{delayLabel(r.delivery_delay_days)}</span>
              </span>
            {/if}
            <span class="pill pill-{st.tone}">{st.label}</span>
          </div>
        </button>
      {/each}
    </div>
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

      <div class="grid gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)] items-start">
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
                <option value="it">Italiano</option>
                <option value="en">English</option>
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
                <input id="nr-pin" type="text" inputmode="numeric" placeholder="es. 1995" bind:value={newPin} />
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
