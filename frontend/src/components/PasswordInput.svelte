<script lang="ts">
  import { Eye, EyeOff } from '@lucide/svelte';
  import { t, type Locale } from '../lib/i18n';

  let {
    id,
    name = undefined,
    value = $bindable(''),
    autocomplete = undefined,
    placeholder = undefined,
    required = false,
    minlength = undefined,
    ariaDescribedby = undefined,
    ariaLabel = undefined,
    locale,
  }: {
    id: string;
    name?: string;
    value?: string;
    autocomplete?: AutoFill;
    placeholder?: string;
    required?: boolean;
    minlength?: number;
    ariaDescribedby?: string;
    ariaLabel?: string;
    locale: Locale;
  } = $props();

  let shown = $state(false);
</script>

<div class="relative flex items-center">
  <input
    {id}
    {name}
    type={shown ? 'text' : 'password'}
    {autocomplete}
    {placeholder}
    {required}
    {minlength}
    aria-describedby={ariaDescribedby}
    aria-label={ariaLabel}
    class="pr-13"
    bind:value
  />
  <button
    type="button"
    class="btn-ghost absolute right-1 inline-flex h-11 w-11 items-center justify-center rounded-xl border-0 cursor-pointer"
    aria-pressed={shown}
    aria-label={shown ? t(locale, 'hidePassword') : t(locale, 'showPassword')}
    title={shown ? t(locale, 'hidePassword') : t(locale, 'showPassword')}
    onclick={() => (shown = !shown)}
  >
    {#if shown}
      <EyeOff size={18} strokeWidth={1.8} aria-hidden="true" />
    {:else}
      <Eye size={18} strokeWidth={1.8} aria-hidden="true" />
    {/if}
  </button>
</div>
