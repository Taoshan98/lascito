<script lang="ts">
  import { onDestroy } from 'svelte';
  import { Check, Copy } from '@lucide/svelte';
  import { t, type Locale } from '../lib/i18n';

  let {
    text,
    locale,
    label = undefined,
    variant = 'secondary',
    size = 'sm',
  }: {
    text: string;
    locale: Locale;
    label?: string;
    variant?: 'secondary' | 'ghost' | 'primary';
    size?: 'sm' | 'md';
  } = $props();

  let copied = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function doCopy() {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
      clearTimeout(timer);
      timer = setTimeout(() => {
        copied = false;
      }, 2000);
    } catch {
      // Clipboard API may be unavailable in insecure contexts
    }
  }

  onDestroy(() => clearTimeout(timer));
</script>

<button
  type="button"
  class="btn shrink-0 {variant === 'primary' ? 'btn-primary' : variant === 'ghost' ? 'btn-ghost' : 'btn-secondary'} {size === 'sm' ? 'btn-sm' : ''}"
  onclick={doCopy}
>
  {#if copied}
    <Check size={16} strokeWidth={2} aria-hidden="true" />
    <span>{t(locale, 'copied')}</span>
  {:else}
    <Copy size={16} strokeWidth={1.8} aria-hidden="true" />
    <span>{label ?? t(locale, 'copy')}</span>
  {/if}
</button>
