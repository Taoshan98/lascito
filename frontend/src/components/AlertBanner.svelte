<script lang="ts">
  import { CircleAlert, CircleCheck, Info, TriangleAlert, X } from '@lucide/svelte';
  import { t, type Locale } from '../lib/i18n';

  let {
    kind,
    message,
    onDismiss = undefined,
    locale = 'it',
  }: {
    kind: 'error' | 'success' | 'info' | 'warning';
    message: string;
    onDismiss?: () => void;
    locale?: Locale;
  } = $props();

  let styleAttr = $derived.by(() => {
    switch (kind) {
      case 'error':
        return 'background-color: var(--danger-soft); color: var(--danger); border-color: color-mix(in oklab, var(--danger) 28%, transparent);';
      case 'success':
        return 'background-color: var(--safe-soft); color: var(--safe); border-color: color-mix(in oklab, var(--safe) 28%, transparent);';
      case 'warning':
        return 'background-color: var(--warn-soft); color: var(--warn); border-color: color-mix(in oklab, var(--warn) 30%, transparent);';
      default:
        return 'background-color: var(--accent-soft); color: var(--accent); border-color: color-mix(in oklab, var(--accent) 28%, transparent);';
    }
  });
</script>

<div
  role={kind === 'error' || kind === 'warning' ? 'alert' : 'status'}
  class="flex items-start gap-3 rounded-2xl border px-4 py-3 text-sm font-medium"
  style={styleAttr}
>
  <span class="mt-0.5 shrink-0" aria-hidden="true">
    {#if kind === 'error'}
      <CircleAlert size={18} strokeWidth={1.9} />
    {:else if kind === 'success'}
      <CircleCheck size={18} strokeWidth={1.9} />
    {:else if kind === 'warning'}
      <TriangleAlert size={18} strokeWidth={1.9} />
    {:else}
      <Info size={18} strokeWidth={1.9} />
    {/if}
  </span>
  <span class="flex-1 leading-relaxed">{message}</span>
  {#if onDismiss}
    <button
      type="button"
      class="shrink-0 -m-1 rounded-lg p-1.5 opacity-80 hover:opacity-100 cursor-pointer bg-transparent border-0"
      style="color: inherit"
      aria-label={t(locale, 'close')}
      onclick={onDismiss}
    >
      <X size={16} strokeWidth={2} aria-hidden="true" />
    </button>
  {/if}
</div>
