<script lang="ts">
  import { onMount } from 'svelte';
  import { CircleAlert, CircleCheck, Info, TriangleAlert, X } from '@lucide/svelte';
  import { t, type Locale } from '../lib/i18n';
  import { dismissToast, subscribeToasts, type ToastItem } from '../lib/toast';

  let { locale }: { locale: Locale } = $props();
  let items = $state<ToastItem[]>([]);
  let containerEl: HTMLDivElement | undefined = $state();
  let timers = new Map<number, ReturnType<typeof setTimeout>>();
  let paused = new Set<number>();

  function clearTimer(id: number) {
    const handle = timers.get(id);
    if (handle) {
      clearTimeout(handle);
      timers.delete(id);
    }
  }

  function scheduleAutoDismiss(item: ToastItem) {
    if (item.durationMs <= 0 || timers.has(item.id) || paused.has(item.id)) return;
    const handle = setTimeout(() => {
      timers.delete(item.id);
      dismissToast(item.id);
    }, item.durationMs);
    timers.set(item.id, handle);
  }

  function pauseItem(id: number) {
    paused.add(id);
    clearTimer(id);
  }

  function resumeItem(item: ToastItem) {
    paused.delete(item.id);
    scheduleAutoDismiss(item);
  }

  function hasOpenModalDialog(): boolean {
    if (typeof document === 'undefined') return false;
    return Boolean(document.querySelector('dialog[open]'));
  }

  function syncPopover() {
    if (!containerEl || !('showPopover' in HTMLElement.prototype)) return;
    try {
      if (items.length > 0 && !hasOpenModalDialog()) {
        if (!containerEl.matches(':popover-open')) {
          containerEl.showPopover();
        }
      } else if (containerEl.matches(':popover-open')) {
        containerEl.hidePopover();
      }
    } catch {
      // ignore popover state race
    }
  }

  onMount(() => {
    const unsub = subscribeToasts((next) => {
      items = next;
      const alive = new Set(next.map((i) => i.id));
      for (const id of timers.keys()) {
        if (!alive.has(id)) clearTimer(id);
      }
      for (const it of next) {
        scheduleAutoDismiss(it);
      }
      queueMicrotask(syncPopover);
    });
    return () => {
      unsub();
      for (const id of timers.keys()) clearTimer(id);
    };
  });
</script>

<p class="visually-hidden">{t(locale, 'notificationsLabel')}</p>
<div
  bind:this={containerEl}
  popover="manual"
  role="region"
  aria-label={t(locale, 'notificationsLabel')}
  aria-live="polite"
  aria-relevant="additions text"
  class={['toast-stack', items.length > 0 && 'has-toasts']}
>
  {#each items as item (item.id)}
    <div
      class="toast-item toast-{item.kind}"
      role="status"
      onmouseenter={() => pauseItem(item.id)}
      onmouseleave={() => resumeItem(item)}
      onfocusin={() => pauseItem(item.id)}
      onfocusout={() => resumeItem(item)}
    >
      <span class="toast-icon" aria-hidden="true">
        {#if item.kind === 'success'}
          <CircleCheck size={18} strokeWidth={2} />
        {:else if item.kind === 'error'}
          <CircleAlert size={18} strokeWidth={2} />
        {:else if item.kind === 'warning'}
          <TriangleAlert size={18} strokeWidth={2} />
        {:else}
          <Info size={18} strokeWidth={2} />
        {/if}
      </span>
      <span class="toast-msg">{item.message}</span>
      <button
        type="button"
        class="toast-close"
        aria-label={t(locale, 'close')}
        onclick={() => dismissToast(item.id)}
      >
        <X size={15} strokeWidth={2} aria-hidden="true" />
      </button>
    </div>
  {/each}
</div>
