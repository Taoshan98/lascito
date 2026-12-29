<script lang="ts">
  let {
    checked = $bindable(false),
    label = '',
    hint = '',
    ariaLabel = undefined,
    disabled = false,
    id = undefined,
    onchange = undefined,
  }: {
    checked?: boolean;
    label?: string;
    hint?: string;
    ariaLabel?: string;
    disabled?: boolean;
    id?: string;
    onchange?: (next: boolean) => void;
  } = $props();

  const generatedId = `sw-${Math.random().toString(36).slice(2, 9)}`;
  const inputId = $derived(id ?? generatedId);
</script>

<label for={inputId} class={['switch-row', disabled && 'is-disabled']}>
  <span class="switch-control">
    <input
      id={inputId}
      type="checkbox"
      role="switch"
      class="switch-input"
      aria-checked={checked}
      aria-label={ariaLabel}
      {disabled}
      bind:checked
      onchange={() => onchange?.(checked)}
    />
    <span class="switch-track" aria-hidden="true">
      <span class="switch-thumb"></span>
    </span>
  </span>
  {#if label || hint}
    <span class="switch-copy">
      {#if label}<span class="switch-label">{label}</span>{/if}
      {#if hint}<span class="switch-hint">{hint}</span>{/if}
    </span>
  {/if}
</label>
