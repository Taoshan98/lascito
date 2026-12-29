<script lang="ts">
  let { size = 20, class: cls = '' }: { size?: number; class?: string } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 32 32"
  fill="none"
  xmlns="http://www.w3.org/2000/svg"
  class={cls}
  aria-hidden="true"
>
  <rect
    x="3.5"
    y="6.5"
    width="25"
    height="19"
    rx="4.5"
    stroke="currentColor"
    stroke-width="2.1"
    stroke-linejoin="round"
  />
  <path
    d="M5 9.2L14.15 16.45C15.23 17.31 16.77 17.31 17.85 16.45L27 9.2"
    stroke="currentColor"
    stroke-width="2.1"
    stroke-linecap="round"
    stroke-linejoin="round"
  />
  <circle cx="16" cy="17.2" r="3.4" fill="currentColor" />
  <circle cx="16" cy="17.2" r="1.2" fill="var(--card, #ffffff)" />
</svg>
