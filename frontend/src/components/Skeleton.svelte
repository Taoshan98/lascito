<script lang="ts">
  let {
    lines = 3,
    height = '1rem',
    variant = 'lines',
  }: {
    lines?: number;
    height?: string;
    variant?: 'lines' | 'cards' | 'hero';
  } = $props();
</script>

{#if variant === 'hero'}
  <div class="card space-y-4" aria-hidden="true">
    <div class="skeleton h-6 w-32 rounded-full"></div>
    <div class="skeleton h-10 w-64 max-w-full rounded-xl"></div>
    <div class="skeleton h-4 w-48 max-w-full rounded-lg"></div>
    <div class="flex gap-3 pt-2">
      <div class="skeleton h-12 w-44 rounded-xl"></div>
      <div class="skeleton h-12 w-36 rounded-xl"></div>
    </div>
  </div>
{:else if variant === 'cards'}
  <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-3" aria-hidden="true">
    {#each Array.from({ length: lines }) as _}
      <div class="card space-y-4">
        <div class="flex items-center gap-3">
          <div class="skeleton h-11 w-11 rounded-full shrink-0"></div>
          <div class="flex-1 space-y-2">
            <div class="skeleton h-4 w-2/3 rounded-md"></div>
            <div class="skeleton h-3 w-4/5 rounded-md"></div>
          </div>
        </div>
        <div class="skeleton h-7 w-28 rounded-full"></div>
      </div>
    {/each}
  </div>
{:else}
  <div class="space-y-2.5" aria-hidden="true">
    {#each Array.from({ length: lines }) as _, i}
      <div
        class="skeleton rounded-lg"
        style="height: {height}; width: {i === lines - 1 ? '68%' : '100%'}"
      ></div>
    {/each}
  </div>
{/if}
