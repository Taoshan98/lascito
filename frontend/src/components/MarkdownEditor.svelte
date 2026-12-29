<script lang="ts">
  import { tick } from 'svelte';
  import {
    Bold,
    CheckSquare,
    Code,
    Columns2,
    Eye,
    FileCode2,
    Heading1,
    Heading2,
    Heading3,
    Italic,
    Link2,
    List,
    ListOrdered,
    Minus,
    Pencil,
    Quote,
    Strikethrough,
    Table,
  } from '@lucide/svelte';
  import { t, type Locale } from '../lib/i18n';
  import { renderSafeMarkdown } from '../lib/sanitize';

  let {
    locale,
    id = 'lt-md',
    placeholder = '',
    required = false,
    fullHeight = false,
    mode = $bindable<'write' | 'preview' | 'split'>('split'),
    value = $bindable(''),
  }: {
    locale: Locale;
    id?: string;
    placeholder?: string;
    required?: boolean;
    fullHeight?: boolean;
    mode?: 'write' | 'preview' | 'split';
    value: string;
  } = $props();

  let taEl: HTMLTextAreaElement | undefined = $state();
  let previewEl: HTMLElement | undefined = $state();
  let calloutKind = $state<'NOTE' | 'TIP' | 'IMPORTANT' | 'WARNING'>('NOTE');

  $effect(() => {
    if (previewEl && (mode === 'preview' || mode === 'split')) {
      void renderSafeMarkdown(previewEl, value);
    }
  });

  async function replaceSelection(
    transform: (selected: string) => { text: string; selStartOffset?: number; selEndOffset?: number },
  ) {
    if (!taEl) return;
    const start = taEl.selectionStart ?? value.length;
    const end = taEl.selectionEnd ?? value.length;
    const selected = value.slice(start, end);
    const { text, selStartOffset, selEndOffset } = transform(selected);
    value = value.slice(0, start) + text + value.slice(end);
    await tick();
    taEl.focus();
    const s = selStartOffset !== undefined ? start + selStartOffset : start + text.length;
    const e = selEndOffset !== undefined ? start + selEndOffset : s;
    taEl.setSelectionRange(s, e);
  }

  function wrap(prefix: string, suffix: string, fallback: string) {
    void replaceSelection((sel) => {
      const inner = sel || fallback;
      const text = `${prefix}${inner}${suffix}`;
      return { text, selStartOffset: prefix.length, selEndOffset: prefix.length + inner.length };
    });
  }

  function prefixLine(prefix: string) {
    void replaceSelection((sel) => {
      const lines = (sel || '').split('\n');
      const text = lines.map((l) => `${prefix}${l}`).join('\n');
      return { text };
    });
  }

  function insertBlock(block: string) {
    void replaceSelection((sel) => {
      const lead = taEl && taEl.selectionStart > 0 && value[taEl.selectionStart - 1] !== '\n' ? '\n\n' : '';
      const text = sel ? `${lead}${block}\n${sel}` : `${lead}${block}\n`;
      return { text };
    });
  }

  function insertCallout(kind: 'NOTE' | 'TIP' | 'IMPORTANT' | 'WARNING') {
    const labelMap = {
      NOTE: t(locale, 'mdCalloutNote'),
      TIP: t(locale, 'mdCalloutTip'),
      IMPORTANT: t(locale, 'mdCalloutImportant'),
      WARNING: t(locale, 'mdCalloutWarning'),
    };
    insertBlock(`> [!${kind}]\n> ${labelMap[kind]}…`);
  }

  function handleKeydown(e: KeyboardEvent) {
    if (!(e.metaKey || e.ctrlKey)) return;
    const key = e.key.toLowerCase();
    if (key === 'b') {
      e.preventDefault();
      wrap('**', '**', 'bold');
    } else if (key === 'i') {
      e.preventDefault();
      wrap('*', '*', 'italic');
    } else if (key === 'k') {
      e.preventDefault();
      wrap('[', '](https://)', 'link');
    }
  }

  let wordCount = $derived(value.trim() ? value.trim().split(/\s+/).length : 0);
  let charCount = $derived(value.length);
</script>

<div class="space-y-2.5">
  <!-- Toolbar + View Mode Switcher -->
  <div class="flex flex-wrap items-center justify-between gap-2">
    <div class="md-toolbar flex-1 min-w-0" role="toolbar" aria-label={t(locale, 'writeTab')}>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdH1')} aria-label={t(locale, 'mdH1')} onclick={() => prefixLine('# ')}>
        <Heading1 size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdH2')} aria-label={t(locale, 'mdH2')} onclick={() => prefixLine('## ')}>
        <Heading2 size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdH3')} aria-label={t(locale, 'mdH3')} onclick={() => prefixLine('### ')}>
        <Heading3 size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <span class="md-tool-sep" aria-hidden="true"></span>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdBold')} aria-label={t(locale, 'mdBold')} onclick={() => wrap('**', '**', 'text')}>
        <Bold size={15} strokeWidth={2.2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdItalic')} aria-label={t(locale, 'mdItalic')} onclick={() => wrap('*', '*', 'text')}>
        <Italic size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdStrike')} aria-label={t(locale, 'mdStrike')} onclick={() => wrap('~~', '~~', 'text')}>
        <Strikethrough size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <span class="md-tool-sep" aria-hidden="true"></span>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdCode')} aria-label={t(locale, 'mdCode')} onclick={() => wrap('`', '`', 'code')}>
        <Code size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button
        type="button"
        class="md-tool-btn"
        title={t(locale, 'mdCodeBlock')}
        aria-label={t(locale, 'mdCodeBlock')}
        onclick={() => insertBlock('```text\n...\n```')}
      >
        <FileCode2 size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdLink')} aria-label={t(locale, 'mdLink')} onclick={() => wrap('[', '](https://)', 'link')}>
        <Link2 size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <span class="md-tool-sep" aria-hidden="true"></span>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdQuote')} aria-label={t(locale, 'mdQuote')} onclick={() => prefixLine('> ')}>
        <Quote size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdBulletList')} aria-label={t(locale, 'mdBulletList')} onclick={() => prefixLine('- ')}>
        <List size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdNumberList')} aria-label={t(locale, 'mdNumberList')} onclick={() => prefixLine('1. ')}>
        <ListOrdered size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdChecklist')} aria-label={t(locale, 'mdChecklist')} onclick={() => prefixLine('- [ ] ')}>
        <CheckSquare size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <span class="md-tool-sep" aria-hidden="true"></span>
      <button
        type="button"
        class="md-tool-btn"
        title={t(locale, 'mdTable')}
        aria-label={t(locale, 'mdTable')}
        onclick={() => insertBlock('| A | B | C |\n| --- | --- | --- |\n| 1 | 2 | 3 |')}
      >
        <Table size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <button type="button" class="md-tool-btn" title={t(locale, 'mdHr')} aria-label={t(locale, 'mdHr')} onclick={() => insertBlock('---')}>
        <Minus size={15} strokeWidth={2} aria-hidden="true" />
      </button>
      <div class="inline-flex items-center gap-1 pl-1">
        <label for="{id}-callout" class="visually-hidden">{t(locale, 'mdCallouts')}</label>
        <select
          id="{id}-callout"
          style="min-height: 32px; padding: 0.2rem 2rem 0.2rem 0.55rem; font-size: 0.78rem; width: auto; border-radius: 0.55rem;"
          value={calloutKind}
          onchange={(e) => {
            const k = (e.currentTarget as HTMLSelectElement).value as 'NOTE' | 'TIP' | 'IMPORTANT' | 'WARNING';
            calloutKind = k;
            insertCallout(k);
          }}
        >
          <option value="NOTE">{t(locale, 'mdCalloutNote')}</option>
          <option value="TIP">{t(locale, 'mdCalloutTip')}</option>
          <option value="IMPORTANT">{t(locale, 'mdCalloutImportant')}</option>
          <option value="WARNING">{t(locale, 'mdCalloutWarning')}</option>
        </select>
        <button
          type="button"
          class="md-tool-btn text-xs"
          onclick={() => insertCallout(calloutKind)}
        >
          + {t(locale, 'mdCallouts')}
        </button>
      </div>
    </div>

    <div class="seg-toggle shrink-0" role="group" aria-label={t(locale, 'mdModeWrite')}>
      <button
        type="button"
        class="seg-btn inline-flex items-center gap-1"
        aria-pressed={mode === 'write'}
        onclick={() => (mode = 'write')}
      >
        <Pencil size={13} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'mdModeWrite')}</span>
      </button>
      <button
        type="button"
        class="seg-btn inline-flex items-center gap-1"
        aria-pressed={mode === 'preview'}
        onclick={() => (mode = 'preview')}
      >
        <Eye size={13} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'mdModePreview')}</span>
      </button>
      <button
        type="button"
        class="seg-btn hidden lg:inline-flex items-center gap-1"
        aria-pressed={mode === 'split'}
        onclick={() => (mode = 'split')}
      >
        <Columns2 size={13} strokeWidth={2} aria-hidden="true" />
        <span>{t(locale, 'mdModeSplit')}</span>
      </button>
    </div>
  </div>

  <!-- Panes -->
  <div class={['grid gap-4', mode === 'split' ? 'lg:grid-cols-2' : 'grid-cols-1']}>
    <div class={mode === 'preview' ? 'hidden' : 'block'}>
      <label for={id} class="visually-hidden">{t(locale, 'writeTab')}</label>
      <textarea
        bind:this={taEl}
        {id}
        rows={fullHeight ? 20 : 12}
        {placeholder}
        {required}
        class="font-mono text-sm leading-relaxed"
        style={fullHeight
          ? 'min-height: clamp(24rem, 58vh, 48rem); resize: vertical;'
          : 'min-height: 18rem; max-height: 28rem;'}
        onkeydown={handleKeydown}
        bind:value
      ></textarea>
    </div>

    <div class={mode === 'write' ? 'hidden' : mode === 'split' ? 'hidden lg:block' : 'block'}>
      <div
        class="rounded-2xl border p-5 overflow-y-auto prose-letter prose-editorial"
        style="border-color: var(--border); background-color: var(--surface-elevated); scrollbar-width: thin; scrollbar-color: var(--scrollbar-thumb) var(--scrollbar-track); {fullHeight ? 'min-height: clamp(24rem, 58vh, 48rem);' : 'min-height: 18rem; max-height: 28rem;'}"
        bind:this={previewEl}
      ></div>
    </div>
  </div>

  <div class="flex items-center justify-between gap-2 text-xs tabular-nums" style="color: var(--ink-muted)">
    <span>{t(locale, 'markdownHint')}</span>
    <span>{wordCount} {t(locale, 'mdWords')} · {charCount} {t(locale, 'mdChars')}</span>
  </div>
</div>
