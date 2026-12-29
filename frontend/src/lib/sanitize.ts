import { marked } from 'marked';
import {
  enhanceSanitizedMarkdown,
  MD_ALLOWED_ATTRIBUTES,
  MD_ALLOWED_ELEMENTS,
  preprocessMarkdownHtml,
} from './markdownFormat';

let domPurifyPromise: Promise<{ sanitize: (html: string, cfg: Record<string, unknown>) => string }> | null = null;

function loadDOMPurify() {
  domPurifyPromise ??= import('dompurify').then((mod) => (mod.default ?? mod) as unknown as {
    sanitize: (html: string, cfg: Record<string, unknown>) => string;
  });
  return domPurifyPromise;
}

/**
 * Renders untrusted GFM Markdown into `el` safely using the native Sanitizer API
 * when supported, with a lazy-loaded DOMPurify fallback matching native rules.
 * Supports tables, strikethrough, non-interactive task badges, code blocks, and GitHub callouts.
 */
export async function renderSafeMarkdown(el: HTMLElement, markdown: string): Promise<void> {
  const parsed = await marked.parse(markdown || '', { async: true, breaks: true, gfm: true });
  const html = preprocessMarkdownHtml(parsed);
  const anyEl = el as unknown as {
    setHTML?: (input: string, opts?: { sanitizer?: { elements: string[]; attributes: string[] } }) => void;
  };
  if ('setHTML' in Element.prototype && typeof anyEl.setHTML === 'function') {
    anyEl.setHTML(html, {
      sanitizer: { elements: MD_ALLOWED_ELEMENTS, attributes: MD_ALLOWED_ATTRIBUTES },
    });
  } else {
    const DOMPurify = await loadDOMPurify();
    el.innerHTML = DOMPurify.sanitize(html, {
      ALLOWED_TAGS: [...MD_ALLOWED_ELEMENTS, '#text'],
      ALLOWED_ATTR: MD_ALLOWED_ATTRIBUTES,
      ALLOW_ARIA_ATTR: false,
      ALLOW_DATA_ATTR: false,
      KEEP_CONTENT: false,
    });
  }
  enhanceSanitizedMarkdown(el);
}
