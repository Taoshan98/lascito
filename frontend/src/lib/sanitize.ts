import { marked } from 'marked';

const ALLOWED_ELEMENTS = [
  'p',
  'br',
  'h1',
  'h2',
  'h3',
  'h4',
  'strong',
  'b',
  'em',
  'i',
  'u',
  's',
  'ul',
  'ol',
  'li',
  'blockquote',
  'code',
  'pre',
  'hr',
  'a',
];
const ALLOWED_ATTRIBUTES = ['href', 'title', 'target', 'rel'];

let domPurifyPromise: Promise<{ sanitize: (html: string, cfg: Record<string, unknown>) => string }> | null = null;

function loadDOMPurify() {
  domPurifyPromise ??= import('dompurify').then((mod) => (mod.default ?? mod) as unknown as {
    sanitize: (html: string, cfg: Record<string, unknown>) => string;
  });
  return domPurifyPromise;
}

/**
 * Renders untrusted Markdown into `el` safely using the native Sanitizer API
 * when supported, with a lazy-loaded DOMPurify fallback matching native rules.
 */
export async function renderSafeMarkdown(el: HTMLElement, markdown: string): Promise<void> {
  const html = await marked.parse(markdown || '', { async: true, breaks: true, gfm: true });
  const anyEl = el as unknown as {
    setHTML?: (input: string, opts?: { sanitizer?: { elements: string[]; attributes: string[] } }) => void;
  };
  if ('setHTML' in Element.prototype && typeof anyEl.setHTML === 'function') {
    anyEl.setHTML(html, {
      sanitizer: { elements: ALLOWED_ELEMENTS, attributes: ALLOWED_ATTRIBUTES },
    });
  } else {
    const DOMPurify = await loadDOMPurify();
    el.innerHTML = DOMPurify.sanitize(html, {
      ALLOWED_TAGS: [...ALLOWED_ELEMENTS, '#text'],
      ALLOWED_ATTR: ALLOWED_ATTRIBUTES,
      ALLOW_ARIA_ATTR: false,
      ALLOW_DATA_ATTR: false,
      KEEP_CONTENT: false,
    });
  }
  // Ensure external links open safely
  for (const link of el.querySelectorAll('a[href]')) {
    const href = link.getAttribute('href') || '';
    if (!/^https?:\/\//i.test(href) && !/^mailto:/i.test(href)) {
      link.removeAttribute('href');
    } else {
      link.setAttribute('rel', 'noopener noreferrer');
      link.setAttribute('target', '_blank');
    }
  }
}
