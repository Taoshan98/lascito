import type { Attachment } from 'svelte/attachments';

let supportsDisplayTransition: boolean | undefined;

function canTransitionDisplay(): boolean {
  if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
  if (typeof window === 'undefined' || !window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
    return false;
  }
  const probe = document.createElement('div');
  probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block;';
  document.body.appendChild(probe);
  getComputedStyle(probe).display;
  probe.style.display = 'none';
  supportsDisplayTransition = getComputedStyle(probe).display === 'block';
  probe.remove();
  return supportsDisplayTransition;
}

function supportsTopLayerExit(): boolean {
  return typeof window !== 'undefined' && Boolean(window.CSS?.supports?.('overlay', 'auto')) && canTransitionDisplay();
}

/**
 * Closes a native `<dialog>` with smooth exit animation fallback for browsers
 * lacking `overlay` or discrete `display` transitions (e.g., Firefox / Safari).
 */
export async function closeDialog(el: HTMLDialogElement | undefined): Promise<void> {
  if (!el || !el.open) return;
  if (!supportsTopLayerExit()) {
    el.setAttribute('data-closing', '');
    const animations = el.getAnimations({ subtree: true });
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 400)),
      ]);
    }
    if (!el.hasAttribute('data-closing')) return;
    el.removeAttribute('data-closing');
  }
  el.close();
}

/**
 * Svelte attachment adding `closedby="any"` light-dismiss (with Safari fallback)
 * and smooth animated `Esc` dismissal for native `<dialog>` modals.
 */
export function modalDialog(opts?: { lightDismiss?: boolean }): Attachment<HTMLDialogElement> {
  return (node) => {
    const lightDismiss = opts?.lightDismiss !== false;
    if (lightDismiss) {
      node.setAttribute('closedby', 'any');
    }

    const onCancel = (event: Event) => {
      if (!supportsTopLayerExit()) {
        event.preventDefault();
        void closeDialog(node);
      }
    };

    const onClick = (event: MouseEvent) => {
      if (!lightDismiss || event.target !== node) return;
      const rect = node.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) {
        void closeDialog(node);
      }
    };

    node.addEventListener('cancel', onCancel);
    const needsLightDismissFallback = typeof HTMLDialogElement !== 'undefined' && !('closedBy' in HTMLDialogElement.prototype);
    if (lightDismiss && needsLightDismissFallback) {
      node.addEventListener('click', onClick);
    }

    return () => {
      node.removeEventListener('cancel', onCancel);
      node.removeEventListener('click', onClick);
    };
  };
}
