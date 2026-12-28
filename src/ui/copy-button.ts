import { iconSvg } from './icons';

/**
 * Accessible Copy Button using Invoker Commands (`command="--copy" commandfor="..."`)
 * following modern-web-guidance ("copy-button"):
 * - External sibling <span class="pa-copy-tip" role="status"> live region toggled via opacity
 * - Icon swap (copy -> check) without disabling the button or dropping focus
 * - Single listener registration (CommandEvent capture OR click fallback, never both)
 * - VoiceOver repeated-message announcement suffix (\u00A0)
 */

const timers = new WeakMap<HTMLElement, ReturnType<typeof setTimeout>>();
let lastMessage = '';
let initialized = false;

function escAttr(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function legacyCopy(text: string): boolean {
  const previousFocus = document.activeElement as HTMLElement | null;
  const field = Object.assign(document.createElement('textarea'), { value: text });
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
  document.body.append(field);
  field.select();
  try {
    return typeof document.execCommand === 'function' && document.execCommand('copy');
  } finally {
    field.remove();
    previousFocus?.focus?.({ preventScroll: true });
  }
}

function reportCopyStatus(button: HTMLElement, ok: boolean): void {
  const tip = button.nextElementSibling as HTMLElement | null;
  const existing = timers.get(button);
  if (existing) clearTimeout(existing);

  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');

  let message = ok ? 'Copied' : 'Copy failed';
  if (message === lastMessage) {
    message += '\u00A0';
  }
  lastMessage = message;

  if (tip) tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => {
    if (tip) tip.textContent = message;
  });

  timers.set(
    button,
    setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (tip) tip.textContent = '';
    }, 2000)
  );
}

export async function copyFromTargetElement(
  button: HTMLElement,
  target: HTMLElement
): Promise<void> {
  const text =
    target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement
      ? target.value
      : (target.innerText || target.textContent || '').trim();
  if (!text) return;

  try {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
      throw new Error('Async Clipboard unavailable');
    }
    await navigator.clipboard.writeText(text);
    reportCopyStatus(button, true);
  } catch {
    if (legacyCopy(text)) {
      reportCopyStatus(button, true);
    } else {
      reportCopyStatus(button, false);
    }
  }
}

export function initCopyButtons(): void {
  if (initialized || typeof window === 'undefined' || typeof document === 'undefined') return;
  initialized = true;

  if ('CommandEvent' in window) {
    document.addEventListener(
      'command',
      (event: Event) => {
        const cmdEvent = event as Event & {
          command?: string;
          source?: HTMLElement | null;
        };
        if (
          cmdEvent.command?.startsWith('--copy') &&
          cmdEvent.source instanceof HTMLElement &&
          event.target instanceof HTMLElement
        ) {
          void copyFromTargetElement(cmdEvent.source, event.target);
        }
      },
      true
    );
  } else {
    document.addEventListener('click', (event: MouseEvent) => {
      if (event.defaultPrevented) return;
      const targetNode = event.target instanceof Element ? event.target : null;
      const button = targetNode?.closest<HTMLButtonElement>('button[command^="--copy"]');
      if (!button) return;
      const targetId = button.getAttribute('commandfor');
      if (!targetId) return;
      const targetEl = document.getElementById(targetId);
      if (targetEl) {
        void copyFromTargetElement(button, targetEl);
      }
    });
  }
}

export function renderCopyButton(options: {
  targetId: string;
  ariaLabel?: string;
  visibleText?: string;
}): string {
  const { targetId, ariaLabel, visibleText } = options;
  const labelAttr = visibleText
    ? ''
    : ` aria-label="${escAttr(ariaLabel || 'Copy text')}"`;

  return `
    <span class="pa-copy-wrap">
      <button type="button" class="pa-copy-btn" command="--copy" commandfor="${escAttr(targetId)}"${labelAttr}>
        <span class="pa-copy-icon pa-copy-icon--idle" aria-hidden="true">${iconSvg('copy', 13)}</span>
        <span class="pa-copy-icon pa-copy-icon--done" aria-hidden="true">${iconSvg('check', 13)}</span>
        ${visibleText ? `<span>${escAttr(visibleText)}</span>` : ''}
      </button>
      <span class="pa-copy-tip" role="status"></span>
    </span>
  `;
}
