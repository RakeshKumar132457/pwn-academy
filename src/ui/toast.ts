export type ToastTone = 'info' | 'success' | 'warning' | 'danger';

let stackEl: HTMLElement | null = null;

export function showToast(message: string, tone: ToastTone = 'info', durationMs = 3200): void {
  if (!stackEl || !document.body.contains(stackEl)) {
    stackEl = document.createElement('div');
    stackEl.className = 'pa-toast-stack';
    stackEl.setAttribute('role', 'status');
    stackEl.setAttribute('aria-live', 'polite');
    document.body.appendChild(stackEl);
  }

  const item = document.createElement('div');
  item.className = `pa-toast pa-toast--${tone}`;
  item.textContent = message;
  stackEl.appendChild(item);

  window.setTimeout(() => {
    item.classList.add('is-exiting');
    window.setTimeout(() => item.remove(), 220);
  }, durationMs);
}
