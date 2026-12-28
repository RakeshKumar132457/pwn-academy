export interface DialogHandle {
  open: () => void;
  close: () => void;
}

/**
 * Native <dialog closedby="any"> modal enhancer per modern-web-guidance ("light-dismiss-a-dialog").
 */
export function enhanceModalDialog(dialog: HTMLDialogElement, onClose?: () => void): DialogHandle {
  const supportsClosedBy =
    typeof HTMLDialogElement !== 'undefined' && 'closedBy' in HTMLDialogElement.prototype;

  if (!supportsClosedBy && dialog.getAttribute('closedby') === 'any') {
    dialog.addEventListener('click', (event: MouseEvent) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside && dialog.open) dialog.close();
    });
  }

  dialog.addEventListener('close', () => onClose?.());

  return {
    open: () => {
      if (!dialog.open) {
        if (typeof dialog.showModal === 'function') dialog.showModal();
        else dialog.setAttribute('open', '');
      }
    },
    close: () => {
      if (dialog.open) {
        if (typeof dialog.close === 'function') dialog.close();
        else dialog.removeAttribute('open');
      }
    },
  };
}
