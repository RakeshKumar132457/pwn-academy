let domPurifyPromise: Promise<{
  sanitize: (dirty: string, cfg: Record<string, unknown>) => string;
}> | null = null;

function loadDOMPurify() {
  domPurifyPromise ??= import('dompurify').then((mod) => (mod.default ?? mod) as never);
  return domPurifyPromise;
}

/**
 * Safely sanitizes and inserts untrusted HTML per modern-web-guidance ("sanitize-untrusted-html"):
 * - Uses native Element.prototype.setHTML() when available
 * - Lazy-loads DOMPurify fallback configured to match native Sanitizer behavior
 */
export async function safeSetHTML(
  el: Element,
  untrustedHtml: string,
  allowedElements: string[] = ['p', 'b', 'i', 'em', 'strong', 'code', 'span']
): Promise<void> {
  const attributes = ['class'];
  const proto = Element.prototype as Element & {
    setHTML?: (
      html: string,
      options?: { sanitizer?: { elements?: string[]; attributes?: string[] } }
    ) => void;
  };

  if ('setHTML' in proto && typeof proto.setHTML === 'function') {
    proto.setHTML.call(el, untrustedHtml, {
      sanitizer: { elements: allowedElements, attributes },
    });
    return;
  }

  const DOMPurify = await loadDOMPurify();
  el.innerHTML = DOMPurify.sanitize(untrustedHtml, {
    ALLOWED_TAGS: [...allowedElements, '#text'],
    ALLOWED_ATTR: attributes,
    ALLOW_ARIA_ATTR: false,
    ALLOW_DATA_ATTR: false,
    KEEP_CONTENT: false,
  });
}
