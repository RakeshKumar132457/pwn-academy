/**
 * Accessible horizontal scrolling Tabbed Interface following modern-web-guidance ("tabs"):
 * - Uses focusgroup="tablist nomemory" + lazy-loaded @microsoft/focusgroup-polyfill
 * - Ensures role="tablist" and role="tab" remain intact across dynamic SPA re-renders
 * - Syncs aria-selected="true" and focusgroupstart on the active tab
 * - Uses hidden="until-found" on inactive role="tabpanel" elements + beforematch sync for Find-in-Page
 * - IntersectionObserver fallback for horizontal scroll-edge fade indicators
 */

type FocusgroupModule = {
  polyfill: (root?: HTMLElement) => void;
  polyfillBodyAndObserve: () => void;
};

interface FocusgroupGlobalState {
  o?: Set<MutationObserver>;
  m?: Map<HTMLElement, { disconnect?: () => void } | null>;
  g?: {
    disconnect?: () => void;
    observe?: (target: Node, options: MutationObserverInit) => void;
  };
  b?: boolean;
}

let polyfillPromise: Promise<FocusgroupModule | null> | null = null;
let bodyObservingInitialized = false;

export async function ensureFocusgroupSupport(target?: HTMLElement): Promise<void> {
  if (typeof HTMLElement === 'undefined' || Object.hasOwn(HTMLElement.prototype, 'focusGroup')) {
    return;
  }
  if (!polyfillPromise) {
    polyfillPromise = import('@microsoft/focusgroup-polyfill')
      .then((mod) => mod as unknown as FocusgroupModule)
      .catch(() => null);
  }
  const mod = await polyfillPromise;
  if (!mod || typeof document === 'undefined') return;

  if (!bodyObservingInitialized) {
    bodyObservingInitialized = true;
    mod.polyfillBodyAndObserve();
  } else {
    const gState = (globalThis as unknown as { __FOCUSGROUP_POLYFILL__?: FocusgroupGlobalState })
      .__FOCUSGROUP_POLYFILL__;
    gState?.g?.observe?.(document.body, { childList: true, subtree: true });
  }
  if (target && target.isConnected) {
    mod.polyfill(target);
  }
}

export function cleanupFocusgroupPolyfill(): void {
  const gState = (globalThis as unknown as { __FOCUSGROUP_POLYFILL__?: FocusgroupGlobalState })
    .__FOCUSGROUP_POLYFILL__;
  if (!gState) return;
  gState.g?.disconnect?.();
  if (gState.m) {
    for (const fg of gState.m.values()) {
      fg?.disconnect?.();
    }
    gState.m.clear();
  }
  if (gState.o) {
    for (const obs of gState.o) {
      obs.disconnect();
    }
    gState.o.clear();
  }
}

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function initTabsWidget(
  root: HTMLElement,
  onTabChange?: (tabId: string) => void
): { selectTab: (tabId: string, emitChange?: boolean) => void } {
  const tablist = root.querySelector<HTMLElement>('[focusgroup~="tablist"]');
  if (!tablist) {
    return { selectTab: () => undefined };
  }

  const hasNativeFocusGroup =
    typeof HTMLElement !== 'undefined' && Object.hasOwn(HTMLElement.prototype, 'focusGroup');

  const tabs = Array.from(tablist.querySelectorAll<HTMLButtonElement>('button[data-tab-target]'));
  const panels = Array.from(root.querySelectorAll<HTMLElement>('[role="tabpanel"]'));

  if (!hasNativeFocusGroup) {
    if (!tablist.hasAttribute('role')) {
      tablist.setAttribute('role', 'tablist');
    }
    for (const tab of tabs) {
      if (!tab.hasAttribute('role')) {
        tab.setAttribute('role', 'tab');
      }
    }
  }

  void ensureFocusgroupSupport(tablist);

  const syncPanelVisibilityAndFocusability = (panel: HTMLElement, isVisible: boolean): void => {
    if (isVisible) {
      panel.removeAttribute('hidden');
      const hasFocusableChild = panel.querySelector(FOCUSABLE_SELECTOR) !== null;
      if (!hasFocusableChild) {
        panel.setAttribute('tabindex', '0');
      } else {
        panel.removeAttribute('tabindex');
      }
    } else {
      panel.setAttribute('hidden', 'until-found');
      panel.removeAttribute('tabindex');
    }
  };

  let currentSelectedId =
    tabs.find((t) => t.getAttribute('aria-selected') === 'true')?.dataset.tabTarget ||
    tabs[0]?.dataset.tabTarget ||
    '';

  for (const panel of panels) {
    syncPanelVisibilityAndFocusability(panel, panel.id === currentSelectedId);
  }
  if (!hasNativeFocusGroup) {
    for (const tab of tabs) {
      tab.tabIndex = tab.dataset.tabTarget === currentSelectedId ? 0 : -1;
    }
  }

  const selectTab = (targetId: string, emitChange = true, focusTab = false): void => {
    const activeTab = tabs.find((t) => t.dataset.tabTarget === targetId) || tabs[0];
    if (!activeTab) return;
    const chosenId = activeTab.dataset.tabTarget!;
    const changed = chosenId !== currentSelectedId;
    currentSelectedId = chosenId;

    for (const tab of tabs) {
      const isSelected = tab === activeTab;
      tab.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      tab.toggleAttribute('focusgroupstart', isSelected);
      if (!hasNativeFocusGroup) {
        tab.tabIndex = isSelected ? 0 : -1;
      }
    }

    for (const panel of panels) {
      const isMatch = panel.id === chosenId;
      syncPanelVisibilityAndFocusability(panel, isMatch);
    }

    if (typeof activeTab.scrollIntoView === 'function') {
      try {
        activeTab.scrollIntoView({
          block: 'nearest',
          inline: 'nearest',
          container: 'nearest',
        } as ScrollIntoViewOptions);
      } catch {
        activeTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      }
    }

    if (focusTab && document.activeElement !== activeTab) {
      activeTab.focus();
    }
    if (emitChange && changed) {
      onTabChange?.(chosenId);
    }
  };

  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      if (tab.dataset.tabTarget) selectTab(tab.dataset.tabTarget, true, false);
    });
  }

  // Selection-follows-focus when focus moves onto a tab via native focusgroup or polyfill
  tablist.addEventListener('focusin', (e) => {
    const target = e.target instanceof HTMLElement ? e.target.closest<HTMLButtonElement>('button[data-tab-target]') : null;
    if (target?.dataset.tabTarget && target.dataset.tabTarget !== currentSelectedId) {
      selectTab(target.dataset.tabTarget, true, false);
    }
  });

  // Wrapping keyboard arrow navigation (calls preventDefault so focusgroup-polyfill does not double-advance)
  tablist.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft' && e.key !== 'Home' && e.key !== 'End') {
      return;
    }
    const currentIdx = tabs.findIndex((t) => t === document.activeElement);
    if (currentIdx === -1) return;
    e.preventDefault();
    let nextIdx = currentIdx;
    if (e.key === 'ArrowRight') nextIdx = (currentIdx + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = tabs.length - 1;
    const nextTab = tabs[nextIdx];
    if (nextTab?.dataset.tabTarget) {
      selectTab(nextTab.dataset.tabTarget, true, true);
    }
  });

  // Sync tab selection when browser Find-in-Page reveals a hidden="until-found" panel
  for (const panel of panels) {
    panel.addEventListener('beforematch', () => {
      selectTab(panel.id, true, false);
    });
  }

  // IntersectionObserver fallback for scroll-driven edge fade masks
  if (
    typeof CSS !== 'undefined' &&
    typeof CSS.supports === 'function' &&
    !CSS.supports('animation-timeline', 'scroll()') &&
    typeof IntersectionObserver !== 'undefined' &&
    tabs.length >= 2
  ) {
    const first = tabs[0];
    const last = tabs[tabs.length - 1];
    const obs = new IntersectionObserver(
      (entries) => {
        for (const { target, intersectionRatio } of entries) {
          tablist.classList.toggle(
            target === first ? 'more-start' : 'more-end',
            intersectionRatio < 1
          );
        }
      },
      { root: tablist, threshold: 1, rootMargin: '1px' }
    );
    obs.observe(first);
    obs.observe(last);
  }

  return { selectTab };
}
