import { LABS_CATALOG } from '../shared/labs-catalog';
import { getLessonForLab } from '../shared/lessons-catalog';
import {
  AcademyStatus,
  HttpTemplate,
  LabDefinition,
  LabId,
  PrimarySection,
  ProxyLogEntry,
  SimulatedHttpResponse,
} from '../shared/types';
import { PwnAcademyClient } from './api/academy-client';
import { initCopyButtons, renderCopyButton } from './ui/copy-button';
import { DialogHandle, enhanceModalDialog } from './ui/dialog';
import { iconSvg } from './ui/icons';
import { cleanupFocusgroupPolyfill } from './ui/tabs';
import { showToast } from './ui/toast';
import {
  LabFilterKind,
  LabsViewCallbacks,
  renderActiveLabView,
  renderLabsCatalogView,
} from './views/labs-view';
import { renderLearnView } from './views/learn-view';
import { renderResourcesView, ResourceFilter } from './views/resources-view';
import { renderToolsView, ToolSubTab } from './views/tools-view';

function esc(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

const VALID_LAB_IDS = new Set<string>(LABS_CATALOG.map((l) => l.id));

const TOOL_SUBTAB_TITLES: Record<ToolSubTab, string> = {
  repeater: 'HTTP Repeater',
  history: 'HTTP Traffic Log',
  jwt: 'JWT Inspector',
  utils: 'Encoders, IP & Rate-Limit Utils',
};

export class PwnAcademyApp {
  private root: HTMLElement;
  private client: PwnAcademyClient;
  private status: AcademyStatus | null = null;

  private activeSection: PrimarySection = 'learn';
  private activeLessonId: LabId = LABS_CATALOG[0].id;
  private activeLabId: LabId | null = null;
  private toolsContextLabId: LabId | null = null;
  private activeToolSubTab: ToolSubTab = 'repeater';

  private labFilter: LabFilterKind = 'all';
  private labSearchQuery = '';
  private resourceFilter: ResourceFilter = 'all';

  private proxyLogs: ProxyLogEntry[] = [];
  private nextLogId = 1;
  private repeaterDraft: HttpTemplate = structuredClone(
    LABS_CATALOG[0].baselineRequest
  );
  private lastRepeaterResponse: SimulatedHttpResponse | null = null;

  private modalDialog!: HTMLDialogElement;
  private modalHandle!: DialogHandle;
  private suppressHashTarget: string | null = null;
  private navResizeObserver: ResizeObserver | null = null;
  private syncNavLayout: ((forceMeasure?: boolean) => void) | null = null;
  private lastHeaderSignature = '0 / 10|Connecting...';
  private destroyed = false;
  private cleanupScrollListener: (() => void) | null = null;
  private cleanupNavFallbackListeners: (() => void) | null = null;

  private readonly boundHashHandler = () => {
    if (this.suppressHashTarget && window.location.hash === this.suppressHashTarget) {
      this.suppressHashTarget = null;
      this.updateHeader();
      this.updateDocumentTitle();
      return;
    }
    this.suppressHashTarget = null;
    this.syncRouteFromHash();
    this.renderView();
  };

  constructor(root: HTMLElement) {
    this.root = root;
    this.client = new PwnAcademyClient();
    this.setupModal();
  }

  private setupModal(): void {
    this.modalDialog = document.createElement('dialog');
    this.modalDialog.className = 'pa-dialog';
    this.modalDialog.setAttribute('closedby', 'any');
    this.modalDialog.setAttribute('aria-labelledby', 'pa-modal-title');
    document.body.appendChild(this.modalDialog);
    this.modalHandle = enhanceModalDialog(this.modalDialog);
  }

  public async mount(): Promise<void> {
    initCopyButtons();
    this.renderShell();
    this.initResponsiveNavbar();
    this.initScrollHeaderFallback();
    this.syncRouteFromHash();
    window.addEventListener('hashchange', this.boundHashHandler);

    this.status = await this.client.init();
    this.updateHeader();
    this.renderView();
  }

  public destroy(): void {
    this.destroyed = true;
    window.removeEventListener('hashchange', this.boundHashHandler);
    this.navResizeObserver?.disconnect();
    this.navResizeObserver = null;
    this.syncNavLayout = null;
    this.cleanupScrollListener?.();
    this.cleanupScrollListener = null;
    this.cleanupNavFallbackListeners?.();
    this.cleanupNavFallbackListeners = null;
    cleanupFocusgroupPolyfill();
    this.modalDialog.remove();
  }

  /**
   * Responsive Single-Tree Primary Navigation per modern-web-guidance ("navbar"):
   * Measures inline row fit (scrollWidth <= clientWidth), toggles .is-wide on header,
   * and synchronizes native popover="auto" attribute for collapsed narrow viewports.
   */
  private initResponsiveNavbar(): void {
    const header = this.root.querySelector<HTMLElement>('.pa-topbar');
    const inner = this.root.querySelector<HTMLElement>('.pa-topbar-inner');
    const menuBtn = this.root.querySelector<HTMLButtonElement>('#pa-menu-btn');
    const menu = this.root.querySelector<HTMLElement>('#pa-site-menu');
    if (!header || !inner || !menuBtn || !menu) return;

    const hasNativePopover =
      typeof HTMLElement !== 'undefined' &&
      Object.hasOwn(HTMLElement.prototype, 'popover');

    let lastCollapsedWidth = 0;

    const syncLayout = (forceMeasure = false): void => {
      const currentlyWide = header.classList.contains('is-wide');
      const currentHeaderWidth = header.clientWidth;

      if (!currentlyWide && !forceMeasure && currentHeaderWidth <= lastCollapsedWidth) {
        return;
      }

      const wasOpen = hasNativePopover
        ? typeof menu.matches === 'function' && menu.matches(':popover-open')
        : menu.classList.contains('is-open');

      header.classList.add('is-measuring', 'is-wide');
      const fitsInline = inner.scrollWidth <= inner.clientWidth;

      if (fitsInline) {
        header.classList.add('is-wide');
        menu.removeAttribute('popover');
        menu.classList.remove('is-open');
        menuBtn.setAttribute('aria-expanded', 'false');
      } else {
        lastCollapsedWidth = currentHeaderWidth;
        header.classList.remove('is-wide');
        menu.setAttribute('popover', 'auto');
        if (wasOpen) {
          if (hasNativePopover && typeof (menu as HTMLElement & { showPopover?: () => void }).showPopover === 'function') {
            try {
              (menu as HTMLElement & { showPopover: () => void }).showPopover();
            } catch {
              // Ignore if detached
            }
          } else {
            menu.classList.add('is-open');
            menuBtn.setAttribute('aria-expanded', 'true');
          }
        }
      }

      if (typeof requestAnimationFrame === 'function') {
        requestAnimationFrame(() => header.classList.remove('is-measuring'));
      } else {
        header.classList.remove('is-measuring');
      }
    };

    this.syncNavLayout = syncLayout;
    syncLayout(true);

    if (typeof ResizeObserver !== 'undefined') {
      this.navResizeObserver = new ResizeObserver(() => syncLayout(false));
      this.navResizeObserver.observe(header);
      this.navResizeObserver.observe(menu);
    }

    if (
      typeof document !== 'undefined' &&
      'fonts' in document &&
      document.fonts?.ready
    ) {
      void document.fonts.ready.then(() => {
        if (!this.destroyed) {
          syncLayout(true);
        }
      });
    }

    menu.addEventListener('toggle', (e) => {
      const toggleEvt = e as Event & { newState?: string };
      menuBtn.setAttribute('aria-expanded', toggleEvt.newState === 'open' ? 'true' : 'false');
    });

    // Close collapsed mobile popover after selecting a workspace link
    menu.addEventListener('click', (e) => {
      const link = e.target instanceof Element ? e.target.closest('a.pa-nav-link') : null;
      if (!link || header.classList.contains('is-wide')) return;
      if (
        hasNativePopover &&
        typeof (menu as HTMLElement & { hidePopover?: () => void }).hidePopover === 'function' &&
        menu.matches(':popover-open')
      ) {
        (menu as HTMLElement & { hidePopover: () => void }).hidePopover();
      } else {
        menu.classList.remove('is-open');
        menuBtn.setAttribute('aria-expanded', 'false');
      }
    });

    // Manual fallback when native Popover API is absent
    if (!hasNativePopover) {
      const onBtnClick = () => {
        if (header.classList.contains('is-wide')) return;
        const nextOpen = !menu.classList.contains('is-open');
        menu.classList.toggle('is-open', nextOpen);
        menuBtn.setAttribute('aria-expanded', String(nextOpen));
      };
      const onDocKeydown = (e: KeyboardEvent) => {
        if (e.key === 'Escape' && menu.classList.contains('is-open')) {
          menu.classList.remove('is-open');
          menuBtn.setAttribute('aria-expanded', 'false');
          menuBtn.focus();
        }
      };
      const onDocClick = (e: MouseEvent) => {
        if (!menu.classList.contains('is-open')) return;
        const t = e.target as Node | null;
        if (t && !menu.contains(t) && !menuBtn.contains(t)) {
          menu.classList.remove('is-open');
          menuBtn.setAttribute('aria-expanded', 'false');
        }
      };
      menuBtn.addEventListener('click', onBtnClick);
      document.addEventListener('keydown', onDocKeydown);
      document.addEventListener('click', onDocClick);
      this.cleanupNavFallbackListeners = () => {
        menuBtn.removeEventListener('click', onBtnClick);
        document.removeEventListener('keydown', onDocKeydown);
        document.removeEventListener('click', onDocClick);
      };
    }
  }

  private initScrollHeaderFallback(): void {
    if (
      typeof CSS !== 'undefined' &&
      typeof CSS.supports === 'function' &&
      CSS.supports('container-type', 'scroll-state')
    ) {
      return;
    }
    const bar = this.root.querySelector<HTMLElement>('.pa-topbar');
    if (!bar || typeof window === 'undefined') return;
    let lastY = window.scrollY;
    const onScroll = () => {
      const maxScroll = Math.max(
        0,
        document.documentElement.scrollHeight - window.innerHeight
      );
      const y = Math.max(0, Math.min(window.scrollY, maxScroll));
      if (y === lastY) return;
      bar.classList.toggle('is-hidden', y > lastY && y > bar.offsetHeight);
      lastY = y;
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    this.cleanupScrollListener = () => window.removeEventListener('scroll', onScroll);
  }

  private syncRouteFromHash(): void {
    const raw = (window.location.hash || '').replace(/^#\/?/, '').trim();
    if (!raw) {
      this.activeSection = 'learn';
      this.activeLessonId = LABS_CATALOG[0].id;
      return;
    }

    const [sec, sub] = raw.split('/');
    if (sec === 'learn') {
      this.activeSection = 'learn';
      this.activeLessonId =
        sub && VALID_LAB_IDS.has(sub) ? (sub as LabId) : LABS_CATALOG[0].id;
      return;
    }

    if (sec === 'labs') {
      this.activeSection = 'labs';
      this.activeLabId = sub && VALID_LAB_IDS.has(sub) ? (sub as LabId) : null;
      return;
    }

    if (sec === 'tools') {
      this.activeSection = 'tools';
      this.activeToolSubTab =
        sub === 'repeater' || sub === 'history' || sub === 'jwt' || sub === 'utils'
          ? sub
          : 'repeater';
      return;
    }

    if (sec === 'resources') {
      this.activeSection = 'resources';
      return;
    }

    // Fallback for unknown top-level fragments (excluding skip-link #pa-main)
    if (sec !== 'pa-main') {
      this.activeSection = 'learn';
      this.activeLessonId = LABS_CATALOG[0].id;
    }
  }

  private navigateTo(hashPath: string, scrollTop = true): void {
    const normalized = hashPath.startsWith('#') ? hashPath : `#${hashPath}`;
    this.suppressHashTarget = null;
    if (window.location.hash !== normalized) {
      window.location.hash = normalized;
    } else {
      this.syncRouteFromHash();
      this.renderView();
    }
    if (scrollTop && typeof window.scrollTo === 'function') {
      window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
    }
  }

  private updateDocumentTitle(): void {
    if (typeof document === 'undefined') return;
    if (this.activeSection === 'learn') {
      const lesson = getLessonForLab(this.activeLessonId);
      document.title = `${lesson.shortTitle} — Learn | PwnAcademy`;
      return;
    }
    if (this.activeSection === 'labs') {
      if (this.activeLabId) {
        const lab = LABS_CATALOG.find((l) => l.id === this.activeLabId);
        document.title = `${lab ? lab.title : 'Sandbox Lab'} — Vulnerable Labs | PwnAcademy`;
      } else {
        document.title = 'Vulnerable Target Labs | PwnAcademy';
      }
      return;
    }
    if (this.activeSection === 'tools') {
      document.title = `${TOOL_SUBTAB_TITLES[this.activeToolSubTab]} — Security Tools | PwnAcademy`;
      return;
    }
    document.title = 'Resources & Reference Library | PwnAcademy';
  }

  private renderShell(): void {
    this.root.innerHTML = `
      <div class="pa-app">
        <header class="pa-topbar">
          <a href="#pa-main" class="pa-skip-link visually-hidden" id="pa-skip-link">Skip to main content</a>
          <div class="pa-topbar-inner">
            <a href="#learn" class="pa-brand" id="pa-home-link">
              <span class="pa-brand-badge" aria-hidden="true">${iconSvg('shield', 18)}</span>
              <span class="pa-brand-copy">
                <span class="pa-brand-title">PwnAcademy</span>
                <span class="pa-brand-sub">Web Security Lab &amp; Learning Range</span>
              </span>
            </a>

            <nav class="pa-primary-nav" aria-label="Primary">
              <button
                type="button"
                class="pa-menu-btn"
                id="pa-menu-btn"
                popovertarget="pa-site-menu"
                popovertargetaction="toggle"
                aria-controls="pa-site-menu"
                aria-expanded="false"
              >
                ${iconSvg('menu', 16)}
                <span>Menu</span>
              </button>

              <ul id="pa-site-menu" class="pa-nav-list" popover="auto">
                <li>
                  <a href="#learn" class="pa-nav-link" data-nav="learn" aria-current="page">
                    ${iconSvg('book', 15)}
                    <span>Learn</span>
                  </a>
                </li>
                <li>
                  <a href="#labs" class="pa-nav-link" data-nav="labs">
                    ${iconSvg('globe', 15)}
                    <span>Vulnerable Labs</span>
                  </a>
                </li>
                <li>
                  <a href="#tools" class="pa-nav-link" data-nav="tools">
                    ${iconSvg('wrench', 15)}
                    <span>Security Tools</span>
                  </a>
                </li>
                <li>
                  <a href="#resources" class="pa-nav-link" data-nav="resources">
                    ${iconSvg('compass', 15)}
                    <span>Resources</span>
                  </a>
                </li>
              </ul>
            </nav>

            <div class="pa-topbar-actions">
              <button
                type="button"
                class="pa-progress-pill"
                id="pa-btn-flag"
              >
                ${iconSvg('flag', 13)}
                <span id="pa-solved-counter"><span id="pa-solved-num" class="pa-solved-count-num">0 / 10</span><span class="pa-solved-count-word"> Solved</span></span>
              </button>

              <button
                type="button"
                class="pa-server-btn"
                id="pa-btn-server"
              >
                <span class="pa-dot" id="pa-mode-dot" aria-hidden="true"></span>
                ${iconSvg('server', 13)}
                <span id="pa-mode-label" class="pa-mode-label-text">Connecting...</span>
              </button>
            </div>
          </div>
        </header>

        <main class="pa-main" id="pa-main"></main>

        <footer class="pa-footer">
          <div class="pa-footer-inner">
            <span><strong>PwnAcademy</strong> · Isolated In-Memory SQLite &amp; Virtual Filesystem Training Sandbox</span>
            <span>Default Loopback: <code>127.0.0.1:3000</code> · External Proxy &amp; <code>curl</code> Ready</span>
          </div>
        </footer>
      </div>
    `;

    this.root.querySelector('#pa-skip-link')?.addEventListener('click', (e) => {
      e.preventDefault();
      const main = this.root.querySelector<HTMLElement>('#pa-main');
      const heading = main?.querySelector<HTMLElement>('h1, h2') || main;
      if (heading) {
        heading.setAttribute('tabindex', '-1');
        heading.focus();
        heading.addEventListener(
          'blur',
          () => heading.removeAttribute('tabindex'),
          { once: true }
        );
      }
    });

    this.root.querySelector('#pa-btn-flag')?.addEventListener('click', () => {
      this.openFlagModal();
    });

    this.root.querySelector('#pa-btn-server')?.addEventListener('click', () => {
      this.openServerGuideModal();
    });
  }

  private updateHeader(): void {
    this.root
      .querySelectorAll<HTMLAnchorElement>('.pa-nav-link[data-nav]')
      .forEach((link) => {
        if (link.dataset.nav === this.activeSection) {
          link.setAttribute('aria-current', 'page');
        } else {
          link.removeAttribute('aria-current');
        }
      });

    if (!this.status) return;
    const solvedText = `${this.status.solvedCount} / ${this.status.totalLabs}`;
    const solvedNumEl = this.root.querySelector<HTMLElement>('#pa-solved-num');
    if (solvedNumEl) {
      solvedNumEl.textContent = solvedText;
    } else {
      const solvedEl = this.root.querySelector('#pa-solved-counter') as HTMLElement;
      solvedEl.textContent = `${solvedText} Solved`;
    }

    const dot = this.root.querySelector('#pa-mode-dot') as HTMLElement;
    const label = this.root.querySelector('#pa-mode-label') as HTMLElement;
    const isSelfHosted = this.status.mode === 'self-hosted';
    const modeText = isSelfHosted ? 'Local Range' : 'Browser Sandbox';
    dot.classList.toggle('is-live', isSelfHosted);
    label.textContent = modeText;

    const nextSignature = `${solvedText}|${modeText}`;
    if (nextSignature !== this.lastHeaderSignature) {
      this.lastHeaderSignature = nextSignature;
      this.syncNavLayout?.(true);
    }
  }

  private getLabRuntime(labId: LabId): { patched: boolean; solved: boolean } {
    const found = this.status?.labs.find((l) => l.labId === labId);
    return { patched: Boolean(found?.patched), solved: Boolean(found?.solved) };
  }

  private async setLabServerMode(id: LabId, patched: boolean): Promise<void> {
    await this.client.setLabPatched(id, patched);
    this.status = await this.client.getStatus();
    this.renderView();
    showToast(
      patched
        ? `Switched ${id} to Patched Server Mode`
        : `Switched ${id} to Vulnerable Server Mode`,
      patched ? 'success' : 'warning',
      2000
    );
  }

  private async dispatchAndLog(
    labId: LabId,
    req: HttpTemplate
  ): Promise<SimulatedHttpResponse> {
    const rtBefore = this.getLabRuntime(labId);
    const res = await this.client.sendRepeaterRequest(req);

    this.proxyLogs.unshift({
      id: this.nextLogId++,
      timestamp: new Date().toLocaleTimeString(),
      labId,
      patchedMode: rtBefore.patched,
      request: structuredClone(req),
      response: res,
    });

    if (res.capturedFlag) {
      this.status = await this.client.getStatus();
      this.updateHeader();
      showToast(`Flag Verified: ${res.capturedFlag}`, 'success', 4000);
    }

    return res;
  }

  private renderView(): void {
    this.updateHeader();
    this.updateDocumentTitle();
    const main = this.root.querySelector('#pa-main') as HTMLElement;

    if (this.activeSection === 'learn') {
      renderLearnView(
        main,
        this.activeLessonId,
        this.status?.solvedCount ?? 0,
        {
          getLabRuntime: (id) => this.getLabRuntime(id),
          onSelectLesson: (id) => {
            this.activeLessonId = id;
            this.navigateTo(`#learn/${id}`);
          },
          onLaunchLab: (id) => {
            this.activeLabId = id;
            this.toolsContextLabId = id;
            this.navigateTo(`#labs/${id}`);
          },
          onOpenSection: (sec) => this.navigateTo(`#${sec}`),
        }
      );
      return;
    }

    if (this.activeSection === 'labs') {
      const labsCallbacks: LabsViewCallbacks = {
        getLabRuntime: (id) => this.getLabRuntime(id),
        onFilterChange: (f) => {
          this.labFilter = f;
          this.renderView();
        },
        onSearchChange: (q) => {
          this.labSearchQuery = q;
        },
        onOpenLab: (id) => {
          this.activeLabId = id;
          this.toolsContextLabId = id;
          this.navigateTo(`#labs/${id}`);
        },
        onCloseLab: () => {
          this.activeLabId = null;
          this.navigateTo('#labs');
        },
        onOpenLesson: (id) => {
          this.activeLessonId = id;
          this.navigateTo(`#learn/${id}`);
        },
        onOpenCodeDiff: (lab) => {
          this.openCodeDiffModal(lab);
        },
        onTogglePatched: (id, patched) => this.setLabServerMode(id, patched),
        onResetLabData: async () => {
          this.status = await this.client.resetSandbox(false);
          this.renderView();
          showToast('Reset in-memory SQLite tables and rate-limit counters', 'info', 2200);
        },
        onSendTargetRequest: (labId, req) => this.dispatchAndLog(labId, req),
        onOpenInSecurityTools: (labId, req) => {
          this.toolsContextLabId = labId;
          this.repeaterDraft = structuredClone(req);
          this.lastRepeaterResponse = null;
          this.activeToolSubTab = 'repeater';
          this.navigateTo('#tools/repeater');
        },
      };

      if (!this.activeLabId) {
        renderLabsCatalogView(
          main,
          {
            activeLabId: null,
            filter: this.labFilter,
            searchQuery: this.labSearchQuery,
          },
          labsCallbacks
        );
      } else {
        const lab =
          LABS_CATALOG.find((l) => l.id === this.activeLabId) || LABS_CATALOG[0];
        void renderActiveLabView(main, lab, labsCallbacks);
      }
      return;
    }

    if (this.activeSection === 'tools') {
      renderToolsView(
        main,
        {
          activeSubTab: this.activeToolSubTab,
          contextLabId: this.toolsContextLabId,
          repeaterDraft: this.repeaterDraft,
          lastResponse: this.lastRepeaterResponse,
          proxyLogs: this.proxyLogs,
        },
        {
          getLabRuntime: (id) => this.getLabRuntime(id),
          onReturnToLab: (id) => {
            this.activeLabId = id;
            this.navigateTo(`#labs/${id}`);
          },
          onContextLabChange: (id) => {
            this.toolsContextLabId = id;
          },
          onTogglePatched: (id, patched) => this.setLabServerMode(id, patched),
          onSubTabChange: (sub) => {
            this.activeToolSubTab = sub;
            const targetHash = `#tools/${sub}`;
            if (window.location.hash !== targetHash) {
              this.suppressHashTarget = targetHash;
              window.location.hash = targetHash;
            }
            this.updateDocumentTitle();
          },
          onDraftChange: (draft) => {
            this.repeaterDraft = draft;
          },
          onSendRepeater: async (labId, req) => {
            const res = await this.dispatchAndLog(labId, req);
            this.lastRepeaterResponse = res;
            return res;
          },
          onClearHistory: () => {
            this.proxyLogs = [];
          },
        }
      );
      return;
    }

    renderResourcesView(main, this.resourceFilter, (next) => {
      this.resourceFilter = next;
      this.renderView();
    });
  }

  private openCodeDiffModal(lab: LabDefinition): void {
    const rt = this.getLabRuntime(lab.id);
    this.modalDialog.classList.add('pa-dialog--wide');
    this.modalDialog.innerHTML = `
      <div class="pa-modal-box">
        <header class="pa-modal-header">
          <div>
            <span class="pa-kicker">${esc(lab.codeDiff.cwe)} · ${esc(lab.codeDiff.fileLabel)}</span>
            <h2 id="pa-modal-title">Server Code Diff: ${esc(lab.targetAppName)}</h2>
          </div>
          <button type="button" class="pa-icon-btn" data-close-modal aria-label="Close dialog">${iconSvg('x', 18)}</button>
        </header>

        <p class="pa-muted">
          ${esc(lab.codeDiff.remediationSummary)}
          <strong>Active server mode: ${rt.patched ? 'Patched' : 'Vulnerable'}</strong>.
        </p>

        <div class="pa-diff-columns">
          <div class="pa-diff-box pa-diff-box--vuln">
            <header class="pa-diff-box-head">
              <span class="pa-pill pa-pill--crimson">VULNERABLE PATTERN</span>
              ${renderCopyButton({
                targetId: `pa-modal-vuln-${lab.id}`,
                ariaLabel: 'Copy vulnerable code pattern',
              })}
            </header>
            <pre><code id="pa-modal-vuln-${lab.id}">${esc(lab.codeDiff.vulnerableCode)}</code></pre>
          </div>

          <div class="pa-diff-box pa-diff-box--patched">
            <header class="pa-diff-box-head">
              <span class="pa-pill pa-pill--emerald">REMEDIATED PATTERN</span>
              ${renderCopyButton({
                targetId: `pa-modal-patch-${lab.id}`,
                ariaLabel: 'Copy remediated code pattern',
              })}
            </header>
            <pre><code id="pa-modal-patch-${lab.id}">${esc(lab.codeDiff.patchedCode)}</code></pre>
          </div>
        </div>
      </div>
    `;

    this.modalDialog
      .querySelector('[data-close-modal]')
      ?.addEventListener('click', () => this.modalHandle.close());

    this.modalHandle.open();
  }

  private openFlagModal(): void {
    this.modalDialog.classList.remove('pa-dialog--wide');
    this.modalDialog.innerHTML = `
      <div class="pa-modal-box">
        <header class="pa-modal-header">
          <div>
            <span class="pa-kicker">LAB COMPLETION &amp; EXTERNAL VERIFICATION</span>
            <h2 id="pa-modal-title">Submit Captured Flag</h2>
          </div>
          <button type="button" class="pa-icon-btn" data-close-modal aria-label="Close dialog">${iconSvg('x', 18)}</button>
        </header>
        <p class="pa-muted">
          Flags returned inside Vulnerable Labs or built-in Security Tools are verified automatically. If you tested an endpoint externally with <strong>Burp Suite</strong> or <strong>curl</strong>, paste your <code>FLAG{...}</code> below:
        </p>
        <form id="pa-flag-form" class="pa-target-row">
          <label for="pa-flag-input" class="visually-hidden">Captured Flag</label>
          <input type="text" id="pa-flag-input" class="pa-input pa-input--mono" placeholder="FLAG{...}" required />
          <button type="submit" class="pa-btn pa-btn--primary">Verify Flag</button>
        </form>
      </div>
    `;

    this.modalDialog
      .querySelector('[data-close-modal]')
      ?.addEventListener('click', () => this.modalHandle.close());

    this.modalDialog
      .querySelector('#pa-flag-form')
      ?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const val = (
          this.modalDialog.querySelector('#pa-flag-input') as HTMLInputElement
        ).value;
        const res = await this.client.submitFlag(val);
        if (!res.valid) {
          showToast('Flag not recognized—check exact FLAG{...} string.', 'danger');
          return;
        }
        this.status = await this.client.getStatus();
        this.modalHandle.close();
        this.renderView();
        showToast(`Verified completion for ${res.labId}!`, 'success');
      });

    this.modalHandle.open();
  }

  private openServerGuideModal(): void {
    const isLive = this.status?.mode === 'self-hosted';
    this.modalDialog.classList.remove('pa-dialog--wide');
    this.modalDialog.innerHTML = `
      <div class="pa-modal-box">
        <header class="pa-modal-header">
          <div>
            <span class="pa-kicker">SANDBOX ENGINE &amp; RESET CONTROLS</span>
            <h2 id="pa-modal-title">Local Lab Range Status</h2>
          </div>
          <button type="button" class="pa-icon-btn" data-close-modal aria-label="Close dialog">${iconSvg('x', 18)}</button>
        </header>

        <div class="pa-status-box ${isLive ? 'is-live' : ''}">
          <strong>${
            isLive
              ? `Connected to Local Node + SQLite Sandbox (${esc(this.status?.bindHost || '127.0.0.1:3000')})`
              : 'Running in Static In-Browser Sandbox Mode'
          }</strong>
          <p>${
            isLive
              ? 'All 10 target endpoints are active on http://127.0.0.1:3000/api/target/* for both built-in tools and external HTTP proxies.'
              : 'Run locally via Docker or Node 22+ to expose live loopback endpoints on 127.0.0.1:3000.'
          }</p>
        </div>

        <pre class="pa-code-box"># Start local loopback range (127.0.0.1:3000)
docker compose up -d --build
# Or with Node 22.5+:
npm install && npm run build && npm start</pre>

        <div class="pa-modal-footer">
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" id="pa-reset-db-only">Reset Sandbox Data Only</button>
          <button type="button" class="pa-btn pa-btn--danger pa-btn--sm" id="pa-reset-all-progress">Reset All Solved Progress &amp; Modes</button>
        </div>
      </div>
    `;

    this.modalDialog
      .querySelector('[data-close-modal]')
      ?.addEventListener('click', () => this.modalHandle.close());

    this.modalDialog
      .querySelector('#pa-reset-db-only')
      ?.addEventListener('click', async () => {
        this.status = await this.client.resetSandbox(false);
        this.modalHandle.close();
        this.renderView();
        showToast('Sandbox tables and rate limits reset cleanly', 'info');
      });

    this.modalDialog
      .querySelector('#pa-reset-all-progress')
      ?.addEventListener('click', async () => {
        this.status = await this.client.resetSandbox(true);
        this.proxyLogs = [];
        this.modalHandle.close();
        this.renderView();
        showToast('All 10 labs reset to unsolved Vulnerable state', 'warning');
      });

    this.modalHandle.open();
  }
}
