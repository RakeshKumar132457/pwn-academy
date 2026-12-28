// @vitest-environment jsdom
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LABS_CATALOG } from '../shared/labs-catalog';
import { getLessonForLab, LESSONS_CATALOG } from '../shared/lessons-catalog';
import {
  CHEAT_SHEETS,
  EXTERNAL_RESOURCES,
  SETUP_GUIDES,
} from '../shared/resources-catalog';
import { PwnAcademyClient } from '../src/api/academy-client';
import { PwnAcademyApp } from '../src/app';
import { copyFromTargetElement, renderCopyButton } from '../src/ui/copy-button';
import { cleanupFocusgroupPolyfill } from '../src/ui/tabs';
import { parseHeadersText } from '../src/views/tools-view';

function flushAsync(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 25));
}

describe('Lessons, Labs & Resources Catalogs Integrity', () => {
  it('provides a complete plain-English lesson for all 10 labs', () => {
    expect(LESSONS_CATALOG.length).toBe(LABS_CATALOG.length);
    for (const lab of LABS_CATALOG) {
      const lesson = getLessonForLab(lab.id);
      expect(lesson.labId).toBe(lab.id);
      expect(lesson.whatIsIt.length).toBeGreaterThan(40);
      expect(lesson.mentalModel.length).toBeGreaterThan(30);
      expect(lesson.attackSteps.length).toBeGreaterThanOrEqual(3);
      expect(lesson.realWorldImpact.length).toBeGreaterThanOrEqual(1);
      expect(lesson.defenseRules.length).toBeGreaterThanOrEqual(2);
    }
  });

  it('contains zero stale references to removed mixed-UI tab names in lab briefings and hints', () => {
    const serialized = JSON.stringify(LABS_CATALOG) + JSON.stringify(LESSONS_CATALOG);
    expect(serialized).not.toContain('JWT & Codec');
    expect(serialized).not.toContain('Intruder Burst');
    expect(serialized).not.toContain('in the Target tab');
    expect(serialized).not.toContain('OTP Burst Runner');
  });

  it('provides setup guides, cheat sheets, and valid HTTPS external references', () => {
    expect(SETUP_GUIDES.length).toBeGreaterThanOrEqual(3);
    expect(CHEAT_SHEETS.length).toBeGreaterThanOrEqual(6);
    expect(EXTERNAL_RESOURCES.length).toBeGreaterThanOrEqual(8);
    for (const ref of EXTERNAL_RESOURCES) {
      expect(ref.url.startsWith('https://')).toBe(true);
    }
  });
});

describe('In-Browser Sandbox Parity & Malformed Input Crash-Resistance', () => {
  let client: PwnAcademyClient;

  beforeEach(async () => {
    window.localStorage?.clear?.();
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('offline static github-pages mode'))
    );
    client = new PwnAcademyClient();
    await client.init();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('handles malformed URLs, invalid Base64 cookies, invalid JSON, SQL syntax errors, and /jwt/token without throwing', async () => {
    // 1. Empty or scheme-less SSRF URL must return 400 JSON instead of throwing TypeError
    const emptySsrf = await client.sendRepeaterRequest({
      method: 'POST',
      path: '/api/target/ssrf/fetch',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: '' }),
    });
    expect(emptySsrf.status).toBe(400);

    const bareIpSsrf = await client.sendRepeaterRequest({
      method: 'POST',
      path: '/api/target/ssrf/fetch',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: '169.254.169.254' }),
    });
    expect(bareIpSsrf.status).toBe(400);

    // 2. Malformed Base64 session cookie must return 400 instead of throwing InvalidCharacterError/SyntaxError
    const badCookie = await client.sendRepeaterRequest({
      method: 'GET',
      path: '/api/target/integrity/export',
      headers: { Cookie: 'pa_session=%%%not_valid_base64!!!' },
      body: '',
    });
    expect(badCookie.status).toBe(400);

    // 3. Malformed JSON bodies on POST targets must return 400 instead of throwing SyntaxError
    for (const targetPath of [
      '/api/target/xss/reviews',
      '/api/target/logic/checkout',
      '/api/target/auth/verify-otp',
      '/api/target/ssrf/fetch',
    ]) {
      const badJson = await client.sendRepeaterRequest({
        method: 'POST',
        path: targetPath,
        headers: { 'Content-Type': 'application/json' },
        body: '{invalid-json',
      });
      expect(badJson.status).toBe(400);
    }

    // 4. Viewer JWT issuance endpoint (/api/target/jwt/token) works in Browser Sandbox mode
    const issuedJwt = await client.sendRepeaterRequest({
      method: 'GET',
      path: '/api/target/jwt/token',
      headers: { Accept: 'application/json' },
      body: '',
    });
    expect(issuedJwt.status).toBe(200);
    expect(JSON.parse(issuedJwt.body).role).toBe('viewer');

    // 5. SQLi unclosed quote and wrong-column UNION return 500 sqlError
    const unclosedQuote = await client.sendRepeaterRequest({
      method: 'GET',
      path: "/api/target/sqli/products?category=Hardware'",
      headers: { Accept: 'application/json' },
      body: '',
    });
    expect(unclosedQuote.status).toBe(500);
    expect(JSON.parse(unclosedQuote.body).sqlError).toBeTruthy();

    const wrongCols = await client.sendRepeaterRequest({
      method: 'GET',
      path: "/api/target/sqli/products?category=Hardware' UNION SELECT id, username FROM staff_users --",
      headers: { Accept: 'application/json' },
      body: '',
    });
    expect(wrongCols.status).toBe(500);
    expect(wrongCols.capturedFlag).toBeNull();
  });

  it('verifies baseline, exploit flag capture, and patched blocking across all 10 labs in Browser Sandbox mode', async () => {
    for (const lab of LABS_CATALOG) {
      const baseRes = await client.sendRepeaterRequest(lab.baselineRequest);
      expect(baseRes.capturedFlag).toBeNull();

      const expRes = await client.sendRepeaterRequest(lab.exploitRequest);
      expect(expRes.capturedFlag).toMatch(/^FLAG\{/);
      expect(expRes.labAutoSolved).toBe(lab.id);

      await client.setLabPatched(lab.id, true);
      const patchedRes = await client.sendRepeaterRequest(lab.exploitRequest);
      expect(patchedRes.capturedFlag).toBeNull();
    }
  });
});

describe('PwnAcademy Separated 4-Workspace UI (Learn, Vulnerable Labs, Security Tools, Resources)', () => {
  let root: HTMLElement;
  let app: PwnAcademyApp;

  beforeEach(async () => {
    window.localStorage?.clear?.();
    window.location.hash = '';
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('offline static test mode'))
    );
    window.scrollTo = vi.fn();

    document.body.innerHTML = '<div id="app"></div>';
    root = document.getElementById('app')!;
    app = new PwnAcademyApp(root);
    await app.mount();
    await flushAsync();
  });

  afterEach(async () => {
    app?.destroy();
    cleanupFocusgroupPolyfill();
    await flushAsync();
    vi.unstubAllGlobals();
  });

  it('renders skip link, 4 distinct primary navigation links, and defaults to Learn with aria-current="page"', () => {
    const skipLink = root.querySelector<HTMLAnchorElement>('#pa-skip-link');
    expect(skipLink).not.toBeNull();
    expect(skipLink?.textContent).toContain('Skip to main content');

    const navLinks = Array.from(
      root.querySelectorAll<HTMLAnchorElement>('.pa-primary-nav .pa-nav-link')
    );
    expect(navLinks.map((a) => a.dataset.nav)).toEqual([
      'learn',
      'labs',
      'tools',
      'resources',
    ]);
    expect(navLinks[0].getAttribute('aria-current')).toBe('page');
    expect(navLinks[1].hasAttribute('aria-current')).toBe(false);

    expect(root.textContent).toContain('Broken Access Control (IDOR)');
    expect(root.textContent).toContain('Code Comparison: Vulnerable vs. Remediated');
    expect(document.title).toContain('Broken Access Control (IDOR)');
  });

  it('collapses primary navigation into a popover menu when header row overflows on narrow viewports', async () => {
    let resizeCallback = null as (() => void) | null;
    class MockResizeObserver {
      constructor(cb: () => void) {
        resizeCallback = cb;
      }
      observe() {}
      disconnect() {}
    }
    vi.stubGlobal('ResizeObserver', MockResizeObserver);

    app.destroy();
    document.body.innerHTML = '<div id="app"></div>';
    root = document.getElementById('app')!;
    app = new PwnAcademyApp(root);
    await app.mount();
    await flushAsync();

    const header = root.querySelector<HTMLElement>('.pa-topbar')!;
    const inner = root.querySelector<HTMLElement>('.pa-topbar-inner')!;
    const menu = root.querySelector<HTMLElement>('#pa-site-menu')!;
    const menuBtn = root.querySelector<HTMLButtonElement>('#pa-menu-btn')!;

    // Simulate narrow 360px mobile viewport where inline nav width (780px) exceeds container (360px)
    Object.defineProperty(header, 'clientWidth', { configurable: true, get: () => 360 });
    Object.defineProperty(inner, 'clientWidth', { configurable: true, get: () => 336 });
    Object.defineProperty(inner, 'scrollWidth', { configurable: true, get: () => 780 });

    resizeCallback?.();
    expect(header.classList.contains('is-wide')).toBe(false);
    expect(menu.getAttribute('popover')).toBe('auto');

    // Toggle mobile menu open via menu button and verify server reset modal remains reachable
    menuBtn.click();
    expect(menuBtn.getAttribute('aria-expanded')).toBe('true');

    const serverBtn = root.querySelector<HTMLButtonElement>('#pa-btn-server')!;
    expect(serverBtn).not.toBeNull();
  });

  it('preserves full accessible counter text while providing compact mobile spans and reachable #pa-btn-server / #pa-btn-flag modals when collapsed at 360px–390px', async () => {
    const header = root.querySelector<HTMLElement>('.pa-topbar')!;
    const inner = root.querySelector<HTMLElement>('.pa-topbar-inner')!;
    const solvedCounter = root.querySelector<HTMLElement>('#pa-solved-counter')!;
    const solvedNum = root.querySelector<HTMLElement>('#pa-solved-num')!;
    const solvedWord = root.querySelector<HTMLElement>('.pa-solved-count-word')!;
    const serverBtn = root.querySelector<HTMLButtonElement>('#pa-btn-server')!;
    const flagBtn = root.querySelector<HTMLButtonElement>('#pa-btn-flag')!;

    expect(solvedCounter.textContent).toBe('0 / 10 Solved');
    expect(solvedNum.textContent).toBe('0 / 10');
    expect(solvedWord.textContent).toBe(' Solved');

    // Simulate 390px mobile viewport where inline nav does not fit
    Object.defineProperty(header, 'clientWidth', { configurable: true, get: () => 390 });
    Object.defineProperty(inner, 'clientWidth', { configurable: true, get: () => 370 });
    Object.defineProperty(inner, 'scrollWidth', { configurable: true, get: () => 820 });

    // Trigger header update via flag modal submission and verify header collapses & updates counter
    flagBtn.click();
    const modal = document.querySelector<HTMLDialogElement>('dialog.pa-dialog')!;
    expect(modal.textContent).toContain('Submit Captured Flag');

    const flagInput = modal.querySelector<HTMLInputElement>('#pa-flag-input')!;
    flagInput.value = 'FLAG{idor_bola_boundary_broken_101}';
    modal.querySelector<HTMLFormElement>('#pa-flag-form')!.dispatchEvent(
      new Event('submit', { bubbles: true, cancelable: true })
    );
    await flushAsync();

    expect(solvedCounter.textContent).toBe('1 / 10 Solved');
    expect(solvedNum.textContent).toBe('1 / 10');
    expect(solvedWord.textContent).toBe(' Solved');
    expect(header.classList.contains('is-wide')).toBe(false);

    // Verify #pa-btn-server opens Local Lab Range Status modal in collapsed mobile state
    serverBtn.click();
    expect(modal.textContent).toContain('Local Lab Range Status');

    // Verify lab accordion summaries also wrap text in .pa-summary-label for 360px flex-wrap safety
    window.location.hash = '#labs/idor-billing';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();
    const labSummaries = Array.from(
      root.querySelectorAll<HTMLElement>('.pa-accordion-item > summary')
    );
    expect(labSummaries.length).toBeGreaterThanOrEqual(3);
    expect(labSummaries.every((s) => s.querySelector('.pa-summary-label') !== null)).toBe(
      true
    );

    // Guard CSS regression invariants for 360px–390px horizontal overflow prevention
    const appCss = fs.readFileSync(
      path.resolve(process.cwd(), 'src/styles/app.css'),
      'utf8'
    );
    const globalCss = fs.readFileSync(
      path.resolve(process.cwd(), 'src/styles/global.css'),
      'utf8'
    );
    expect(globalCss).not.toContain('100vw');
    expect(globalCss).not.toContain('100dvw');
    expect(globalCss).toContain('overflow-wrap: break-word');
    expect(appCss).not.toContain('100vw');
    expect(appCss).not.toContain('100dvw');
    expect(appCss).not.toMatch(/grid-template-columns:\s*1fr\s*;/);
    expect(appCss).toContain('.pa-solved-count-word');
    expect(appCss).toContain('.pa-preset-picker .pa-select');
    expect(appCss).toContain('grid-template-rows: auto 1fr auto');
    expect(appCss).toContain('inset-inline-end: calc(100% + 6px)');
  });

  it('force-remeasures collapsed header when dynamic header text shrinks so inline nav recovers without requiring a window resize', async () => {
    const header = root.querySelector<HTMLElement>('.pa-topbar')!;
    const inner = root.querySelector<HTMLElement>('.pa-topbar-inner')!;
    const menu = root.querySelector<HTMLElement>('#pa-site-menu')!;
    const flagBtn = root.querySelector<HTMLButtonElement>('#pa-btn-flag')!;
    const serverBtn = root.querySelector<HTMLButtonElement>('#pa-btn-server')!;

    // Simulate boundary viewport (1050px) where 1/10 Solved overflows (1054px > 1050px)
    // and 0/10 Solved after reset fits inline (1046px <= 1050px)
    let simulatedScrollWidth = 1054;
    Object.defineProperty(header, 'clientWidth', { configurable: true, get: () => 1050 });
    Object.defineProperty(inner, 'clientWidth', { configurable: true, get: () => 1050 });
    Object.defineProperty(inner, 'scrollWidth', {
      configurable: true,
      get: () => simulatedScrollWidth,
    });

    // Solve 1 lab -> header text changes ('0 / 10' -> '1 / 10'), overflows 1050px -> collapses
    flagBtn.click();
    const modal = document.querySelector<HTMLDialogElement>('dialog.pa-dialog')!;
    modal.querySelector<HTMLInputElement>('#pa-flag-input')!.value =
      'FLAG{idor_bola_boundary_broken_101}';
    modal.querySelector<HTMLFormElement>('#pa-flag-form')!.dispatchEvent(
      new Event('submit', { bubbles: true, cancelable: true })
    );
    await flushAsync();

    expect(header.classList.contains('is-wide')).toBe(false);
    expect(menu.getAttribute('popover')).toBe('auto');

    // Reset progress without resizing window -> text shrinks ('1 / 10' -> '0 / 10'), now fits 1050px
    simulatedScrollWidth = 1046;
    serverBtn.click();
    modal.querySelector<HTMLButtonElement>('#pa-reset-all-progress')!.click();
    await flushAsync();

    expect(header.classList.contains('is-wide')).toBe(true);
    expect(menu.hasAttribute('popover')).toBe(false);
  });

  it('switches lessons in Learn, opens in-place Code Diff modal in Vulnerable Lab, and never mixes Security Tools into the lab DOM', async () => {
    const sqliLessonBtn = root.querySelector<HTMLButtonElement>(
      '[data-select-lesson="sqli-union"]'
    )!;
    sqliLessonBtn.click();
    await flushAsync();

    expect(window.location.hash).toBe('#learn/sqli-union');
    expect(root.textContent).toContain('CWE-89');

    const launchBtn = root.querySelector<HTMLButtonElement>(
      '[data-launch-lab="sqli-union"]'
    )!;
    launchBtn.click();
    await flushAsync();

    expect(window.location.hash).toBe('#labs/sqli-union');
    const labsNav = root.querySelector('.pa-nav-link[data-nav="labs"]')!;
    expect(labsNav.getAttribute('aria-current')).toBe('page');

    // Verify Simulated Target Browser Application is rendered
    expect(root.querySelector('.pa-browser-frame')).not.toBeNull();
    expect(root.textContent).toContain('Northwind Hardware Store');

    // Open in-place Server Code Diff modal without leaving #labs/sqli-union
    root.querySelector<HTMLButtonElement>('#pa-view-code-diff')!.click();
    const modal = document.querySelector<HTMLDialogElement>('dialog.pa-dialog')!;
    expect(modal.textContent).toContain('CWE-89');
    expect(modal.textContent).toContain('VULNERABLE PATTERN');
    expect(modal.textContent).toContain('REMEDIATED PATTERN');
    expect(window.location.hash).toBe('#labs/sqli-union');

    // CRITICAL SEPARATION CHECK: HTTP Repeater, JWT Inspector, and Codec inputs must NOT be mixed inside the Vulnerable Lab view!
    expect(root.querySelector('#pa-rep-send')).toBeNull();
    expect(root.querySelector('#pa-jwt-build')).toBeNull();
    expect(root.querySelector('#pa-b64-input')).toBeNull();
  });

  it('synchronizes URL hashes and restores exact state across Back/Forward transitions (#learn -> #learn/jwt-forgery -> #labs/jwt-forgery -> #tools/repeater -> #tools/jwt -> back)', async () => {
    // Starts at Module 1 (idor-billing)
    expect(root.querySelector('.pa-lesson-header h2')?.textContent).toBe(
      'Broken Access Control (IDOR)'
    );

    // 1. Navigate to Module 2 (#learn/jwt-forgery)
    root.querySelector<HTMLButtonElement>('[data-select-lesson="jwt-forgery"]')!.click();
    await flushAsync();
    expect(window.location.hash).toBe('#learn/jwt-forgery');
    expect(root.querySelector('.pa-lesson-header h2')?.textContent).toBe(
      'JWT Forgery & Weak Secrets'
    );

    // 2. Simulate Browser Back to #learn -> MUST restore Module 1 (idor-billing)!
    window.location.hash = '#learn';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();
    expect(root.querySelector('.pa-lesson-header h2')?.textContent).toBe(
      'Broken Access Control (IDOR)'
    );

    // 3. Jump #learn/jwt-forgery -> #labs/jwt-forgery -> #tools/repeater -> click JWT tab (#tools/jwt)
    window.location.hash = '#labs/jwt-forgery';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();
    root.querySelector<HTMLButtonElement>('#pa-open-in-tools')!.click();
    await flushAsync();
    expect(window.location.hash).toBe('#tools/repeater');

    root.querySelector<HTMLButtonElement>('#pa-tab-jwt')!.click();
    await flushAsync();
    expect(window.location.hash).toBe('#tools/jwt');
    expect(document.title).toContain('JWT Inspector');

    // Building token switches back to Repeater AND updates hash to #tools/repeater
    root.querySelector<HTMLButtonElement>('#pa-jwt-alg-none')!.click();
    root.querySelector<HTMLButtonElement>('#pa-jwt-build')!.click();
    await flushAsync();
    expect(window.location.hash).toBe('#tools/repeater');

    // Simulate Browser Back to #tools/jwt -> JWT panel is selected
    window.location.hash = '#tools/jwt';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();
    expect(root.querySelector('#pa-tab-jwt')?.getAttribute('aria-selected')).toBe('true');
    expect(root.querySelector('#pa-tool-panel-jwt')?.hasAttribute('hidden')).toBe(false);
  });

  it('clamps negative quantities in RigForge UI, solves via HTTP Repeater, toggles Vulnerable <-> Patched in Security Tools without losing draft, and logs both modes in HTTP Traffic Log', async () => {
    window.location.hash = '#labs/logic-checkout';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    // Attempt negative input inside the normal web storefront UI -> clamped to 0 ($500 > $50 wallet)
    const cablesInput = root.querySelector<HTMLInputElement>('#pa-logic-cables')!;
    cablesInput.value = '-9';
    root.querySelector<HTMLButtonElement>('#pa-logic-buy')!.click();
    await flushAsync();

    expect(cablesInput.value).toBe('0');
    expect(root.textContent).toContain('Checkout Declined (HTTP 402)');

    // Click "Inspect & Edit in Security Tools" bridge button
    root.querySelector<HTMLButtonElement>('#pa-open-in-tools')!.click();
    await flushAsync();
    expect(window.location.hash).toBe('#tools/repeater');

    const bodyEl = root.querySelector<HTMLTextAreaElement>('#pa-rep-body')!;
    bodyEl.value = JSON.stringify({ rigQty: 1, cablePackQty: -9 });
    // Dispatch input (without blur/change) to verify unblurred edits persist across mode toggle!
    bodyEl.dispatchEvent(new Event('input'));

    root.querySelector<HTMLButtonElement>('#pa-rep-send')!.click();
    await flushAsync();

    expect(root.querySelector('#pa-rep-response')?.textContent).toContain(
      'FLAG{business_logic_negative_qty_505}'
    );
    expect(root.querySelector('#pa-solved-counter')?.textContent).toBe('1 / 10 Solved');

    // Toggle target server mode to Patched directly in Security Tools and re-send the exact same payload
    root.querySelector<HTMLButtonElement>('#pa-tool-toggle-mode')!.click();
    await flushAsync();

    expect(root.querySelector('#pa-tool-mode-label')?.textContent).toContain('Patched');
    expect(
      root.querySelector<HTMLTextAreaElement>('#pa-rep-body')?.value
    ).toContain('-9');

    root.querySelector<HTMLButtonElement>('#pa-rep-send')!.click();
    await flushAsync();

    expect(root.querySelector('#pa-rep-status-badge')?.textContent).toContain('HTTP 400');

    // Switch to HTTP Traffic Log and confirm both Patched and Vulnerable entries are recorded and keyboard-loadable
    root.querySelector<HTMLButtonElement>('#pa-tab-hist')!.click();
    await flushAsync();

    const rows = Array.from(root.querySelectorAll<HTMLElement>('#pa-history-tbody tr'));
    expect(rows[0]?.textContent).toContain('Patched');
    expect(rows[1]?.textContent).toContain('Vulnerable');

    const loadButtons = root.querySelectorAll<HTMLButtonElement>('button[data-load-log]');
    expect(loadButtons.length).toBeGreaterThanOrEqual(2);
    loadButtons[1].click();
    await flushAsync();
    expect(window.location.hash).toBe('#tools/repeater');
  });

  it('preserves role="tablist" / role="tab" across SPA re-renders and advances exactly one tab on ArrowRight', async () => {
    window.location.hash = '#tools/repeater';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    // Navigate away and back to trigger a fresh DOM mount of tools-view
    window.location.hash = '#labs';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    window.location.hash = '#tools/repeater';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    const tablist = root.querySelector<HTMLElement>('.pa-tablist')!;
    expect(tablist.getAttribute('role')).toBe('tablist');
    const tabs = Array.from(tablist.querySelectorAll<HTMLButtonElement>('button'));
    expect(tabs.every((t) => t.getAttribute('role') === 'tab')).toBe(true);

    // Focus Tab 0 (Repeater) and press ArrowRight once -> must select Tab 1 (History), NOT skip to Tab 2!
    tabs[0].focus();
    tablist.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true })
    );
    await flushAsync();

    expect(document.activeElement).toBe(tabs[1]);
    expect(tabs[1].getAttribute('aria-selected')).toBe('true');
    expect(window.location.hash).toBe('#tools/history');
  });

  it('handles empty search matches without destroying the search input element and handles unknown URL hashes gracefully', async () => {
    window.location.hash = '#labs/does-not-exist';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    expect(root.querySelectorAll('.pa-lab-grid .pa-card').length).toBe(10);

    const search = root.querySelector<HTMLInputElement>('#pa-lab-search')!;
    search.value = 'zzz-no-such-vulnerability';
    search.dispatchEvent(new Event('input'));

    // Search input DOM node is preserved in-place (not recreated)
    expect(root.querySelector('#pa-lab-search')).toBe(search);
    expect(root.querySelectorAll('.pa-lab-grid .pa-card').length).toBe(0);
    expect(root.textContent).toContain('No labs matched your current filter.');

    search.value = '';
    search.dispatchEvent(new Event('input'));
    expect(root.querySelectorAll('.pa-lab-grid .pa-card').length).toBe(10);
  });

  it('renders Resources with setup guides, heading-free accordion summaries, and aria-pressed category filters', async () => {
    window.location.hash = '#resources';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    expect(root.querySelectorAll('.pa-setup-card').length).toBe(SETUP_GUIDES.length);
    expect(root.querySelectorAll('.pa-accordion-item').length).toBe(CHEAT_SHEETS.length);

    const headingsInsideSummary = root.querySelectorAll(
      'summary h1, summary h2, summary h3, summary h4, summary h5, summary h6'
    );
    expect(headingsInsideSummary.length).toBe(0);

    const allBtn = root.querySelector<HTMLButtonElement>('[data-res-filter="all"]')!;
    expect(allBtn.getAttribute('aria-pressed')).toBe('true');

    const owaspBtn = root.querySelector<HTMLButtonElement>(
      '[data-res-filter="OWASP Standards"]'
    )!;
    owaspBtn.click();

    const updatedOwaspBtn = root.querySelector<HTMLButtonElement>(
      '[data-res-filter="OWASP Standards"]'
    )!;
    expect(updatedOwaspBtn.getAttribute('aria-pressed')).toBe('true');
    const cards = root.querySelectorAll('.pa-lab-grid .pa-card');
    expect(cards.length).toBe(
      EXTERNAL_RESOURCES.filter((r) => r.category === 'OWASP Standards').length
    );
  });

  it('mounts every single one of the 10 Vulnerable Target Apps cleanly in its own browser frame without mixing Security Tools', async () => {
    for (const lab of LABS_CATALOG) {
      window.location.hash = `#labs/${lab.id}`;
      window.dispatchEvent(new HashChangeEvent('hashchange'));
      await flushAsync();

      expect(root.querySelector('.pa-browser-frame')).not.toBeNull();
      expect(root.querySelector('.pa-webapp')).not.toBeNull();
      expect(root.querySelector('#pa-browser-url')?.textContent).toContain(
        'http://127.0.0.1:3000/api/target/'
      );

      expect(root.querySelector('#pa-rep-send')).toBeNull();
      expect(root.querySelector('#pa-jwt-build')).toBeNull();
      expect(root.querySelector('#pa-b64-input')).toBeNull();
    }
  });

  it('supports JWT Inspector, Cookie Codec, IPv4 Converter, and Rate-Limit Policy Tester inside standalone Security Tools', async () => {
    window.location.hash = '#tools/jwt';
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    await flushAsync();

    root.querySelector<HTMLButtonElement>('#pa-jwt-alg-none')!.click();
    root.querySelector<HTMLButtonElement>('#pa-jwt-build')!.click();
    await flushAsync();

    expect(root.querySelector<HTMLInputElement>('#pa-rep-path')!.value).toBe(
      '/api/target/jwt/vault'
    );
    root.querySelector<HTMLButtonElement>('#pa-rep-send')!.click();
    await flushAsync();
    expect(root.querySelector('#pa-rep-response')?.textContent).toContain(
      'FLAG{jwt_alg_none_and_weak_hmac_202}'
    );

    root.querySelector<HTMLButtonElement>('#pa-tab-utils')!.click();
    await flushAsync();

    root.querySelector<HTMLButtonElement>('#pa-run-otp-sweep')!.click();
    await flushAsync();
    expect(root.querySelector('#pa-burst-out')?.textContent).toContain(
      'FLAG{auth_xff_ratelimit_bypass_808}'
    );
  });
});

describe('Header Parser & Accessible Copy Button Edge Cases', () => {
  afterEach(async () => {
    cleanupFocusgroupPolyfill();
    await flushAsync();
  });

  it('parses headers containing colons in URLs and ignores blank/malformed lines', () => {
    const parsed = parseHeadersText(
      '\nOrigin: http://127.0.0.1:3000\nMalformedLineWithoutColon\n:EmptyKey\nX-Custom:  value  \n'
    );
    expect(parsed).toEqual({
      Origin: 'http://127.0.0.1:3000',
      'X-Custom': 'value',
    });
  });

  it('copies target code text and announces status in external live region without disabling button', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.assign(navigator, { clipboard: { writeText } });

    document.body.innerHTML = `
      <div>
        ${renderCopyButton({ targetId: 'sample-code', ariaLabel: 'Copy sample' })}
        <pre><code id="sample-code">curl -i http://127.0.0.1:3000/api/health</code></pre>
      </div>
    `;

    const btn = document.querySelector<HTMLButtonElement>('.pa-copy-btn')!;
    const tip = document.querySelector<HTMLElement>('.pa-copy-tip[role="status"]')!;
    const code = document.getElementById('sample-code')!;

    expect(btn.contains(tip)).toBe(false);

    await copyFromTargetElement(btn, code);
    expect(writeText).toHaveBeenCalledWith('curl -i http://127.0.0.1:3000/api/health');
    expect(btn.hasAttribute('data-copied')).toBe(true);
    expect(btn.disabled).toBe(false);
  });
});
