import {
  BASELINE_SERIALIZED_COOKIE,
  GUEST_WEAK_JWT,
} from '../../shared/labs-catalog';
import {
  HttpTemplate,
  LabDefinition,
  SimulatedHttpResponse,
} from '../../shared/types';
import { iconSvg } from './icons';
import { safeSetHTML } from './sanitizer';

export interface TargetWidgetCallbacks {
  sendRequest: (req: HttpTemplate) => Promise<SimulatedHttpResponse>;
}

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function tryParseJson<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function mountTargetApplication(
  container: HTMLElement,
  lab: LabDefinition,
  _isPatched: boolean,
  cb: TargetWidgetCallbacks
): Promise<void> {
  // 1. A01 Broken Access Control (IDOR) — FinVault Billing Portal
  if (lab.id === 'idor-billing') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">FinVault Billing</strong>
            <span class="pa-webapp-sub">Customer Invoice Center</span>
          </div>
          <span class="pa-webapp-user">Signed in as <strong>rakesh</strong></span>
        </div>

        <p class="pa-webapp-intro">
          Select one of your recent billing statements below, or look up an invoice receipt by its numeric statement ID.
        </p>

        <div class="pa-target-row">
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" data-inv="1042">Statement #1042 ($49)</button>
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" data-inv="1043">Statement #1043 ($75)</button>
          <div class="pa-inline-input">
            <label for="pa-idor-id" class="visually-hidden">Invoice Statement ID</label>
            <input type="number" id="pa-idor-id" class="pa-input pa-input--mono" value="1042" min="1000" max="1100" />
            <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-idor-fetch">View Statement</button>
          </div>
        </div>

        <div class="pa-webapp-result" id="pa-idor-result" aria-live="polite"></div>
      </div>
    `;

    const input = container.querySelector('#pa-idor-id') as HTMLInputElement;
    const resultEl = container.querySelector('#pa-idor-result') as HTMLElement;

    const loadInvoice = async (id: string) => {
      input.value = id;
      const res = await cb.sendRequest({
        method: 'GET',
        path: `/api/target/idor/invoices/${encodeURIComponent(id)}`,
        headers: { 'X-Session-User': 'rakesh', Accept: 'application/json' },
        body: '',
      });
      const data = tryParseJson<{
        error?: string;
        invoice?: {
          id: number;
          owner_user: string;
          recipient: string;
          amount_usd: number;
          memo: string;
        };
      }>(res.body);

      if (res.status !== 200 || !data?.invoice) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--error">
            <strong>HTTP ${res.status} ${esc(res.statusText)}</strong>
            <p>${esc(data?.error || res.body)}</p>
          </div>
        `;
        return;
      }

      const inv = data.invoice;
      resultEl.innerHTML = `
        <div class="pa-receipt-card">
          <div class="pa-receipt-head">
            <span>INVOICE #${esc(String(inv.id))}</span>
            <strong>$${esc(inv.amount_usd.toLocaleString())} USD</strong>
          </div>
          <dl class="pa-receipt-grid">
            <div><dt>Account Owner</dt><dd><code>${esc(inv.owner_user)}</code></dd></div>
            <div><dt>Payee / Recipient</dt><dd>${esc(inv.recipient)}</dd></div>
            <div class="pa-receipt-memo"><dt>Internal Memo</dt><dd>${esc(inv.memo)}</dd></div>
          </dl>
        </div>
      `;
    };

    container.querySelectorAll<HTMLButtonElement>('[data-inv]').forEach((b) =>
      b.addEventListener('click', () => void loadInvoice(b.dataset.inv!))
    );
    container
      .querySelector('#pa-idor-fetch')
      ?.addEventListener('click', () => void loadInvoice(input.value));
    await loadInvoice('1042');
    return;
  }

  // 2. A02 Cryptographic Failures (JWT) — CloudKey IAM Vault
  if (lab.id === 'jwt-forgery') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">CloudKey IAM Vault</strong>
            <span class="pa-webapp-sub">Production Key Management Portal</span>
          </div>
          <span class="pa-webapp-user">User: <strong>rakesh</strong> · Role: <code>viewer</code></span>
        </div>

        <p class="pa-webapp-intro">
          Your browser session authenticates to the vault API using a stateless Bearer JWT. Only tokens carrying <code>"role": "admin"</code> may unseal the production master key.
        </p>

        <div class="pa-target-row">
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-jwt-try-vault">
            ${iconSvg('lock', 14)}
            <span>Unseal Master Key Vault</span>
          </button>
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" id="pa-jwt-refresh-token">
            <span>Re-issue My Viewer Token</span>
          </button>
        </div>

        <div class="pa-webapp-result" id="pa-jwt-result" aria-live="polite"></div>
      </div>
    `;

    const resultEl = container.querySelector('#pa-jwt-result') as HTMLElement;
    const tryVault = async () => {
      const res = await cb.sendRequest({
        method: 'GET',
        path: '/api/target/jwt/vault',
        headers: { Authorization: `Bearer ${GUEST_WEAK_JWT}`, Accept: 'application/json' },
        body: '',
      });
      const data = tryParseJson<{
        error?: string;
        vaultStatus?: string;
        masterKeyFlag?: string;
        claims?: Record<string, unknown>;
      }>(res.body);

      if (res.status !== 200) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--error">
            <strong>Vault Access Denied (HTTP ${res.status})</strong>
            <p>${esc(data?.error || res.body)}</p>
            <p class="pa-muted">Tip: Click "Inspect &amp; Edit in Security Tools →" below to inspect and forge the <code>Authorization: Bearer</code> JWT header.</p>
          </div>
        `;
        return;
      }

      resultEl.innerHTML = `
        <div class="pa-webapp-notice pa-webapp-notice--ok">
          <strong>Vault Unsealed (${esc(data?.vaultStatus || 'OK')})</strong>
          <p>Master Key: <code>${esc(data?.masterKeyFlag || '')}</code></p>
        </div>
      `;
    };

    container.querySelector('#pa-jwt-try-vault')?.addEventListener('click', () => void tryVault());
    container.querySelector('#pa-jwt-refresh-token')?.addEventListener('click', async () => {
      const res = await cb.sendRequest({
        method: 'GET',
        path: '/api/target/jwt/token',
        headers: { Accept: 'application/json' },
        body: '',
      });
      const data = tryParseJson<{ token?: string; role?: string; error?: string }>(res.body);
      if (res.status !== 200 || !data?.token) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--error">
            <strong>Token Request Failed (HTTP ${res.status})</strong>
            <p>${esc(data?.error || res.body)}</p>
          </div>
        `;
        return;
      }
      resultEl.innerHTML = `
        <div class="pa-webapp-notice">
          <strong>Issued Viewer JWT (role: ${esc(data.role || 'viewer')})</strong>
          <p class="pa-mono-break"><code>${esc(data.token)}</code></p>
        </div>
      `;
    });

    await tryVault();
    return;
  }

  // 3. A03 SQL Injection — Northwind Relic Catalog
  if (lab.id === 'sqli-union') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">Northwind Hardware Store</strong>
            <span class="pa-webapp-sub">Public Product Catalog</span>
          </div>
          <span class="pa-webapp-user">Guest Session</span>
        </div>

        <div class="pa-target-row">
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" data-cat="Hardware">Category: Hardware</button>
          <button type="button" class="pa-btn pa-btn--secondary pa-btn--sm" data-cat="Networking">Category: Networking</button>
        </div>

        <div class="pa-target-row">
          <label for="pa-sqli-q" class="visually-hidden">Category filter query</label>
          <input type="text" id="pa-sqli-q" class="pa-input pa-input--mono" value="Hardware" placeholder="Filter by category..." />
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-sqli-run">Filter Catalog</button>
        </div>

        <div tabindex="0" role="region" aria-labelledby="pa-sqli-caption" class="pa-table-wrapper">
          <table class="pa-table" style="--label-2: 'Product'; --label-3: 'Category'; --label-4: 'Price'">
            <caption id="pa-sqli-caption" class="visually-hidden">Catalog products</caption>
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Product Name</th>
                <th scope="col">Category</th>
                <th scope="col">Price ($)</th>
              </tr>
            </thead>
            <tbody id="pa-sqli-tbody"></tbody>
          </table>
        </div>
      </div>
    `;

    const qInput = container.querySelector('#pa-sqli-q') as HTMLInputElement;
    const tbody = container.querySelector('#pa-sqli-tbody') as HTMLElement;

    const runQuery = async (cat: string) => {
      qInput.value = cat;
      const res = await cb.sendRequest({
        method: 'GET',
        path: `/api/target/sqli/products?category=${encodeURIComponent(cat)}`,
        headers: { Accept: 'application/json' },
        body: '',
      });
      const data = tryParseJson<{
        products?: Array<{ id: number; name: string; category: string; price: number }>;
        sqlError?: string;
      }>(res.body);

      if (data?.sqlError) {
        tbody.innerHTML = `<tr><th scope="row">ERR</th><td colspan="3" class="pa-text-danger">SQL Error: ${esc(data.sqlError)}</td></tr>`;
        return;
      }
      const rows = data?.products ?? [];
      tbody.innerHTML = rows.length
        ? rows
            .map(
              (r) => `
            <tr>
              <th scope="row">#${esc(String(r.id))}</th>
              <td>${esc(String(r.name))}</td>
              <td><code>${esc(String(r.category))}</code></td>
              <td>$${esc(String(r.price))}</td>
            </tr>`
            )
            .join('')
        : `<tr><th scope="row">—</th><td colspan="3" class="pa-muted">No released products matched "${esc(cat)}".</td></tr>`;
    };

    container.querySelectorAll<HTMLButtonElement>('[data-cat]').forEach((b) =>
      b.addEventListener('click', () => void runQuery(b.dataset.cat!))
    );
    container
      .querySelector('#pa-sqli-run')
      ?.addEventListener('click', () => void runQuery(qInput.value));
    await runQuery('Hardware');
    return;
  }

  // 4. A03 Stored XSS — PulseMart Review Wall
  if (lab.id === 'xss-dom-sink') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">PulseMart Electronics</strong>
            <span class="pa-webapp-sub">Product Reviews · 24MHz USB-C Logic Analyzer</span>
          </div>
          <span class="pa-webapp-user">Moderator Bot: <strong>Active</strong></span>
        </div>

        <p class="pa-webapp-intro">
          Leave a customer review below. Basic HTML formatting tags are rendered in the store’s moderator review pane.
        </p>

        <div class="pa-target-row">
          <label for="pa-xss-author" class="visually-hidden">Your Name</label>
          <input type="text" id="pa-xss-author" class="pa-input" value="Rakesh" style="max-width:165px" />
          <label for="pa-xss-comment" class="visually-hidden">Review Comment</label>
          <input type="text" id="pa-xss-comment" class="pa-input pa-input--mono" placeholder="Write a review (HTML supported)..." />
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-xss-post">Post Review</button>
        </div>

        <div id="pa-xss-alert-banner" class="pa-alert-box" hidden></div>
        <div class="pa-reviews-list" id="pa-xss-feed"></div>
      </div>
    `;

    const authorEl = container.querySelector('#pa-xss-author') as HTMLInputElement;
    const commentEl = container.querySelector('#pa-xss-comment') as HTMLInputElement;
    const alertBox = container.querySelector('#pa-xss-alert-banner') as HTMLElement;
    const feedEl = container.querySelector('#pa-xss-feed') as HTMLElement;

    const renderFeed = async (res: SimulatedHttpResponse) => {
      const parsed = tryParseJson<{
        moderatorBotAlert?: string;
        reviews?: Array<{ author: string; comment: string }>;
      }>(res.body);

      if (parsed?.moderatorBotAlert) {
        alertBox.hidden = false;
        alertBox.textContent = parsed.moderatorBotAlert;
      } else {
        alertBox.hidden = true;
      }

      feedEl.innerHTML = '';
      for (const rev of parsed?.reviews ?? []) {
        const card = document.createElement('div');
        card.className = 'pa-review-item';
        const who = document.createElement('strong');
        who.textContent = rev.author;
        const body = document.createElement('div');
        body.className = 'pa-review-body';
        await safeSetHTML(body, rev.comment, ['b', 'i', 'em', 'strong', 'code']);
        card.append(who, body);
        feedEl.appendChild(card);
      }
    };

    const initial = await cb.sendRequest({
      method: 'GET',
      path: '/api/target/xss/reviews',
      headers: { Accept: 'application/json' },
      body: '',
    });
    await renderFeed(initial);

    container.querySelector('#pa-xss-post')?.addEventListener('click', async () => {
      if (!commentEl.value.trim()) return;
      const res = await cb.sendRequest({
        method: 'POST',
        path: '/api/target/xss/reviews',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ author: authorEl.value, comment: commentEl.value }, null, 2),
      });
      commentEl.value = '';
      await renderFeed(res);
    });
    return;
  }

  // 5. A04 Business Logic — RigForge Hardware Store
  if (lab.id === 'logic-checkout') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">RigForge Store</strong>
            <span class="pa-webapp-sub">Express Wallet Checkout</span>
          </div>
          <span class="pa-webapp-user">Store Wallet: <strong>$50.00</strong></span>
        </div>

        <div class="pa-cart-list">
          <div class="pa-cart-line">
            <div>
              <strong>Pentest Workstation Pro</strong>
              <span class="pa-muted">Base hardware bundle (Qty fixed: 1)</span>
            </div>
            <strong>$500.00</strong>
          </div>

          <div class="pa-cart-line">
            <div>
              <label for="pa-logic-cables"><strong>Braided Cable Pack</strong> (Optional Add-On · $50 each)</label>
              <span class="pa-muted">Store UI restricts quantity to 0 – 10</span>
            </div>
            <div class="pa-inline-input">
              <input type="number" id="pa-logic-cables" class="pa-input pa-input--mono" value="1" min="0" max="10" style="max-width:88px" />
            </div>
          </div>
        </div>

        <div class="pa-cart-footer">
          <div>
            <span class="pa-muted">Estimated Order Total:</span>
            <strong id="pa-logic-total">$550.00</strong>
          </div>
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-logic-buy">
            Pay with $50.00 Wallet
          </button>
        </div>

        <div class="pa-webapp-result" id="pa-logic-result" aria-live="polite"></div>
      </div>
    `;

    const cablesIn = container.querySelector('#pa-logic-cables') as HTMLInputElement;
    const totalEl = container.querySelector('#pa-logic-total') as HTMLElement;
    const resultEl = container.querySelector('#pa-logic-result') as HTMLElement;

    const getClampedCables = () => Math.max(0, Math.min(10, Math.trunc(Number(cablesIn.value) || 0)));

    cablesIn.addEventListener('input', () => {
      const qty = getClampedCables();
      totalEl.textContent = `$${(500 + qty * 50).toFixed(2)}`;
    });

    const submitOrder = async () => {
      const safeQty = getClampedCables();
      cablesIn.value = String(safeQty);
      totalEl.textContent = `$${(500 + safeQty * 50).toFixed(2)}`;

      const res = await cb.sendRequest({
        method: 'POST',
        path: '/api/target/logic/checkout',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ rigQty: 1, cablePackQty: safeQty }, null, 2),
      });
      const data = tryParseJson<{
        error?: string;
        orderStatus?: string;
        chargedTotalUsd?: number;
        licenseFlag?: string;
      }>(res.body);

      if (res.status !== 200) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--error">
            <strong>Checkout Declined (HTTP ${res.status})</strong>
            <p>${esc(data?.error || res.body)}</p>
            <p class="pa-muted">Notice: This web form clamps add-on quantities to 0+. What happens if you tamper the raw JSON body in <strong>Security Tools</strong>?</p>
          </div>
        `;
        return;
      }

      resultEl.innerHTML = `
        <div class="pa-webapp-notice pa-webapp-notice--ok">
          <strong>Order ${esc(data?.orderStatus || 'FULFILLED')} — Charged $${esc(String(data?.chargedTotalUsd ?? 0))}</strong>
          <p>License Key: <code>${esc(data?.licenseFlag || '')}</code></p>
        </div>
      `;
    };

    container.querySelector('#pa-logic-buy')?.addEventListener('click', () => void submitOrder());
    await submitOrder();
    return;
  }

  // 6. A05 Security Misconfiguration — Nexus API Gateway
  if (lab.id === 'misconfig-debug') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">Nexus API Gateway</strong>
            <span class="pa-webapp-sub">Edge Uptime &amp; Health Monitor</span>
          </div>
          <span class="pa-webapp-user">Public Status Page</span>
        </div>

        <p class="pa-webapp-intro">
          Check the public gateway health endpoint below, or inspect the HTTP response headers captured beneath this window for internal diagnostic metadata.
        </p>

        <div class="pa-target-row">
          <label for="pa-misconfig-path" class="visually-hidden">Gateway endpoint path</label>
          <input type="text" id="pa-misconfig-path" class="pa-input pa-input--mono" value="/api/target/misconfig/status" />
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-misconfig-check">Query Endpoint</button>
        </div>

        <div class="pa-webapp-result" id="pa-misconfig-result" aria-live="polite"></div>
      </div>
    `;

    const pathIn = container.querySelector('#pa-misconfig-path') as HTMLInputElement;
    const resultEl = container.querySelector('#pa-misconfig-result') as HTMLElement;

    const checkStatus = async (targetPath: string) => {
      pathIn.value = targetPath;
      const res = await cb.sendRequest({
        method: 'GET',
        path: targetPath,
        headers: { Accept: 'application/json' },
        body: '',
      });
      const debugHeaders = Object.entries(res.headers).filter(([k]) =>
        k.toLowerCase().startsWith('x-debug')
      );

      resultEl.innerHTML = `
        <div class="pa-webapp-notice ${res.status >= 400 ? 'pa-webapp-notice--error' : ''}">
          <strong>Gateway Response: HTTP ${res.status} ${esc(res.statusText)}</strong>
          <pre class="pa-code-box">${esc(res.body)}</pre>
          ${
            debugHeaders.length > 0
              ? `<p class="pa-muted">Diagnostic headers detected in response: ${debugHeaders
                  .map(([k, v]) => `<code>${esc(k)}: ${esc(v)}</code>`)
                  .join(' · ')}</p>`
              : ''
          }
        </div>
      `;
    };

    container
      .querySelector('#pa-misconfig-check')
      ?.addEventListener('click', () => void checkStatus(pathIn.value.trim() || '/api/target/misconfig/status'));
    await checkStatus('/api/target/misconfig/status');
    return;
  }

  // 7. A05 XXE — LedgerXML Supplier ERP
  if (lab.id === 'xxe-invoice') {
    const sampleXml = lab.baselineRequest.body;
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">LedgerXML Supplier Portal</strong>
            <span class="pa-webapp-sub">Automated XML Purchase Order Ingestion</span>
          </div>
          <span class="pa-webapp-user">Vendor EDI Feed</span>
        </div>

        <label for="pa-xxe-xml" class="pa-field-label">Supplier XML Manifest (<code>application/xml</code>)</label>
        <textarea id="pa-xxe-xml" class="pa-textarea pa-textarea--mono" rows="6">${esc(sampleXml)}</textarea>

        <div class="pa-target-row">
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-xxe-submit">Upload &amp; Parse XML</button>
          <button type="button" class="pa-btn pa-btn--ghost pa-btn--sm" id="pa-xxe-reset">Reset Sample XML</button>
        </div>

        <div class="pa-webapp-result" id="pa-xxe-result" aria-live="polite"></div>
      </div>
    `;

    const xmlEl = container.querySelector('#pa-xxe-xml') as HTMLTextAreaElement;
    const resultEl = container.querySelector('#pa-xxe-result') as HTMLElement;

    const uploadXml = async () => {
      const res = await cb.sendRequest({
        method: 'POST',
        path: '/api/target/xxe/import',
        headers: { 'Content-Type': 'application/xml' },
        body: xmlEl.value,
      });
      const data = tryParseJson<{
        error?: string;
        parsedInvoice?: { vendorName?: string; amountUsd?: number };
      }>(res.body);

      if (res.status !== 200) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--error">
            <strong>XML Ingestion Rejected (HTTP ${res.status})</strong>
            <p>${esc(data?.error || res.body)}</p>
          </div>
        `;
        return;
      }

      resultEl.innerHTML = `
        <div class="pa-receipt-card">
          <div class="pa-receipt-head">
            <span>PARSED SUPPLIER MANIFEST</span>
            <strong>HTTP 200 OK</strong>
          </div>
          <dl class="pa-receipt-grid">
            <div class="pa-receipt-memo">
              <dt>Parsed Vendor Name (<code>&lt;vendorName&gt;</code>)</dt>
              <dd><pre class="pa-code-box">${esc(data?.parsedInvoice?.vendorName || res.body)}</pre></dd>
            </div>
          </dl>
        </div>
      `;
    };

    container.querySelector('#pa-xxe-submit')?.addEventListener('click', () => void uploadXml());
    container.querySelector('#pa-xxe-reset')?.addEventListener('click', () => {
      xmlEl.value = sampleXml;
    });
    await uploadXml();
    return;
  }

  // 8. A07 Auth Rate-Limit — Sentinel SOC Console (Pure Target App Login Screen!)
  if (lab.id === 'auth-ratelimit') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">Sentinel SOC Console</strong>
            <span class="pa-webapp-sub">Emergency 2-Digit MFA Recovery</span>
          </div>
          <span class="pa-webapp-user">Policy: Max 3 tries per IP</span>
        </div>

        <p class="pa-webapp-intro">
          Enter your SOC username and 2-digit emergency recovery PIN. Repeated failed attempts lock out your client IP address.
        </p>

        <div class="pa-target-row">
          <label for="pa-otp-user" class="visually-hidden">SOC Username</label>
          <input type="text" id="pa-otp-user" class="pa-input pa-input--mono" value="soc_lead" style="max-width:170px" />
          <label for="pa-otp-code" class="visually-hidden">2-digit recovery PIN</label>
          <input type="text" id="pa-otp-code" class="pa-input pa-input--mono" value="10" maxlength="2" style="max-width:95px" placeholder="PIN" />
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-otp-try">Verify Recovery PIN</button>
        </div>

        <div class="pa-webapp-result" id="pa-otp-result" aria-live="polite"></div>
      </div>
    `;

    const userEl = container.querySelector('#pa-otp-user') as HTMLInputElement;
    const codeEl = container.querySelector('#pa-otp-code') as HTMLInputElement;
    const resultEl = container.querySelector('#pa-otp-result') as HTMLElement;

    const verifyPin = async () => {
      const res = await cb.sendRequest({
        method: 'POST',
        path: '/api/target/auth/verify-otp',
        headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '203.0.113.10' },
        body: JSON.stringify({ username: userEl.value, otpCode: codeEl.value }, null, 2),
      });
      const data = tryParseJson<{
        error?: string;
        authenticated?: boolean;
        emergencyRecoveryFlag?: string;
      }>(res.body);

      if (res.status === 200) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--ok">
            <strong>MFA Recovery Approved</strong>
            <p>Emergency Token: <code>${esc(data?.emergencyRecoveryFlag || 'Authenticated')}</code></p>
          </div>
        `;
        return;
      }

      resultEl.innerHTML = `
        <div class="pa-webapp-notice pa-webapp-notice--error">
          <strong>HTTP ${res.status} ${esc(res.statusText)}</strong>
          <p>${esc(data?.error || res.body)}</p>
          <p class="pa-muted">Need to test multiple PINs or spoof proxy headers? Open <strong>Security Tools</strong> to use HTTP Repeater or the Rate-Limit Header Policy Tester.</p>
        </div>
      `;
    };

    container.querySelector('#pa-otp-try')?.addEventListener('click', () => void verifyPin());
    await verifyPin();
    return;
  }

  // 9. A08 Cookie Integrity — OrbitCRM Admin Export
  if (lab.id === 'integrity-cookie') {
    container.innerHTML = `
      <div class="pa-webapp">
        <div class="pa-webapp-topbar">
          <div>
            <strong class="pa-webapp-brand">OrbitCRM</strong>
            <span class="pa-webapp-sub">Organization Data &amp; Compliance Export</span>
          </div>
          <span class="pa-webapp-user">Plan: <strong>Free</strong> · Admin: <strong>No</strong></span>
        </div>

        <p class="pa-webapp-intro">
          Full customer archive exports are restricted to Enterprise Administrators. Your current workspace privileges are stored in your browser’s <code>pa_session</code> cookie.
        </p>

        <div class="pa-target-row">
          <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-cookie-export">
            Download Customer Archive (Admin Only)
          </button>
        </div>

        <div class="pa-webapp-result" id="pa-cookie-result" aria-live="polite"></div>
      </div>
    `;

    const resultEl = container.querySelector('#pa-cookie-result') as HTMLElement;
    const tryExport = async () => {
      const res = await cb.sendRequest({
        method: 'GET',
        path: '/api/target/integrity/export',
        headers: { Cookie: `pa_session=${BASELINE_SERIALIZED_COOKIE}`, Accept: 'application/json' },
        body: '',
      });
      const data = tryParseJson<{
        error?: string;
        customerArchiveFlag?: string;
      }>(res.body);

      if (res.status !== 200) {
        resultEl.innerHTML = `
          <div class="pa-webapp-notice pa-webapp-notice--error">
            <strong>Export Blocked (HTTP ${res.status})</strong>
            <p>${esc(data?.error || res.body)}</p>
            <p class="pa-muted">Tip: Send this request to <strong>Security Tools</strong> to Base64-decode and inspect the <code>pa_session</code> cookie.</p>
          </div>
        `;
        return;
      }

      resultEl.innerHTML = `
        <div class="pa-webapp-notice pa-webapp-notice--ok">
          <strong>Archive Export Ready</strong>
          <p>Export Secret: <code>${esc(data?.customerArchiveFlag || '')}</code></p>
        </div>
      `;
    };

    container.querySelector('#pa-cookie-export')?.addEventListener('click', () => void tryExport());
    await tryExport();
    return;
  }

  // 10. A10 SSRF — HookShot Webhook Previewer
  container.innerHTML = `
    <div class="pa-webapp">
      <div class="pa-webapp-topbar">
        <div>
          <strong class="pa-webapp-brand">HookShot Integrations</strong>
          <span class="pa-webapp-sub">Server-Side Webhook URL Previewer</span>
        </div>
        <span class="pa-webapp-user">Outbound Fetcher</span>
      </div>

      <p class="pa-webapp-intro">
        Enter a partner webhook URL below. Our backend server will fetch the remote JSON payload and display a preview.
      </p>

      <div class="pa-target-row">
        <label for="pa-ssrf-url" class="visually-hidden">Webhook URL to fetch</label>
        <input type="text" id="pa-ssrf-url" class="pa-input pa-input--mono" value="https://cdn.partner.local/status.json" />
        <button type="button" class="pa-btn pa-btn--primary pa-btn--sm" id="pa-ssrf-fetch">Fetch Live Preview</button>
      </div>

      <div class="pa-webapp-result" id="pa-ssrf-result" aria-live="polite"></div>
    </div>
  `;

  const urlIn = container.querySelector('#pa-ssrf-url') as HTMLInputElement;
  const resultEl = container.querySelector('#pa-ssrf-result') as HTMLElement;

  const fetchPreview = async () => {
    const res = await cb.sendRequest({
      method: 'POST',
      path: '/api/target/ssrf/fetch',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: urlIn.value.trim() }, null, 2),
    });
    const data = tryParseJson<{ error?: string }>(res.body);

    if (res.status !== 200) {
      resultEl.innerHTML = `
        <div class="pa-webapp-notice pa-webapp-notice--error">
          <strong>Preview Blocked (HTTP ${res.status})</strong>
          <p>${esc(data?.error || res.body)}</p>
          <p class="pa-muted">Tip: Use the IPv4 Representation Converter in <strong>Security Tools</strong> to test non-dotted IP encodings.</p>
        </div>
      `;
      return;
    }

    resultEl.innerHTML = `
      <div class="pa-webapp-notice">
        <strong>Upstream Response (HTTP 200)</strong>
        <pre class="pa-code-box">${esc(res.body)}</pre>
      </div>
    `;
  };

  container.querySelector('#pa-ssrf-fetch')?.addEventListener('click', () => void fetchPreview());
  await fetchPreview();
}
