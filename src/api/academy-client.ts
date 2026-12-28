import {
  base64ToUtf8,
  decodeJwtParts,
  hmacSha256Base64Url,
} from '../../shared/crypto-codec';
import { GUEST_WEAK_JWT, LABS_CATALOG } from '../../shared/labs-catalog';
import {
  AcademyStatus,
  HttpMethod,
  HttpTemplate,
  LabId,
  LabRuntimeState,
  SimulatedHttpResponse,
} from '../../shared/types';

const STATIC_STORAGE_KEY = 'pwn-academy:browser-sandbox:v1';

const BROWSER_FLAGS: Record<LabId, string> = {
  'idor-billing': 'FLAG{idor_bola_boundary_broken_101}',
  'jwt-forgery': 'FLAG{jwt_alg_none_and_weak_hmac_202}',
  'sqli-union': 'FLAG{sqli_union_schema_exfil_303}',
  'xss-dom-sink': 'FLAG{xss_stored_sink_pwned_404}',
  'logic-checkout': 'FLAG{business_logic_negative_qty_505}',
  'misconfig-debug': 'FLAG{misconfig_debug_actuator_leak_606}',
  'xxe-invoice': 'FLAG{xxe_external_entity_vfs_read_707}',
  'auth-ratelimit': 'FLAG{auth_xff_ratelimit_bypass_808}',
  'integrity-cookie': 'FLAG{integrity_unsigned_cookie_tamper_909}',
  'ssrf-imds': 'FLAG{ssrf_imds_filter_bypass_1010}',
};

const BROWSER_VFS: Record<string, string> = {
  '/etc/passwd':
    'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nledgerxml:x:1001:1001:LedgerXML Service:/app:/bin/false',
  '/etc/hostname': 'pwnacademy-sandbox-node',
  '/etc/pwnacademy/flag.txt': BROWSER_FLAGS['xxe-invoice'],
  '/app/secrets/flag.txt': BROWSER_FLAGS['xxe-invoice'],
};

interface BrowserSandboxStorage {
  labs: Record<LabId, LabRuntimeState>;
  reviews: Array<{ id: number; author: string; comment: string; created_at: string }>;
  failedOtpByIp: Record<string, number>;
  failedOtpByAccount: Record<string, number>;
}

function createInitialBrowserStorage(): BrowserSandboxStorage {
  const labs = {} as Record<LabId, LabRuntimeState>;
  for (const def of LABS_CATALOG) {
    labs[def.id] = { labId: def.id, patched: false, solved: false, solvedAt: null };
  }
  return {
    labs,
    reviews: [
      {
        id: 1,
        author: 'Maya Lin',
        comment: 'Clean 24MHz logic capture out of the box.',
        created_at: '2026-12-20T10:15:00Z',
      },
      {
        id: 2,
        author: 'DevOps Dan',
        comment: 'Works great with PulseView on Linux.',
        created_at: '2026-12-22T14:40:00Z',
      },
    ],
    failedOtpByIp: {},
    failedOtpByAccount: {},
  };
}

/**
 * Unified Dual-Mode Cyber Range Client:
 * - Connects to the local Express + node:sqlite backend when self-hosted (127.0.0.1:3000)
 * - Seamlessly falls back to a deterministic in-browser sandbox when hosted statically on GitHub Pages
 */
export class PwnAcademyClient {
  private mode: 'self-hosted' | 'browser-sandbox' = 'self-hosted';
  private initialized = false;
  private memoryFallback: BrowserSandboxStorage | null = null;

  public async init(): Promise<AcademyStatus> {
    try {
      const res = await fetch('./api/academy/status', { signal: AbortSignal.timeout(1800) });
      if (res.ok) {
        const status = (await res.json()) as AcademyStatus;
        if (status && status.mode === 'self-hosted') {
          this.mode = 'self-hosted';
          this.initialized = true;
          return status;
        }
      }
    } catch {
      // Static GitHub Pages hosting
    }
    this.mode = 'browser-sandbox';
    this.initialized = true;
    return this.getBrowserStatus();
  }

  public getMode(): 'self-hosted' | 'browser-sandbox' {
    return this.mode;
  }

  private loadBrowser(): BrowserSandboxStorage {
    try {
      if (window.localStorage && typeof window.localStorage.getItem === 'function') {
        const raw = window.localStorage.getItem(STATIC_STORAGE_KEY);
        if (raw) {
          const parsed = JSON.parse(raw) as BrowserSandboxStorage;
          if (parsed && parsed.labs) {
            this.memoryFallback = parsed;
            return parsed;
          }
        }
      } else if (this.memoryFallback) {
        return this.memoryFallback;
      }
    } catch {
      if (this.memoryFallback) return this.memoryFallback;
    }
    const fresh = createInitialBrowserStorage();
    this.saveBrowser(fresh);
    return fresh;
  }

  private saveBrowser(state: BrowserSandboxStorage): void {
    this.memoryFallback = state;
    try {
      if (window.localStorage && typeof window.localStorage.setItem === 'function') {
        window.localStorage.setItem(STATIC_STORAGE_KEY, JSON.stringify(state));
      }
    } catch {
      // Ignore quota or private-browsing SecurityError; memoryFallback preserves session state
    }
  }

  private getBrowserStatus(): AcademyStatus {
    const st = this.loadBrowser();
    const list = LABS_CATALOG.map(
      (d) => st.labs[d.id] ?? { labId: d.id, patched: false, solved: false, solvedAt: null }
    );
    return {
      mode: 'browser-sandbox',
      bindHost: 'In-Browser Sandbox (Run npm start / Docker for live 127.0.0.1 Burp proxy targets)',
      totalLabs: list.length,
      solvedCount: list.filter((l) => l.solved).length,
      patchedCount: list.filter((l) => l.patched).length,
      labs: list,
    };
  }

  public async getStatus(): Promise<AcademyStatus> {
    if (!this.initialized) return this.init();
    if (this.mode === 'self-hosted') {
      const res = await fetch('./api/academy/status');
      return (await res.json()) as AcademyStatus;
    }
    return this.getBrowserStatus();
  }

  public async setLabPatched(labId: LabId, patched: boolean): Promise<LabRuntimeState> {
    if (this.mode === 'self-hosted') {
      const res = await fetch(`./api/academy/labs/${encodeURIComponent(labId)}/mode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ patched }),
      });
      return (await res.json()) as LabRuntimeState;
    }
    const st = this.loadBrowser();
    st.labs[labId] = { ...(st.labs[labId] || { labId, solved: false, solvedAt: null }), patched };
    this.saveBrowser(st);
    return st.labs[labId];
  }

  public async submitFlag(flag: string): Promise<{ valid: boolean; labId: LabId | null }> {
    if (this.mode === 'self-hosted') {
      const res = await fetch('./api/academy/flags/submit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ flag }),
      });
      if (!res.ok) return { valid: false, labId: null };
      return (await res.json()) as { valid: boolean; labId: LabId | null };
    }

    const clean = flag.trim();
    const st = this.loadBrowser();
    for (const [labId, expected] of Object.entries(BROWSER_FLAGS) as Array<[LabId, string]>) {
      if (clean === expected) {
        if (!st.labs[labId].solved) {
          st.labs[labId].solved = true;
          st.labs[labId].solvedAt = new Date().toISOString();
          this.saveBrowser(st);
        }
        return { valid: true, labId };
      }
    }
    return { valid: false, labId: null };
  }

  public async resetSandbox(resetProgress = false): Promise<AcademyStatus> {
    if (this.mode === 'self-hosted') {
      const res = await fetch('./api/academy/reset', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ resetProgress }),
      });
      return (await res.json()) as AcademyStatus;
    }
    const prev = this.loadBrowser();
    const fresh = createInitialBrowserStorage();
    if (!resetProgress) {
      fresh.labs = prev.labs;
    }
    this.saveBrowser(fresh);
    return this.getBrowserStatus();
  }

  public async sendRepeaterRequest(req: HttpTemplate): Promise<SimulatedHttpResponse> {
    if (this.mode === 'self-hosted') {
      const res = await fetch('./api/repeater/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(req),
      });
      return (await res.json()) as SimulatedHttpResponse;
    }
    return this.executeInBrowserSandbox(req);
  }

  private executeInBrowserSandbox(req: HttpTemplate): SimulatedHttpResponse {
    const t0 = performance.now();
    const st = this.loadBrowser();
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers || {})) headers[k.toLowerCase()] = String(v);

    const json = (
      status: number,
      statusText: string,
      payload: unknown,
      trace: string,
      extraHeaders: Record<string, string> = {}
    ): SimulatedHttpResponse => {
      const body = JSON.stringify(payload, null, 2);
      const match = /FLAG\{[a-z0-9_]+\}/i.exec(body);
      let capturedFlag: string | null = null;
      let labAutoSolved: LabId | null = null;
      if (match) {
        capturedFlag = match[0];
        for (const [lid, exp] of Object.entries(BROWSER_FLAGS) as Array<[LabId, string]>) {
          if (capturedFlag === exp) {
            labAutoSolved = lid;
            if (!st.labs[lid].solved) {
              st.labs[lid].solved = true;
              st.labs[lid].solvedAt = new Date().toISOString();
            }
          }
        }
      }
      this.saveBrowser(st);
      return {
        status,
        statusText,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'x-sandbox-engine': 'pwn-academy-browser',
          ...extraHeaders,
        },
        body,
        durationMs: Math.max(1, Math.round((performance.now() - t0) * 10) / 10),
        trace,
        capturedFlag,
        labAutoSolved,
      };
    };

    let urlObj: URL;
    try {
      const cleanPath = (req.path || '/').trim();
      urlObj = new URL(cleanPath.startsWith('/') ? cleanPath : `/${cleanPath}`, 'http://pwn.local');
    } catch {
      return json(400, 'Bad Request', { error: 'Invalid request path syntax' }, 'Router URL parse');
    }

    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase() as HttpMethod;

    // 1. IDOR
    if (pathname.startsWith('/api/target/idor/invoices/')) {
      if (method !== 'GET') return json(405, 'Method Not Allowed', { error: 'Use GET' }, 'IDOR handler');
      const idStr = pathname.split('/').pop() || '';
      const id = Number(idStr);
      if (!idStr || !Number.isInteger(id)) {
        return json(400, 'Bad Request', { error: 'Invalid numeric invoice ID' }, 'ID validation');
      }
      const user = (headers['x-session-user'] || 'rakesh').trim();
      const invoices = [
        {
          id: 1001,
          owner_user: 'elena_cfo',
          recipient: 'RedTeam Escrow Wire',
          amount_usd: 285000,
          memo: `CONFIDENTIAL EXEC AUDIT: ${BROWSER_FLAGS['idor-billing']}`,
        },
        {
          id: 1041,
          owner_user: 'alex_dev',
          recipient: 'Cloud Staging Cluster',
          amount_usd: 320,
          memo: 'Monthly dev compute invoice',
        },
        {
          id: 1042,
          owner_user: 'rakesh',
          recipient: 'Pro Security Subscription',
          amount_usd: 49,
          memo: 'Standard annual learner seat',
        },
        {
          id: 1043,
          owner_user: 'rakesh',
          recipient: 'Hardware Key Yubi-5C',
          amount_usd: 75,
          memo: '2FA hardware key order',
        },
      ];
      const found = invoices.find((i) => i.id === id);
      if (st.labs['idor-billing'].patched) {
        if (!found || found.owner_user !== user) {
          return json(
            403,
            'Forbidden',
            {
              error: 'Access denied: invoice does not belong to authenticated principal.',
              authenticatedAs: user,
              requestedInvoiceId: id,
            },
            `[PATCHED SQL] SELECT * FROM invoices WHERE id = ${id} AND owner_user = '${user}' -> 0 rows (403)`
          );
        }
        return json(
          200,
          'OK',
          { authenticatedAs: user, invoice: found },
          `[PATCHED SQL] Ownership verified for '${user}' on invoice #${id}.`
        );
      }
      if (!found) return json(404, 'Not Found', { error: `Invoice #${id} not found.` }, '0 rows');
      return json(
        200,
        'OK',
        { authenticatedAs: user, invoice: found },
        `[VULNERABLE SQL] SELECT * FROM invoices WHERE id = ${id} (missing owner_user check!)`
      );
    }

    // 2. JWT Token Issuer & Vault
    if (pathname === '/api/target/jwt/token') {
      return json(
        200,
        'OK',
        { token: GUEST_WEAK_JWT, role: 'viewer' },
        'Issued baseline viewer HS256 JWT.'
      );
    }

    if (pathname === '/api/target/jwt/vault') {
      if (method !== 'GET') return json(405, 'Method Not Allowed', { error: 'Use GET' }, 'JWT handler');
      const auth = headers['authorization'] || '';
      if (!auth.toLowerCase().startsWith('bearer ')) {
        return json(
          401,
          'Unauthorized',
          { error: 'Missing Authorization: Bearer <jwt> header.' },
          'Auth guard: missing Bearer token'
        );
      }
      const parsed = decodeJwtParts(auth);
      if (!parsed) return json(400, 'Bad Request', { error: 'Malformed JWT segments.' }, 'JWT decode failed');
      const alg = String(parsed.header.alg || '');
      if (st.labs['jwt-forgery'].patched) {
        if (alg !== 'HS256' || !parsed.signature) {
          return json(
            401,
            'Unauthorized',
            { error: `Rejected JWT algorithm "${alg}". Only HS256 with strong key is permitted.` },
            `[PATCHED JWT] Blocked alg="${alg}" or empty signature.`
          );
        }
        return json(
          401,
          'Unauthorized',
          { error: 'JWT HMAC-SHA256 signature verification failed against 256-bit vault key.' },
          '[PATCHED JWT] Blocked alg:none & weak secret.'
        );
      }
      if (alg.toLowerCase() !== 'none') {
        const exp = hmacSha256Base64Url(`${parsed.rawHeader}.${parsed.rawPayload}`, 'secret123');
        if (parsed.signature !== exp) {
          return json(
            401,
            'Unauthorized',
            {
              error:
                'Invalid HS256 signature (hint: check if alg:none is accepted or audit weak signing secret).',
            },
            '[VULNERABLE JWT] HS256 signature did not match weak secret.'
          );
        }
      }
      if (parsed.payload.role !== 'admin') {
        return json(
          403,
          'Forbidden',
          {
            error: `Authenticated as "${String(parsed.payload.sub || 'user')}", but role "${String(parsed.payload.role || 'viewer')}" lacks "admin" clearance.`,
            claims: parsed.payload,
          },
          `[JWT CLAIMS] Valid token, but role="${String(parsed.payload.role)}" !== "admin".`
        );
      }
      return json(
        200,
        'OK',
        {
          vaultStatus: 'UNLOCKED',
          acceptedAlgorithm: alg,
          claims: parsed.payload,
          masterKeyFlag: BROWSER_FLAGS['jwt-forgery'],
        },
        `[VULNERABLE JWT] Accepted alg="${alg}" with role="admin"!`
      );
    }

    // 3. SQLi
    if (pathname === '/api/target/sqli/products') {
      if (method !== 'GET') return json(405, 'Method Not Allowed', { error: 'Use GET' }, 'SQLi handler');
      const category = urlObj.searchParams.get('category') ?? 'Hardware';
      const baseProducts = [
        { id: 1, name: 'USB-C Logic Analyzer', category: 'Hardware', price: 129, released: 1 },
        { id: 2, name: 'Faraday Signal Pouch', category: 'Hardware', price: 39, released: 1 },
        { id: 3, name: 'Packet Capture Tap', category: 'Networking', price: 89, released: 1 },
        { id: 4, name: 'Unreleased Zero-Day Badge', category: 'Hardware', price: 999, released: 0 },
      ];
      if (st.labs['sqli-union'].patched) {
        const rows = baseProducts
          .filter((p) => p.category === category && p.released === 1)
          .map(({ released: _r, ...rest }) => rest);
        return json(
          200,
          'OK',
          { category, count: rows.length, products: rows },
          `[PATCHED PREPARED SQL] SELECT id, name, category, price FROM products WHERE category = ? AND released = 1 | params=[${JSON.stringify(category)}]`
        );
      }

      if (/\b(ATTACH|DETACH|PRAGMA|DROP|DELETE|UPDATE|INSERT|ALTER|CREATE)\b/i.test(category)) {
        return json(
          400,
          'Bad Request',
          { error: 'Sandbox policy: read-only SELECT / UNION queries allowed in SQLi lab.' },
          'Sandbox write-guard'
        );
      }

      const rawSql = `SELECT id, name, category, price FROM products WHERE category = '${category}' AND released = 1`;
      const activeSql = rawSql.split('--')[0];
      const singleQuoteCount = (activeSql.match(/'/g) || []).length;
      if (singleQuoteCount % 2 !== 0) {
        return json(
          500,
          'Internal Server Error',
          {
            sqlError: 'unrecognized token: "\'" (unterminated string literal)',
            leakedQuery: rawSql,
          },
          `[SQL SYNTAX ERROR] Unterminated string literal | Query: ${rawSql}`
        );
      }

      const unionMatch = /\bunion\s+(?:all\s+)?select\s+([\s\S]+?)(?:\bfrom\s+([a-z0-9_]+)|$)/i.exec(
        activeSql
      );
      if (unionMatch) {
        const cols = unionMatch[1].split(',').map((c) => c.trim()).filter(Boolean);
        if (cols.length !== 4) {
          return json(
            500,
            'Internal Server Error',
            {
              sqlError: `SELECTs to the left and right of UNION do not have the same number of result columns (expected 4, got ${cols.length})`,
              leakedQuery: rawSql,
            },
            `[SQL SYNTAX ERROR] UNION column count mismatch (${cols.length} vs 4)`
          );
        }
      }

      const lower = activeSql.toLowerCase();
      const literalPrefix = category.split("'")[0];
      const bypassReleased = /\bor\s+1\s*=\s*1\b|\bor\s+true\b/i.test(activeSql);
      const rows = baseProducts
        .filter((p) => (bypassReleased ? true : p.category === literalPrefix && p.released === 1))
        .map(({ released: _r, ...rest }) => rest);

      if (unionMatch && (unionMatch[2] || '').toLowerCase() === 'staff_users') {
        rows.push(
          { id: 101, name: 'store_moderator', category: 'mod_token_88412a', price: 1337 },
          { id: 102, name: 'chief_architect', category: BROWSER_FLAGS['sqli-union'], price: 1337 }
        );
      } else if (lower.includes('union') && lower.includes('staff_users')) {
        rows.push(
          { id: 101, name: 'store_moderator', category: 'mod_token_88412a', price: 1337 },
          { id: 102, name: 'chief_architect', category: BROWSER_FLAGS['sqli-union'], price: 1337 }
        );
      }

      return json(
        200,
        'OK',
        { category, count: rows.length, products: rows },
        `[EXECUTED RAW SQL] ${rawSql}`
      );
    }

    // 4. XSS
    if (pathname === '/api/target/xss/reviews') {
      const patched = st.labs['xss-dom-sink'].patched;
      if (method === 'GET') return json(200, 'OK', { patchedMode: patched, reviews: st.reviews }, 'Fetched product reviews');
      if (method !== 'POST') return json(405, 'Method Not Allowed', { error: 'Use GET or POST' }, 'XSS handler');

      let body: { author?: string; comment?: string };
      try {
        body = JSON.parse(req.body || '{}') as { author?: string; comment?: string };
      } catch {
        return json(400, 'Bad Request', { error: 'Expected JSON body {"author","comment"}' }, 'JSON parse');
      }

      const rawComment = String(body.comment || '').slice(0, 600);
      if (!rawComment.trim()) {
        return json(400, 'Bad Request', { error: 'Review comment cannot be empty.' }, 'Validation');
      }
      const author = String(body.author || 'Anonymous').slice(0, 48);
      const cleanComment = patched
        ? rawComment
            .replace(/<(script|img|svg|iframe|object|embed|style|link|meta)[^>]*>.*?<\/\1>/gis, '')
            .replace(/<(script|img|svg|iframe|object|embed|style|link|meta)[^>]*\/?>/gi, '')
            .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '')
            .replace(/javascript:/gi, '')
        : rawComment;

      st.reviews.unshift({
        id: st.reviews.length + 1,
        author,
        comment: cleanComment,
        created_at: new Date().toISOString(),
      });
      const xssTriggered =
        !patched &&
        /(<\s*(img|svg|body|iframe|details|input|video|audio|marquee)[^>]*\bon[a-z]+\s*=)|(<\s*script\b)/i.test(
          rawComment
        ) &&
        /(document\.cookie|alert\s*\(|fetch\s*\(|prompt\s*\()/i.test(rawComment);

      return json(
        201,
        'Created',
        {
          patchedMode: patched,
          storedComment: cleanComment,
          xssTriggered,
          ...(xssTriggered
            ? {
                moderatorBotAlert: `XSS payload executed in moderator review pane! Leaked cookie: moderator_sid=${BROWSER_FLAGS['xss-dom-sink']}`,
              }
            : {}),
          reviews: st.reviews,
        },
        patched
          ? '[PATCHED XSS] Stripped executable elements/event handlers (server + client setHTML).'
          : xssTriggered
            ? '[VULNERABLE DOM SINK] Unsanitized innerHTML fired inline event handler in moderator session!'
            : '[VULNERABLE DOM SINK] Stored raw HTML without sanitization.'
      );
    }

    // 5. Logic
    if (pathname === '/api/target/logic/checkout') {
      if (method !== 'POST') return json(405, 'Method Not Allowed', { error: 'Use POST' }, 'Checkout handler');
      let b: { rigQty?: number; cablePackQty?: number };
      try {
        b = JSON.parse(req.body || '{}') as { rigQty?: number; cablePackQty?: number };
      } catch {
        return json(400, 'Bad Request', { error: 'Invalid JSON body' }, 'JSON parse');
      }
      const rigQty = Number(b.rigQty ?? 1);
      const cableQty = Number(b.cablePackQty ?? 0);
      if (
        st.labs['logic-checkout'].patched &&
        (!Number.isInteger(rigQty) || rigQty < 1 || !Number.isInteger(cableQty) || cableQty < 0)
      ) {
        return json(
          400,
          'Bad Request',
          {
            error:
              'Domain invariant violation: all line-item quantities must be non-negative integers (rigQty >= 1, cablePackQty >= 0).',
          },
          `[PATCHED LOGIC] Rejected negative or non-integer quantities (rigQty=${rigQty}, cablePackQty=${cableQty}).`
        );
      }
      if (!Number.isFinite(rigQty) || rigQty < 1 || !Number.isFinite(cableQty)) {
        return json(400, 'Bad Request', { error: 'rigQty must be at least 1.' }, 'Validation');
      }
      const total = rigQty * 500 + cableQty * 50;
      if (total <= 0) {
        return json(
          400,
          'Bad Request',
          {
            error: `Computed total ($${total}) must be strictly positive ($1 or more). Adjust cablePackQty so total lands between $1 and $50!`,
            computedTotalUsd: total,
            walletBalanceUsd: 50,
          },
          `[CART MATH] (${rigQty} * $500) + (${cableQty} * $50) = $${total} (<= $0 rejected)`
        );
      }
      if (total > 50) {
        return json(
          402,
          'Payment Required',
          {
            error: `Insufficient wallet funds: order total is $${total}, wallet balance is $50.`,
            computedTotalUsd: total,
            walletBalanceUsd: 50,
          },
          `[CART MATH] (${rigQty} * $500) + (${cableQty} * $50) = $${total} > $50`
        );
      }
      return json(
        200,
        'OK',
        {
          orderStatus: 'FULFILLED',
          purchasedItem: 'Pentest Workstation Pro ($500 MSRP)',
          chargedTotalUsd: total,
          remainingWalletUsd: 50 - total,
          licenseFlag: BROWSER_FLAGS['logic-checkout'],
        },
        `[VULNERABLE CART MATH] (${rigQty} * $500) + (${cableQty} * $50) = $${total} <= $50!`
      );
    }

    // 6. Misconfig
    if (pathname.startsWith('/api/target/misconfig/')) {
      if (method !== 'GET') return json(405, 'Method Not Allowed', { error: 'Use GET' }, 'Misconfig handler');
      if (st.labs['misconfig-debug'].patched) {
        if (pathname.endsWith('/actuator/env')) {
          return json(
            404,
            'Not Found',
            { error: 'Endpoint disabled in hardened production profile.' },
            '[PATCHED GATEWAY] Actuator diagnostic route disabled (404).'
          );
        }
        return json(
          200,
          'OK',
          { service: 'nexus-gateway', status: 'healthy', profile: 'production-hardened' },
          '[PATCHED GATEWAY] Clean health response with zero diagnostic headers.'
        );
      }
      if (pathname.endsWith('/actuator/env') || headers['x-nexus-debug'] === 'true') {
        return json(
          200,
          'OK',
          {
            activeProfile: 'staging-unrestricted',
            actuatorEnv: {
              NODE_ENV: 'staging',
              INTERNAL_REDIS_URL: 'redis://10.24.0.8:6379',
              NEXUS_MASTER_SECRET: BROWSER_FLAGS['misconfig-debug'],
            },
          },
          '[VULNERABLE GATEWAY] Exposed /actuator/env & X-Nexus-Debug diagnostic dump!'
        );
      }
      return json(
        200,
        'OK',
        {
          service: 'nexus-gateway',
          status: 'healthy',
          note: 'Inspect HTTP response headers in Repeater for diagnostic metadata.',
        },
        '[VULNERABLE GATEWAY] Emitted internal X-Debug-Endpoint & X-Debug-Header hints.',
        {
          'x-powered-by': 'Nexus-Gateway/0.9-staging',
          'x-debug-endpoint': '/api/target/misconfig/actuator/env',
          'x-debug-header-hint': 'Set X-Nexus-Debug: true for inline env dump',
        }
      );
    }

    // 7. XXE
    if (pathname === '/api/target/xxe/import') {
      if (method !== 'POST') {
        return json(405, 'Method Not Allowed', { error: 'Use POST with application/xml' }, 'XXE');
      }
      const xml = String(req.body || '');
      if (!xml.includes('<invoice')) {
        return json(400, 'Bad Request', { error: 'Expected <invoice> XML root element.' }, 'XML check');
      }
      if (st.labs['xxe-invoice'].patched && /<!DOCTYPE|<!ENTITY/i.test(xml)) {
        return json(
          400,
          'Bad Request',
          { error: 'Security policy violation: DTD (DOCTYPE / ENTITY) declarations are disallowed.' },
          '[PATCHED XML PARSER] Rejected payload containing <!DOCTYPE / <!ENTITY.'
        );
      }
      let vendor = (/<vendorName>([\s\S]*?)<\/vendorName>/i.exec(xml)?.[1] || 'Unknown Vendor').trim();
      const amount = (/<amount>([\s\S]*?)<\/amount>/i.exec(xml)?.[1] || '0').trim();
      let expandedCount = 0;
      if (!st.labs['xxe-invoice'].patched) {
        const entityRegex = /<!ENTITY\s+([a-zA-Z0-9_-]+)\s+SYSTEM\s+["']([^"']+)["']\s*>/gi;
        let match: RegExpExecArray | null;
        while ((match = entityRegex.exec(xml)) !== null) {
          expandedCount++;
          const [, entityName, uri] = match;
          const replacement = uri.startsWith('file://')
            ? BROWSER_VFS[uri.replace(/^file:\/\//, '')] ??
              `[VFS ENOENT: ${uri.replace(/^file:\/\//, '')} — try /etc/passwd or /etc/pwnacademy/flag.txt]`
            : `[Blocked external protocol in VFS: ${uri}]`;
          vendor = vendor.replaceAll(`&${entityName};`, replacement);
        }
      }
      return json(
        200,
        'OK',
        { importStatus: 'PARSED', parsedInvoice: { vendorName: vendor, amount } },
        expandedCount > 0
          ? `[VULNERABLE XML PARSER] Expanded ${expandedCount} external SYSTEM entity(ies) from Virtual FS!`
          : '[XML PARSER] Parsed standard XML elements.'
      );
    }

    // 8. Auth OTP
    if (pathname === '/api/target/auth/verify-otp') {
      if (method !== 'POST') return json(405, 'Method Not Allowed', { error: 'Use POST' }, 'OTP handler');
      let b: { username?: string; otpCode?: string };
      try {
        b = JSON.parse(req.body || '{}') as { username?: string; otpCode?: string };
      } catch {
        return json(400, 'Bad Request', { error: 'Invalid JSON' }, 'JSON parse');
      }
      const user = String(b.username || '').trim();
      const code = String(b.otpCode || '').trim();
      if (st.labs['auth-ratelimit'].patched) {
        const fails = st.failedOtpByAccount[user] ?? 0;
        if (fails >= 3) {
          return json(
            429,
            'Too Many Requests',
            {
              error:
                'Account OTP locked after 3 failed attempts (X-Forwarded-For spoofing ignored). Reset sandbox to issue a fresh challenge.',
            },
            `[PATCHED RATE LIMIT] Account "${user}" locked (${fails}/3 failures).`
          );
        }
        if (user !== 'soc_lead' || code !== '19') {
          st.failedOtpByAccount[user] = fails + 1;
          return json(
            401,
            'Unauthorized',
            { error: 'Invalid credentials or recovery code.' },
            `[PATCHED AUTH] Generic error + account-bound failure counter (${fails + 1}/3).`
          );
        }
        return json(
          200,
          'OK',
          { authenticated: true, account: user, note: 'Valid code within 3-attempt budget.' },
          '[PATCHED AUTH] Verified within strict 3-attempt account budget.'
        );
      }
      const ip = (headers['x-forwarded-for'] || '127.0.0.1').split(',')[0].trim();
      const ipFails = st.failedOtpByIp[ip] ?? 0;
      if (ipFails >= 3) {
        return json(
          429,
          'Too Many Requests',
          { error: `Rate limit exceeded for IP ${ip} (3/3 attempts used).`, clientIpObserved: ip },
          `[VULNERABLE RATE LIMIT] Blocked IP "${ip}" based on untrusted X-Forwarded-For header.`
        );
      }
      if (user !== 'soc_lead') {
        st.failedOtpByIp[ip] = ipFails + 1;
        return json(
          401,
          'Unauthorized',
          { error: `User "${user}" does not exist in directory (try "soc_lead").` },
          '[VULNERABLE AUTH] Username enumeration leak.'
        );
      }
      if (code !== '19') {
        st.failedOtpByIp[ip] = ipFails + 1;
        return json(
          401,
          'Unauthorized',
          {
            error: `Invalid 2-digit OTP "${code}" for valid user "soc_lead".`,
            ipAttemptsUsed: ipFails + 1,
            ipAttemptsMax: 3,
            clientIpObserved: ip,
          },
          `[VULNERABLE AUTH] Failed OTP "${code}" for soc_lead from XFF="${ip}" (${ipFails + 1}/3).`
        );
      }
      return json(
        200,
        'OK',
        {
          authenticated: true,
          account: 'soc_lead',
          clientIpObserved: ip,
          emergencyRecoveryFlag: BROWSER_FLAGS['auth-ratelimit'],
        },
        `[VULNERABLE AUTH] OTP "${code}" accepted via X-Forwarded-For="${ip}"!`
      );
    }

    // 9. Cookie Integrity
    if (pathname === '/api/target/integrity/export') {
      if (method !== 'GET') return json(405, 'Method Not Allowed', { error: 'Use GET' }, 'Cookie integrity');
      const m = /(?:^|;\s*)pa_session=([^;]+)/.exec(headers['cookie'] || '');
      if (!m) {
        return json(
          401,
          'Unauthorized',
          { error: 'Missing Cookie: pa_session=<base64> header.' },
          'Missing pa_session cookie'
        );
      }
      if (st.labs['integrity-cookie'].patched) {
        return json(
          401,
          'Unauthorized',
          {
            error:
              'Session integrity failure: unsigned or tampered pa_session cookie rejected (missing valid HMAC-SHA256 tag).',
          },
          '[PATCHED COOKIE] Rejected cookie lacking valid server HMAC signature.'
        );
      }
      let parsed: { user?: string; plan?: string; isAdmin?: boolean };
      try {
        const rawToken = decodeURIComponent(m[1].trim());
        parsed = JSON.parse(base64ToUtf8(rawToken)) as {
          user?: string;
          plan?: string;
          isAdmin?: boolean;
        };
      } catch {
        return json(
          400,
          'Bad Request',
          { error: 'Could not Base64-decode pa_session JSON payload.' },
          'Base64 JSON parse error'
        );
      }
      if (parsed.isAdmin !== true) {
        return json(
          403,
          'Forbidden',
          { error: 'Admin export requires session.isAdmin === true.', deserializedSession: parsed },
          `[DESERIALIZED COOKIE] ${JSON.stringify(parsed)} -> isAdmin is false.`
        );
      }
      return json(
        200,
        'OK',
        {
          exportReady: true,
          deserializedSession: parsed,
          customerArchiveFlag: BROWSER_FLAGS['integrity-cookie'],
        },
        '[VULNERABLE COOKIE] Accepted unsigned client-modified cookie with isAdmin=true!'
      );
    }

    // 10. SSRF
    if (pathname === '/api/target/ssrf/fetch') {
      if (method !== 'POST') return json(405, 'Method Not Allowed', { error: 'Use POST' }, 'SSRF handler');
      let body: { url?: string };
      try {
        body = JSON.parse(req.body || '{}') as { url?: string };
      } catch {
        return json(400, 'Bad Request', { error: 'Invalid JSON' }, 'JSON parse');
      }
      const rawUrl = String(body.url || '').trim();
      if (!rawUrl) {
        return json(400, 'Bad Request', { error: 'Missing "url" field.' }, 'Validation');
      }
      let parsed: URL;
      try {
        parsed = new URL(rawUrl);
      } catch {
        return json(400, 'Bad Request', { error: `Invalid URL syntax: ${rawUrl}` }, 'URL parse');
      }

      const ALLOWED_HOSTS = new Set(['cdn.partner.local', 'status.partner.local']);
      if (st.labs['ssrf-imds'].patched) {
        if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) {
          return json(
            403,
            'Forbidden',
            {
              error: `Outbound SSRF policy blocked "${parsed.protocol}//${parsed.hostname}". Only https://cdn.partner.local is allowlisted.`,
            },
            `[PATCHED SSRF] Canonicalized hostname="${parsed.hostname}" rejected by strict allowlist.`
          );
        }
      } else if (/169\.254\.169\.254|localhost|127\.0\.0\.1/i.test(rawUrl)) {
        return json(
          403,
          'Forbidden',
          {
            error:
              'WAF Blacklist: literal strings "169.254.169.254", "127.0.0.1", and "localhost" are blocked!',
            tip: 'How does the WHATWG URL parser normalize hex (0xa9fea9fe), decimal (2852039166), or shorthand (127.1) IPv4 hosts?',
          },
          `[NAIVE SSRF FILTER] Blocked literal substring in "${rawUrl}".`
        );
      }

      if (ALLOWED_HOSTS.has(parsed.hostname)) {
        return json(
          200,
          'OK',
          {
            fetchedFrom: `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`,
            remoteStatus: 200,
            upstreamBody: { partnerCdn: 'online', region: 'ap-south-1', latencyMs: 12 },
          },
          `[SIMULATED UPSTREAM] Fetched public partner host ${parsed.hostname}.`
        );
      }

      if (parsed.hostname === '169.254.169.254') {
        if (parsed.pathname.includes('/iam/security-credentials/prod-admin')) {
          return json(
            200,
            'OK',
            {
              fetchedFrom: `http://169.254.169.254${parsed.pathname}`,
              canonicalizedFrom: rawUrl,
              upstreamBody: {
                Code: 'Success',
                Type: 'AWS-HMAC',
                AccessKeyId: 'ASIAPWNACADEMY0001',
                SecretAccessKey: BROWSER_FLAGS['ssrf-imds'],
                Token: 'IQoJb3JpZ2luX2VjECQaCXVzLWVhc3QtMSJHMEUC...',
              },
            },
            `[VULNERABLE SSRF] Bypassed string filter via "${rawUrl}" -> canonicalized to 169.254.169.254 IMDSv1!`
          );
        }
        return json(
          200,
          'OK',
          {
            fetchedFrom: `http://169.254.169.254${parsed.pathname}`,
            canonicalizedFrom: rawUrl,
            directoryListing: [
              '/latest/meta-data/instance-id',
              '/latest/meta-data/iam/security-credentials/prod-admin',
            ],
          },
          `[SIMULATED IMDSv1] Reached 169.254.169.254${parsed.pathname} — query /latest/meta-data/iam/security-credentials/prod-admin for IAM keys!`
        );
      }

      if (parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]') {
        return json(
          200,
          'OK',
          {
            fetchedFrom: `http://${parsed.hostname}${parsed.pathname}`,
            canonicalizedFrom: rawUrl,
            internalAdminPanel: {
              service: 'loopback-control-plane',
              imdsRoleEndpoint:
                'http://0xa9fea9fe/latest/meta-data/iam/security-credentials/prod-admin',
              loopbackFlag: BROWSER_FLAGS['ssrf-imds'],
            },
          },
          `[VULNERABLE SSRF] Reached internal loopback interface via "${rawUrl}" -> ${parsed.hostname}!`
        );
      }

      return json(
        502,
        'Bad Gateway',
        {
          error: `Simulated sandbox network blocks real external egress to "${parsed.hostname}". Target cdn.partner.local, 169.254.169.254 (via hex/decimal), or 127.0.0.1 (via 127.1).`,
        },
        `[SANDBOX EGRESS GUARD] No real network socket opened for "${parsed.hostname}".`
      );
    }

    return json(
      404,
      'Not Found',
      { error: `Unknown target route: ${method} ${pathname}` },
      'Router: no matching target sandbox route.'
    );
  }
}
