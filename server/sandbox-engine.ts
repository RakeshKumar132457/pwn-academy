import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  base64ToUtf8,
  decodeJwtParts,
  hmacSha256Base64Url,
  signJwtToken,
} from '../shared/crypto-codec';
import { LABS_CATALOG } from '../shared/labs-catalog';
import {
  AcademyStatus,
  HttpMethod,
  HttpTemplate,
  LabId,
  LabRuntimeState,
  SimulatedHttpResponse,
} from '../shared/types';

export const LAB_FLAGS: Record<LabId, string> = {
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

const VIRTUAL_FILESYSTEM: Record<string, string> = {
  '/etc/passwd': [
    'root:x:0:0:root:/root:/bin/bash',
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
    'ledgerxml:x:1001:1001:LedgerXML Service:/app:/bin/false',
  ].join('\n'),
  '/etc/hostname': 'pwnacademy-sandbox-node',
  '/etc/pwnacademy/flag.txt': LAB_FLAGS['xxe-invoice'],
  '/app/secrets/flag.txt': LAB_FLAGS['xxe-invoice'],
};

export interface PwnAcademyEngineOptions {
  stateDbPath?: string;
  bindHost?: string;
}

/**
 * Isolated Cyber Range Sandbox Engine:
 * - Zero child_process, zero host filesystem reads, zero outbound SSRF network requests.
 * - Uses resettable in-memory SQLite databases for target data + optional SQLite state DB for solved progress.
 */
export class PwnAcademyEngine {
  private targetDb!: DatabaseSync;
  private stateDb: DatabaseSync;
  private readonly bindHost: string;
  private readonly strongJwtSecret = crypto.randomBytes(32).toString('hex');
  private readonly strongCookieSecret = crypto.randomBytes(32).toString('hex');

  private failedOtpByIp = new Map<string, number>();
  private failedOtpByAccount = new Map<string, number>();

  constructor(options: PwnAcademyEngineOptions = {}) {
    this.bindHost = options.bindHost || '127.0.0.1';
    const statePath = options.stateDbPath || ':memory:';
    if (statePath !== ':memory:') {
      fs.mkdirSync(path.dirname(statePath), { recursive: true });
    }
    this.stateDb = new DatabaseSync(statePath);
    this.initStateSchema();
    this.rebuildTargetMemorySandbox();
  }

  private initStateSchema(): void {
    this.stateDb.exec(`
      CREATE TABLE IF NOT EXISTS lab_state (
        lab_id TEXT PRIMARY KEY,
        patched INTEGER NOT NULL DEFAULT 0,
        solved INTEGER NOT NULL DEFAULT 0,
        solved_at TEXT
      );
    `);

    const upsert = this.stateDb.prepare(`
      INSERT INTO lab_state (lab_id, patched, solved, solved_at)
      VALUES (?, 0, 0, NULL)
      ON CONFLICT(lab_id) DO NOTHING
    `);
    for (const lab of LABS_CATALOG) {
      upsert.run(lab.id);
    }
  }

  public rebuildTargetMemorySandbox(): void {
    if (this.targetDb) {
      try {
        this.targetDb.close();
      } catch {
        // Ignore already-closed handle
      }
    }
    this.targetDb = new DatabaseSync(':memory:');
    this.failedOtpByIp.clear();
    this.failedOtpByAccount.clear();

    this.targetDb.exec(`
      CREATE TABLE invoices (
        id INTEGER PRIMARY KEY,
        owner_user TEXT NOT NULL,
        recipient TEXT NOT NULL,
        amount_usd INTEGER NOT NULL,
        memo TEXT NOT NULL
      );

      INSERT INTO invoices (id, owner_user, recipient, amount_usd, memo) VALUES
        (1001, 'elena_cfo', 'RedTeam Escrow Wire', 285000, 'CONFIDENTIAL EXEC AUDIT: ${LAB_FLAGS['idor-billing']}'),
        (1041, 'alex_dev', 'Cloud Staging Cluster', 320, 'Monthly dev compute invoice'),
        (1042, 'rakesh', 'Pro Security Subscription', 49, 'Standard annual learner seat'),
        (1043, 'rakesh', 'Hardware Key Yubi-5C', 75, '2FA hardware key order');

      CREATE TABLE products (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        price INTEGER NOT NULL,
        released INTEGER NOT NULL DEFAULT 1
      );

      INSERT INTO products (id, name, category, price, released) VALUES
        (1, 'USB-C Logic Analyzer', 'Hardware', 129, 1),
        (2, 'Faraday Signal Pouch', 'Hardware', 39, 1),
        (3, 'Packet Capture Tap', 'Networking', 89, 1),
        (4, 'Unreleased Zero-Day Badge', 'Hardware', 999, 0);

      CREATE TABLE staff_users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL,
        api_secret TEXT NOT NULL,
        role TEXT NOT NULL
      );

      INSERT INTO staff_users (id, username, api_secret, role) VALUES
        (101, 'store_moderator', 'mod_token_88412a', 'moderator'),
        (102, 'chief_architect', '${LAB_FLAGS['sqli-union']}', 'superadmin');

      CREATE TABLE reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        author TEXT NOT NULL,
        comment TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      INSERT INTO reviews (author, comment, created_at) VALUES
        ('Maya Lin', 'Clean 24MHz logic capture out of the box.', '2026-12-20T10:15:00Z'),
        ('DevOps Dan', 'Works great with PulseView on Linux.', '2026-12-22T14:40:00Z');
    `);
  }

  public getStatus(): AcademyStatus {
    const rows = this.stateDb
      .prepare('SELECT lab_id, patched, solved, solved_at FROM lab_state')
      .all() as Array<{
      lab_id: LabId;
      patched: number;
      solved: number;
      solved_at: string | null;
    }>;

    const map = new Map(rows.map((r) => [r.lab_id, r]));
    const labs: LabRuntimeState[] = LABS_CATALOG.map((def) => {
      const row = map.get(def.id);
      return {
        labId: def.id,
        patched: Boolean(row?.patched),
        solved: Boolean(row?.solved),
        solvedAt: row?.solved_at ?? null,
      };
    });

    return {
      mode: 'self-hosted',
      bindHost: this.bindHost,
      totalLabs: labs.length,
      solvedCount: labs.filter((l) => l.solved).length,
      patchedCount: labs.filter((l) => l.patched).length,
      labs,
    };
  }

  public isLabPatched(labId: LabId): boolean {
    const row = this.stateDb
      .prepare('SELECT patched FROM lab_state WHERE lab_id = ?')
      .get(labId) as { patched: number } | undefined;
    return Boolean(row?.patched);
  }

  public setLabPatched(labId: LabId, patched: boolean): LabRuntimeState {
    this.stateDb
      .prepare('UPDATE lab_state SET patched = ? WHERE lab_id = ?')
      .run(patched ? 1 : 0, labId);
    return this.getLabState(labId);
  }

  public markLabSolved(labId: LabId): LabRuntimeState {
    const existing = this.getLabState(labId);
    if (!existing.solved) {
      this.stateDb
        .prepare('UPDATE lab_state SET solved = 1, solved_at = ? WHERE lab_id = ?')
        .run(new Date().toISOString(), labId);
    }
    return this.getLabState(labId);
  }

  public verifySubmittedFlag(flagInput: string): {
    valid: boolean;
    labId: LabId | null;
    state?: LabRuntimeState;
  } {
    const clean = flagInput.trim();
    for (const [labId, expected] of Object.entries(LAB_FLAGS) as Array<[LabId, string]>) {
      if (clean === expected) {
        const state = this.markLabSolved(labId);
        return { valid: true, labId, state };
      }
    }
    return { valid: false, labId: null };
  }

  public resetSandbox(resetProgress = false): AcademyStatus {
    this.rebuildTargetMemorySandbox();
    if (resetProgress) {
      this.stateDb.exec('UPDATE lab_state SET patched = 0, solved = 0, solved_at = NULL');
    }
    return this.getStatus();
  }

  public getLabState(labId: LabId): LabRuntimeState {
    const row = this.stateDb
      .prepare('SELECT lab_id, patched, solved, solved_at FROM lab_state WHERE lab_id = ?')
      .get(labId) as
      | { lab_id: LabId; patched: number; solved: number; solved_at: string | null }
      | undefined;
    return {
      labId,
      patched: Boolean(row?.patched),
      solved: Boolean(row?.solved),
      solvedAt: row?.solved_at ?? null,
    };
  }

  public issueBaselineJwt(): string {
    return signJwtToken(
      { alg: 'HS256', typ: 'JWT' },
      { sub: 'rakesh', role: 'viewer', iat: 1735200000 },
      'secret123'
    );
  }

  /**
   * Executes a request against any /api/target/* endpoint (used by both direct Express routes
   * for Burp Suite / curl AND by POST /api/repeater/send for the built-in Repeater workbench).
   */
  public executeTargetRequest(req: HttpTemplate): SimulatedHttpResponse {
    const started = performance.now();
    const normHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers || {})) {
      normHeaders[k.toLowerCase()] = String(v);
    }

    const urlObj = new URL(req.path.startsWith('/') ? req.path : `/${req.path}`, 'http://pwn.local');
    const pathname = urlObj.pathname;
    const method = (req.method || 'GET').toUpperCase() as HttpMethod;

    let result: Omit<SimulatedHttpResponse, 'durationMs' | 'capturedFlag' | 'labAutoSolved'>;

    if (pathname.startsWith('/api/target/idor/invoices/')) {
      result = this.handleIdor(method, pathname, normHeaders);
    } else if (pathname === '/api/target/jwt/token') {
      result = {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: this.issueBaselineJwt(), role: 'viewer' }, null, 2),
        trace: 'Issued baseline viewer HS256 JWT.',
      };
    } else if (pathname === '/api/target/jwt/vault') {
      result = this.handleJwtVault(method, normHeaders);
    } else if (pathname === '/api/target/sqli/products') {
      result = this.handleSqliProducts(method, urlObj, normHeaders);
    } else if (pathname === '/api/target/xss/reviews') {
      result = this.handleXssReviews(method, req.body);
    } else if (pathname === '/api/target/logic/checkout') {
      result = this.handleLogicCheckout(method, req.body);
    } else if (pathname.startsWith('/api/target/misconfig/')) {
      result = this.handleMisconfig(method, pathname, normHeaders);
    } else if (pathname === '/api/target/xxe/import') {
      result = this.handleXxeImport(method, req.body);
    } else if (pathname === '/api/target/auth/verify-otp') {
      result = this.handleAuthOtp(method, normHeaders, req.body);
    } else if (pathname === '/api/target/integrity/export') {
      result = this.handleIntegrityCookie(method, normHeaders);
    } else if (pathname === '/api/target/ssrf/fetch') {
      result = this.handleSsrfFetch(method, req.body);
    } else {
      result = {
        status: 404,
        statusText: 'Not Found',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ error: `Unknown target route: ${method} ${pathname}` }, null, 2),
        trace: 'Router: no matching target sandbox route.',
      };
    }

    // Automatically detect if response body contains any lab's flag
    let capturedFlag: string | null = null;
    let labAutoSolved: LabId | null = null;
    const flagMatch = /FLAG\{[a-z0-9_]+\}/i.exec(result.body);
    if (flagMatch) {
      capturedFlag = flagMatch[0];
      const verified = this.verifySubmittedFlag(capturedFlag);
      if (verified.valid && verified.labId) {
        labAutoSolved = verified.labId;
      }
    }

    return {
      ...result,
      durationMs: Math.max(1, Math.round((performance.now() - started) * 10) / 10),
      capturedFlag,
      labAutoSolved,
    };
  }

  private jsonRes(
    status: number,
    statusText: string,
    payload: unknown,
    trace: string,
    extraHeaders: Record<string, string> = {}
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    return {
      status,
      statusText,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'x-sandbox-engine': 'pwn-academy-isolated',
        ...extraHeaders,
      },
      body: JSON.stringify(payload, null, 2),
      trace,
    };
  }

  // Lab 1: A01 Broken Access Control (IDOR)
  private handleIdor(
    method: HttpMethod,
    pathname: string,
    headers: Record<string, string>
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'GET') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use GET' }, 'IDOR handler');
    }
    const patched = this.isLabPatched('idor-billing');
    const currentUser = (headers['x-session-user'] || 'rakesh').trim();
    const idStr = pathname.split('/').pop() || '';
    const invoiceId = Number(idStr);

    if (!Number.isInteger(invoiceId)) {
      return this.jsonRes(400, 'Bad Request', { error: 'Invalid numeric invoice ID' }, 'ID validation');
    }

    if (patched) {
      const row = this.targetDb
        .prepare('SELECT * FROM invoices WHERE id = ? AND owner_user = ?')
        .get(invoiceId, currentUser);
      if (!row) {
        return this.jsonRes(
          403,
          'Forbidden',
          {
            error: 'Access denied: invoice does not belong to authenticated principal.',
            authenticatedAs: currentUser,
            requestedInvoiceId: invoiceId,
          },
          `[PATCHED SQL] SELECT * FROM invoices WHERE id = ${invoiceId} AND owner_user = '${currentUser}' -> 0 rows (403)`
        );
      }
      return this.jsonRes(
        200,
        'OK',
        { authenticatedAs: currentUser, invoice: row },
        `[PATCHED SQL] Ownership verified for '${currentUser}' on invoice #${invoiceId}.`
      );
    }

    const row = this.targetDb.prepare('SELECT * FROM invoices WHERE id = ?').get(invoiceId);
    if (!row) {
      return this.jsonRes(404, 'Not Found', { error: `Invoice #${invoiceId} not found.` }, '0 rows');
    }
    return this.jsonRes(
      200,
      'OK',
      { authenticatedAs: currentUser, invoice: row },
      `[VULNERABLE SQL] SELECT * FROM invoices WHERE id = ${invoiceId} (missing owner_user check!)`
    );
  }

  // Lab 2: A02 Cryptographic Failures (JWT alg:none & weak secret)
  private handleJwtVault(
    method: HttpMethod,
    headers: Record<string, string>
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'GET') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use GET' }, 'JWT handler');
    }
    const patched = this.isLabPatched('jwt-forgery');
    const auth = headers['authorization'] || '';
    if (!auth.toLowerCase().startsWith('bearer ')) {
      return this.jsonRes(
        401,
        'Unauthorized',
        { error: 'Missing Authorization: Bearer <jwt> header.' },
        'Auth guard: missing Bearer token'
      );
    }

    const parsed = decodeJwtParts(auth);
    if (!parsed) {
      return this.jsonRes(400, 'Bad Request', { error: 'Malformed JWT segments.' }, 'JWT decode failed');
    }

    const alg = String(parsed.header.alg || '');

    if (patched) {
      if (alg !== 'HS256' || !parsed.signature) {
        return this.jsonRes(
          401,
          'Unauthorized',
          { error: `Rejected JWT algorithm "${alg}". Only HS256 with strong key is permitted.` },
          `[PATCHED JWT] Blocked alg="${alg}" or empty signature.`
        );
      }
      const expected = hmacSha256Base64Url(
        `${parsed.rawHeader}.${parsed.rawPayload}`,
        this.strongJwtSecret
      );
      const sigBuf = Buffer.from(parsed.signature);
      const expBuf = Buffer.from(expected);
      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return this.jsonRes(
          401,
          'Unauthorized',
          { error: 'JWT HMAC-SHA256 signature verification failed against 256-bit vault key.' },
          '[PATCHED JWT] HMAC mismatch against strong 256-bit server secret.'
        );
      }
    } else {
      // Vulnerable mode: accepts alg: "none" OR weak dictionary secret "secret123"
      if (alg.toLowerCase() !== 'none') {
        const expectedWeak = hmacSha256Base64Url(
          `${parsed.rawHeader}.${parsed.rawPayload}`,
          'secret123'
        );
        if (parsed.signature !== expectedWeak) {
          return this.jsonRes(
            401,
            'Unauthorized',
            {
              error:
                'Invalid HS256 signature (hint: check if alg:none is accepted or audit weak signing secret).',
            },
            `[VULNERABLE JWT] HS256 signature did not match weak secret.`
          );
        }
      }
    }

    const role = String(parsed.payload.role || 'viewer');
    if (role !== 'admin') {
      return this.jsonRes(
        403,
        'Forbidden',
        {
          error: `Authenticated as "${String(parsed.payload.sub || 'user')}", but role "${role}" lacks "admin" clearance.`,
          claims: parsed.payload,
        },
        `[JWT CLAIMS] Valid token, but role="${role}" !== "admin".`
      );
    }

    return this.jsonRes(
      200,
      'OK',
      {
        vaultStatus: 'UNLOCKED',
        acceptedAlgorithm: alg,
        claims: parsed.payload,
        masterKeyFlag: LAB_FLAGS['jwt-forgery'],
      },
      `[VULNERABLE JWT] Accepted alg="${alg}" with role="admin"!`
    );
  }

  // Lab 3: A03 SQL Injection (Real in-memory node:sqlite!)
  private handleSqliProducts(
    method: HttpMethod,
    urlObj: URL,
    _headers: Record<string, string>
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'GET') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use GET' }, 'SQLi handler');
    }
    const patched = this.isLabPatched('sqli-union');
    const category = urlObj.searchParams.get('category') ?? 'Hardware';

    if (patched) {
      const sql =
        'SELECT id, name, category, price FROM products WHERE category = ? AND released = 1';
      const rows = this.targetDb.prepare(sql).all(category);
      return this.jsonRes(
        200,
        'OK',
        { category, count: rows.length, products: rows },
        `[PATCHED PREPARED SQL] ${sql} | params=[${JSON.stringify(category)}]`
      );
    }

    // Block mutating statements in sandbox so learners only run SELECT / UNION queries safely
    if (/\b(ATTACH|DETACH|PRAGMA|DROP|DELETE|UPDATE|INSERT|ALTER|CREATE)\b/i.test(category)) {
      return this.jsonRes(
        400,
        'Bad Request',
        { error: 'Sandbox policy: read-only SELECT / UNION queries allowed in SQLi lab.' },
        'Sandbox write-guard'
      );
    }

    const rawSql = `SELECT id, name, category, price FROM products WHERE category = '${category}' AND released = 1`;
    try {
      const rows = this.targetDb.prepare(rawSql).all();
      return this.jsonRes(
        200,
        'OK',
        { category, count: rows.length, products: rows },
        `[EXECUTED RAW SQL] ${rawSql}`
      );
    } catch (err) {
      return this.jsonRes(
        500,
        'Internal Server Error',
        {
          sqlError: (err as Error).message,
          leakedQuery: rawSql,
        },
        `[SQL SYNTAX ERROR] ${(err as Error).message} | Query: ${rawSql}`
      );
    }
  }

  // Lab 4: A03 Stored XSS Sink
  private handleXssReviews(
    method: HttpMethod,
    rawBody: string
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    const patched = this.isLabPatched('xss-dom-sink');

    if (method === 'GET') {
      const reviews = this.targetDb
        .prepare('SELECT id, author, comment, created_at FROM reviews ORDER BY id DESC LIMIT 12')
        .all();
      return this.jsonRes(200, 'OK', { patchedMode: patched, reviews }, 'Fetched product reviews');
    }

    if (method !== 'POST') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use GET or POST' }, 'XSS handler');
    }

    let parsed: { author?: string; comment?: string };
    try {
      parsed = JSON.parse(rawBody || '{}');
    } catch {
      return this.jsonRes(400, 'Bad Request', { error: 'Expected JSON body {"author","comment"}' }, 'JSON parse');
    }

    const author = String(parsed.author || 'Anonymous').slice(0, 48);
    const rawComment = String(parsed.comment || '').slice(0, 600);
    if (!rawComment.trim()) {
      return this.jsonRes(400, 'Bad Request', { error: 'Review comment cannot be empty.' }, 'Validation');
    }

    if (patched) {
      // Server-side defense-in-depth HTML stripping of unsafe tags & on* handlers
      const sanitized = rawComment
        .replace(/<(script|img|svg|iframe|object|embed|style|link|meta)[^>]*>.*?<\/\1>/gis, '')
        .replace(/<(script|img|svg|iframe|object|embed|style|link|meta)[^>]*\/?>/gi, '')
        .replace(/\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, '')
        .replace(/javascript:/gi, '');

      this.targetDb
        .prepare('INSERT INTO reviews (author, comment, created_at) VALUES (?, ?, ?)')
        .run(author, sanitized, new Date().toISOString());

      const reviews = this.targetDb
        .prepare('SELECT id, author, comment, created_at FROM reviews ORDER BY id DESC LIMIT 12')
        .all();

      return this.jsonRes(
        201,
        'Created',
        {
          patchedMode: true,
          storedComment: sanitized,
          xssTriggered: false,
          message: 'Review sanitized safely via allowlist before storage and DOM insertion.',
          reviews,
        },
        '[PATCHED XSS] Stripped executable elements/event handlers (server + client setHTML).'
      );
    }

    this.targetDb
      .prepare('INSERT INTO reviews (author, comment, created_at) VALUES (?, ?, ?)')
      .run(author, rawComment, new Date().toISOString());

    // Simulate headless moderator bot visiting the unsanitized review wall!
    const hasExecutableSink =
      /(<\s*(img|svg|body|iframe|details|input|video|audio|marquee)[^>]*\bon[a-z]+\s*=)|(<\s*script\b)/i.test(
        rawComment
      );
    const accessesCookieOrAlert = /(document\.cookie|alert\s*\(|fetch\s*\(|prompt\s*\()/i.test(
      rawComment
    );
    const xssTriggered = hasExecutableSink && accessesCookieOrAlert;

    const reviews = this.targetDb
      .prepare('SELECT id, author, comment, created_at FROM reviews ORDER BY id DESC LIMIT 12')
      .all();

    return this.jsonRes(
      201,
      'Created',
      {
        patchedMode: false,
        storedComment: rawComment,
        xssTriggered,
        ...(xssTriggered
          ? {
              moderatorBotAlert: `XSS payload executed in moderator review pane! Leaked cookie: moderator_sid=${LAB_FLAGS['xss-dom-sink']}`,
            }
          : {
              moderatorBotNote:
                'Moderator rendered your HTML via innerHTML, but no inline event handler (e.g. <img src=x onerror=alert(document.cookie)>) triggered.',
            }),
        reviews,
      },
      xssTriggered
        ? '[VULNERABLE DOM SINK] Unsanitized innerHTML fired inline event handler in moderator session!'
        : '[VULNERABLE DOM SINK] Stored raw HTML without sanitization.'
    );
  }

  // Lab 5: A04 Business Logic Flaw (Negative Add-On Quantity)
  private handleLogicCheckout(
    method: HttpMethod,
    rawBody: string
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'POST') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use POST' }, 'Checkout handler');
    }
    const patched = this.isLabPatched('logic-checkout');
    let body: { rigQty?: number; cablePackQty?: number };
    try {
      body = JSON.parse(rawBody || '{}');
    } catch {
      return this.jsonRes(400, 'Bad Request', { error: 'Invalid JSON body' }, 'JSON parse');
    }

    const rigQty = Number(body.rigQty ?? 1);
    const cablePackQty = Number(body.cablePackQty ?? 0);
    const walletBalance = 50;

    if (patched) {
      if (
        !Number.isInteger(rigQty) ||
        rigQty < 1 ||
        !Number.isInteger(cablePackQty) ||
        cablePackQty < 0
      ) {
        return this.jsonRes(
          400,
          'Bad Request',
          {
            error: 'Domain invariant violation: all line-item quantities must be non-negative integers (rigQty >= 1, cablePackQty >= 0).',
          },
          `[PATCHED LOGIC] Rejected negative or non-integer quantities (rigQty=${rigQty}, cablePackQty=${cablePackQty}).`
        );
      }
    }

    if (!Number.isFinite(rigQty) || rigQty < 1 || !Number.isFinite(cablePackQty)) {
      return this.jsonRes(400, 'Bad Request', { error: 'rigQty must be at least 1.' }, 'Validation');
    }

    const totalUsd = rigQty * 500 + cablePackQty * 50;
    if (totalUsd <= 0) {
      return this.jsonRes(
        400,
        'Bad Request',
        {
          error: `Computed total ($${totalUsd}) must be strictly positive ($1 or more). Adjust cablePackQty so total lands between $1 and $${walletBalance}!`,
          computedTotalUsd: totalUsd,
          walletBalanceUsd: walletBalance,
        },
        `[CART MATH] (${rigQty} * $500) + (${cablePackQty} * $50) = $${totalUsd} (<= $0 rejected)`
      );
    }

    if (totalUsd > walletBalance) {
      return this.jsonRes(
        402,
        'Payment Required',
        {
          error: `Insufficient wallet funds: order total is $${totalUsd}, wallet balance is $${walletBalance}.`,
          computedTotalUsd: totalUsd,
          walletBalanceUsd: walletBalance,
        },
        `[CART MATH] (${rigQty} * $500) + (${cablePackQty} * $50) = $${totalUsd} > $${walletBalance}`
      );
    }

    return this.jsonRes(
      200,
      'OK',
      {
        orderStatus: 'FULFILLED',
        purchasedItem: 'Pentest Workstation Pro ($500 MSRP)',
        chargedTotalUsd: totalUsd,
        remainingWalletUsd: walletBalance - totalUsd,
        licenseFlag: LAB_FLAGS['logic-checkout'],
      },
      `[VULNERABLE CART MATH] (${rigQty} * $500) + (${cablePackQty} * $50) = $${totalUsd} <= $${walletBalance}!`
    );
  }

  // Lab 6: A05 Security Misconfiguration (Exposed Actuator & Debug Header)
  private handleMisconfig(
    method: HttpMethod,
    pathname: string,
    headers: Record<string, string>
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'GET') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use GET' }, 'Misconfig handler');
    }
    const patched = this.isLabPatched('misconfig-debug');

    if (patched) {
      if (pathname.endsWith('/actuator/env')) {
        return this.jsonRes(
          404,
          'Not Found',
          { error: 'Endpoint disabled in hardened production profile.' },
          '[PATCHED GATEWAY] Actuator diagnostic route disabled (404).'
        );
      }
      return this.jsonRes(
        200,
        'OK',
        { service: 'nexus-gateway', status: 'healthy', profile: 'production-hardened' },
        '[PATCHED GATEWAY] Clean health response with zero diagnostic headers.'
      );
    }

    const debugHeader = headers['x-nexus-debug'] === 'true';
    if (pathname.endsWith('/actuator/env') || debugHeader) {
      return this.jsonRes(
        200,
        'OK',
        {
          activeProfile: 'staging-unrestricted',
          actuatorEnv: {
            NODE_ENV: 'staging',
            INTERNAL_REDIS_URL: 'redis://10.24.0.8:6379',
            NEXUS_MASTER_SECRET: LAB_FLAGS['misconfig-debug'],
          },
        },
        '[VULNERABLE GATEWAY] Exposed /actuator/env & X-Nexus-Debug diagnostic dump!'
      );
    }

    return this.jsonRes(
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

  // Lab 7: A05 XML External Entity (XXE against Isolated Virtual FS)
  private handleXxeImport(
    method: HttpMethod,
    rawXml: string
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'POST') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use POST with application/xml' }, 'XXE');
    }
    const patched = this.isLabPatched('xxe-invoice');
    const xml = String(rawXml || '');

    if (!xml.includes('<invoice')) {
      return this.jsonRes(400, 'Bad Request', { error: 'Expected <invoice> XML root element.' }, 'XML check');
    }

    if (patched) {
      if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
        return this.jsonRes(
          400,
          'Bad Request',
          { error: 'Security policy violation: DTD (DOCTYPE / ENTITY) declarations are disallowed.' },
          '[PATCHED XML PARSER] Rejected payload containing <!DOCTYPE / <!ENTITY.'
        );
      }
    }

    // Parse <!ENTITY name SYSTEM "file:///..."> strictly against VIRTUAL_FILESYSTEM (zero real disk access!)
    const entities = new Map<string, string>();
    if (!patched) {
      const entityRegex = /<!ENTITY\s+([a-zA-Z0-9_-]+)\s+SYSTEM\s+["']([^"']+)["']\s*>/gi;
      let match: RegExpExecArray | null;
      while ((match = entityRegex.exec(xml)) !== null) {
        const [, entityName, uri] = match;
        if (uri.startsWith('file://')) {
          const vfsPath = uri.replace(/^file:\/\//, '');
          entities.set(
            entityName,
            VIRTUAL_FILESYSTEM[vfsPath] ?? `[VFS ENOENT: ${vfsPath} — try /etc/passwd or /etc/pwnacademy/flag.txt]`
          );
        } else {
          entities.set(entityName, `[Blocked external protocol in VFS: ${uri}]`);
        }
      }
    }

    const vendorMatch = /<vendorName>([\s\S]*?)<\/vendorName>/i.exec(xml);
    const amountMatch = /<amount>([\s\S]*?)<\/amount>/i.exec(xml);
    let vendorName = vendorMatch ? vendorMatch[1].trim() : 'Unknown Vendor';
    const amount = amountMatch ? amountMatch[1].trim() : '0';

    for (const [name, replacement] of entities.entries()) {
      vendorName = vendorName.replaceAll(`&${name};`, replacement);
    }

    return this.jsonRes(
      200,
      'OK',
      {
        importStatus: 'PARSED',
        parsedInvoice: {
          vendorName,
          amount,
        },
      },
      entities.size > 0
        ? `[VULNERABLE XML PARSER] Expanded ${entities.size} external SYSTEM entity(ies) from Virtual FS!`
        : '[XML PARSER] Parsed standard XML elements.'
    );
  }

  // Lab 8: A07 Auth Failures (X-Forwarded-For Rate Limit Bypass)
  private handleAuthOtp(
    method: HttpMethod,
    headers: Record<string, string>,
    rawBody: string
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'POST') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use POST' }, 'OTP handler');
    }
    const patched = this.isLabPatched('auth-ratelimit');
    let body: { username?: string; otpCode?: string };
    try {
      body = JSON.parse(rawBody || '{}');
    } catch {
      return this.jsonRes(400, 'Bad Request', { error: 'Invalid JSON' }, 'JSON parse');
    }

    const username = String(body.username || '').trim();
    const otpCode = String(body.otpCode || '').trim();
    const SECRET_OTP = '19';

    if (patched) {
      const accFails = this.failedOtpByAccount.get(username) ?? 0;
      if (accFails >= 3) {
        return this.jsonRes(
          429,
          'Too Many Requests',
          {
            error:
              'Account OTP locked after 3 failed attempts (X-Forwarded-For spoofing ignored). Reset sandbox to issue a fresh challenge.',
          },
          `[PATCHED RATE LIMIT] Account "${username}" locked (${accFails}/3 failures).`
        );
      }

      if (username !== 'soc_lead' || otpCode !== SECRET_OTP) {
        this.failedOtpByAccount.set(username, accFails + 1);
        return this.jsonRes(
          401,
          'Unauthorized',
          { error: 'Invalid credentials or recovery code.' },
          `[PATCHED AUTH] Generic error + account-bound failure counter (${accFails + 1}/3).`
        );
      }

      return this.jsonRes(
        200,
        'OK',
        { authenticated: true, account: username, note: 'Valid code within 3-attempt budget.' },
        '[PATCHED AUTH] Verified within strict 3-attempt account budget.'
      );
    }

    // Vulnerable mode: trusts spoofable X-Forwarded-For header AND leaks valid usernames!
    const spoofableIp = (headers['x-forwarded-for'] || '127.0.0.1').split(',')[0].trim();
    const ipFails = this.failedOtpByIp.get(spoofableIp) ?? 0;

    if (ipFails >= 3) {
      return this.jsonRes(
        429,
        'Too Many Requests',
        {
          error: `Rate limit exceeded for IP ${spoofableIp} (3/3 attempts used).`,
          clientIpObserved: spoofableIp,
        },
        `[VULNERABLE RATE LIMIT] Blocked IP "${spoofableIp}" based on untrusted X-Forwarded-For header.`
      );
    }

    if (username !== 'soc_lead') {
      this.failedOtpByIp.set(spoofableIp, ipFails + 1);
      return this.jsonRes(
        401,
        'Unauthorized',
        { error: `User "${username}" does not exist in directory (try "soc_lead").` },
        '[VULNERABLE AUTH] Username enumeration leak.'
      );
    }

    if (otpCode !== SECRET_OTP) {
      this.failedOtpByIp.set(spoofableIp, ipFails + 1);
      return this.jsonRes(
        401,
        'Unauthorized',
        {
          error: `Invalid 2-digit OTP "${otpCode}" for valid user "soc_lead".`,
          ipAttemptsUsed: ipFails + 1,
          ipAttemptsMax: 3,
          clientIpObserved: spoofableIp,
        },
        `[VULNERABLE AUTH] Failed OTP "${otpCode}" for soc_lead from XFF="${spoofableIp}" (${ipFails + 1}/3).`
      );
    }

    return this.jsonRes(
      200,
      'OK',
      {
        authenticated: true,
        account: 'soc_lead',
        clientIpObserved: spoofableIp,
        emergencyRecoveryFlag: LAB_FLAGS['auth-ratelimit'],
      },
      `[VULNERABLE AUTH] OTP "${otpCode}" accepted via X-Forwarded-For="${spoofableIp}"!`
    );
  }

  // Lab 9: A08 Software & Data Integrity (Unsigned Base64 Session Cookie)
  private handleIntegrityCookie(
    method: HttpMethod,
    headers: Record<string, string>
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'GET') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use GET' }, 'Cookie integrity');
    }
    const patched = this.isLabPatched('integrity-cookie');
    const cookieHeader = headers['cookie'] || '';
    const match = /(?:^|;\s*)pa_session=([^;]+)/.exec(cookieHeader);

    if (!match) {
      return this.jsonRes(
        401,
        'Unauthorized',
        { error: 'Missing Cookie: pa_session=<base64> header.' },
        'Missing pa_session cookie'
      );
    }

    const rawToken = decodeURIComponent(match[1].trim());

    if (patched) {
      const [b64Part, macPart] = rawToken.split('.');
      const expectedMac = hmacSha256Base64Url(b64Part || '', this.strongCookieSecret);
      if (!macPart || macPart !== expectedMac) {
        return this.jsonRes(
          401,
          'Unauthorized',
          {
            error:
              'Session integrity failure: unsigned or tampered pa_session cookie rejected (missing valid HMAC-SHA256 tag).',
          },
          '[PATCHED COOKIE] Rejected cookie lacking valid server HMAC signature.'
        );
      }
    }

    let sessionObj: { user?: string; plan?: string; isAdmin?: boolean };
    try {
      sessionObj = JSON.parse(base64ToUtf8(rawToken));
    } catch {
      return this.jsonRes(
        400,
        'Bad Request',
        { error: 'Could not Base64-decode pa_session JSON payload.' },
        'Base64 JSON parse error'
      );
    }

    if (sessionObj.isAdmin !== true) {
      return this.jsonRes(
        403,
        'Forbidden',
        {
          error: 'Admin export requires session.isAdmin === true.',
          deserializedSession: sessionObj,
        },
        `[DESERIALIZED COOKIE] ${JSON.stringify(sessionObj)} -> isAdmin is false.`
      );
    }

    return this.jsonRes(
      200,
      'OK',
      {
        exportReady: true,
        deserializedSession: sessionObj,
        customerArchiveFlag: LAB_FLAGS['integrity-cookie'],
      },
      `[VULNERABLE COOKIE] Accepted unsigned client-modified cookie with isAdmin=true!`
    );
  }

  // Lab 10: A10 SSRF Cloud Metadata Filter Bypass (100% In-Memory Simulated Network!)
  private handleSsrfFetch(
    method: HttpMethod,
    rawBody: string
  ): Omit<SimulatedHttpResponse, 'durationMs'> {
    if (method !== 'POST') {
      return this.jsonRes(405, 'Method Not Allowed', { error: 'Use POST' }, 'SSRF handler');
    }
    const patched = this.isLabPatched('ssrf-imds');
    let body: { url?: string };
    try {
      body = JSON.parse(rawBody || '{}');
    } catch {
      return this.jsonRes(400, 'Bad Request', { error: 'Invalid JSON' }, 'JSON parse');
    }

    const rawUrl = String(body.url || '').trim();
    if (!rawUrl) {
      return this.jsonRes(400, 'Bad Request', { error: 'Missing "url" field.' }, 'Validation');
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      return this.jsonRes(400, 'Bad Request', { error: `Invalid URL syntax: ${rawUrl}` }, 'URL parse');
    }

    if (patched) {
      const ALLOWED_HOSTS = new Set(['cdn.partner.local', 'status.partner.local']);
      if (parsedUrl.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsedUrl.hostname)) {
        return this.jsonRes(
          403,
          'Forbidden',
          {
            error: `Outbound SSRF policy blocked "${parsedUrl.protocol}//${parsedUrl.hostname}". Only https://cdn.partner.local is allowlisted.`,
          },
          `[PATCHED SSRF] Canonicalized hostname="${parsedUrl.hostname}" rejected by strict allowlist.`
        );
      }
    } else {
      // Vulnerable naive substring blacklist on rawUrl BEFORE WHATWG URL canonicalization!
      const lowerRaw = rawUrl.toLowerCase();
      if (
        lowerRaw.includes('169.254.169.254') ||
        lowerRaw.includes('127.0.0.1') ||
        lowerRaw.includes('localhost')
      ) {
        return this.jsonRes(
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
    }

    // Notice WHATWG new URL('http://0xa9fea9fe/...') automatically normalizes parsedUrl.hostname to '169.254.169.254'!
    // And new URL('http://127.1/...') normalizes parsedUrl.hostname to '127.0.0.1'!
    const canonicalHost = parsedUrl.hostname;
    const reqPath = parsedUrl.pathname;

    if (canonicalHost === 'cdn.partner.local' || canonicalHost === 'status.partner.local') {
      return this.jsonRes(
        200,
        'OK',
        {
          fetchedFrom: `${parsedUrl.protocol}//${canonicalHost}${reqPath}`,
          remoteStatus: 200,
          upstreamBody: { partnerCdn: 'online', region: 'ap-south-1', latencyMs: 12 },
        },
        `[SIMULATED UPSTREAM] Fetched public partner host ${canonicalHost}.`
      );
    }

    if (canonicalHost === '169.254.169.254') {
      if (reqPath.includes('/iam/security-credentials/prod-admin')) {
        return this.jsonRes(
          200,
          'OK',
          {
            fetchedFrom: `http://169.254.169.254${reqPath}`,
            canonicalizedFrom: rawUrl,
            upstreamBody: {
              Code: 'Success',
              Type: 'AWS-HMAC',
              AccessKeyId: 'ASIAPWNACADEMY0001',
              SecretAccessKey: LAB_FLAGS['ssrf-imds'],
              Token: 'IQoJb3JpZ2luX2VjECQaCXVzLWVhc3QtMSJHMEUC...',
            },
          },
          `[VULNERABLE SSRF] Bypassed string filter via "${rawUrl}" -> canonicalized to 169.254.169.254 IMDSv1!`
        );
      }

      return this.jsonRes(
        200,
        'OK',
        {
          fetchedFrom: `http://169.254.169.254${reqPath}`,
          canonicalizedFrom: rawUrl,
          directoryListing: [
            '/latest/meta-data/instance-id',
            '/latest/meta-data/iam/security-credentials/prod-admin',
          ],
        },
        `[SIMULATED IMDSv1] Reached 169.254.169.254${reqPath} — query /latest/meta-data/iam/security-credentials/prod-admin for IAM keys!`
      );
    }

    if (canonicalHost === '127.0.0.1' || canonicalHost === '[::1]') {
      return this.jsonRes(
        200,
        'OK',
        {
          fetchedFrom: `http://${canonicalHost}${reqPath}`,
          canonicalizedFrom: rawUrl,
          internalAdminPanel: {
            service: 'loopback-control-plane',
            imdsRoleEndpoint:
              'http://0xa9fea9fe/latest/meta-data/iam/security-credentials/prod-admin',
            loopbackFlag: LAB_FLAGS['ssrf-imds'],
          },
        },
        `[VULNERABLE SSRF] Reached internal loopback interface via "${rawUrl}" -> ${canonicalHost}!`
      );
    }

    return this.jsonRes(
      502,
      'Bad Gateway',
      {
        error: `Simulated sandbox network blocks real external egress to "${canonicalHost}". Target cdn.partner.local, 169.254.169.254 (via hex/decimal), or 127.0.0.1 (via 127.1).`,
      },
      `[SANDBOX EGRESS GUARD] No real network socket opened for "${canonicalHost}".`
    );
  }

  public close(): void {
    this.targetDb.close();
    this.stateDb.close();
  }
}
