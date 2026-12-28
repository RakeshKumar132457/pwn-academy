import {
  CheatSheetItem,
  ExternalResourceItem,
  SetupGuideItem,
} from './types';

export const SETUP_GUIDES: SetupGuideItem[] = [
  {
    id: 'setup-burp',
    badge: 'EXTERNAL PROXY',
    title: 'Using Burp Suite or Caido Against PwnAcademy',
    summary:
      'Every Vulnerable Lab in PwnAcademy exposes a real local HTTP endpoint under /api/target/* so you can practice with professional desktop intercepting proxies.',
    steps: [
      'Start the local range server on 127.0.0.1:3000 (via npm start or docker compose up).',
      'Open Burp Suite → Proxy → Open Browser (Burp’s built-in Chromium automatically proxies 127.0.0.1 traffic without OS loopback bypass quirks).',
      'Browse http://127.0.0.1:3000/#labs, click around any Vulnerable App, and intercept requests matching /api/target/* in Burp HTTP History / Repeater.',
      'Paste any FLAG{...} you capture externally into "Submit Flag" in the top bar to record your completion.',
    ],
    commandSnippet: `# Target base URL for Burp Suite / Caido / OWASP ZAP:
http://127.0.0.1:3000/api/target/

# If configuring external Chrome manually via --proxy-server, include <-loopback>:
google-chrome --proxy-server="127.0.0.1:8080" --proxy-bypass-list="<-loopback>"`,
  },
  {
    id: 'setup-curl',
    badge: 'TERMINAL CLI',
    title: 'Testing Endpoints from Terminal with curl',
    summary:
      'Prefer command-line testing? Every HTTP request in PwnAcademy can be replayed or scripted directly from bash/zsh using curl.',
    steps: [
      'Pass -i to print response status codes and hidden diagnostic headers (essential for Lab #6 Security Misconfiguration).',
      'Use -H "Header: value" to send custom Authorization Bearer JWTs, Cookie strings, or X-Forwarded-For headers.',
      'When a direct /api/target/* response contains a flag, PwnAcademy also sets X-PwnAcademy-Flag-Captured in the HTTP response headers.',
    ],
    commandSnippet: `# 1. Probe IDOR invoice #1001 as user rakesh:
curl -i -H "X-Session-User: rakesh" http://127.0.0.1:3000/api/target/idor/invoices/1001

# 2. Send JSON payload (e.g. Business Logic negative add-on):
curl -i -X POST http://127.0.0.1:3000/api/target/logic/checkout \\
  -H "Content-Type: application/json" \\
  --data-raw '{"rigQty":1,"cablePackQty":-9}'`,
  },
  {
    id: 'setup-docker',
    badge: 'LOCAL SANDBOX',
    title: 'Safe Loopback Architecture & Sandbox Reset',
    summary:
      'How PwnAcademy keeps intentionally vulnerable endpoints completely safe to run on your personal development laptop.',
    steps: [
      'Binds strictly to loopback (127.0.0.1:3000) by default—unreachable from Wi-Fi/LAN neighbors.',
      'SQL Injection runs against an isolated in-memory (:memory:) SQLite database with mutating statements blocked.',
      'XXE and SSRF resolve strictly against an internal virtual filesystem and simulated IMDS router—zero host file reads and zero outbound network sockets.',
    ],
    commandSnippet: `# Run isolated container bound strictly to 127.0.0.1:3000
docker compose up -d --build

# Reset target in-memory SQLite tables & rate limits via API at any time:
curl -X POST http://127.0.0.1:3000/api/academy/reset \\
  -H "Content-Type: application/json" --data-raw '{"resetProgress":false}'`,
  },
];

export const CHEAT_SHEETS: CheatSheetItem[] = [
  {
    id: 'cs-access-logic',
    category: 'A01 & A04 · Authorization & Logic',
    title: 'Access Control (IDOR / BOLA) & Business Logic Testing',
    summary:
      'Checklist for finding missing object-level ownership checks and server-side numeric domain invariant flaws.',
    keyPoints: [
      'Swap resource IDs across two low-privileged test accounts (User A token + User B object ID) on GET, PUT, PATCH, and DELETE routes.',
      'Test numeric boundary invariants in JSON bodies: 0, negative integers (-1, -9), fractional floats (0.01), and integer overflow.',
      'Defense: Scope every query by authenticated principal (WHERE id = ? AND owner_id = ?) and validate integer bounds (>= 0) server-side.',
    ],
    snippetLabel: 'Secure Object-Level Ownership Pattern',
    snippet: `// Always bind BOTH object ID and authenticated principal ID in the query
const record = db
  .prepare('SELECT id, amount, memo FROM invoices WHERE id = ? AND owner_user = ?')
  .get(invoiceId, req.session.userId);

if (!record) return res.status(403).json({ error: 'Forbidden' });`,
  },
  {
    id: 'cs-sqli',
    category: 'A03 · SQL Injection',
    title: 'SQL Injection Detection & Parameterized Queries',
    summary:
      'How UNION-based SQLi works across SQLite/PostgreSQL/MySQL and how prepared statements eliminate it.',
    keyPoints: [
      'Single-quote probe (\') checks for syntax errors; boolean probes (\' OR 1=1 -- and \' AND 1=2 --) confirm logical injection.',
      'Determine column count using ORDER BY 1, ORDER BY 2... or UNION SELECT NULL, NULL... until no column-mismatch error occurs.',
      'Defense: Parameterized prepared statements separate SQL AST compilation from user data values completely.',
    ],
    snippetLabel: 'UNION Probe vs. Prepared Statement Fix',
    snippet: `-- Recon & 4-column UNION exfiltration (SQLite / Postgres / MySQL '-- '):
Hardware' OR 1=1 --
Hardware' UNION SELECT id, username, api_secret, 1337 FROM staff_users --

// Remediated Node SQLite prepared statement:
const rows = db
  .prepare('SELECT id, name, category, price FROM products WHERE category = ? AND released = 1')
  .all(userCategory);`,
  },
  {
    id: 'cs-xss',
    category: 'A03 · Cross-Site Scripting (XSS)',
    title: 'DOM / Stored XSS Sinks & Modern Browser Sanitization',
    summary:
      'Unsafe DOM sinks to audit in reviews/comments and safe rendering with textContent, setHTML(), and CSP.',
    keyPoints: [
      'Audit dangerous HTML/JS sinks: innerHTML, outerHTML, insertAdjacentHTML, document.write, and javascript: href attributes.',
      'Remember: innerHTML does not run <script>, so test event handlers (<img src=x onerror=...>, <svg onload=...>).',
      'Defense: Prefer textContent for plain text; use native Sanitizer API setHTML() + DOMPurify allowlist for rich text, plus HttpOnly cookies.',
    ],
    snippetLabel: 'Safe Rich-Text HTML Insertion Pattern',
    snippet: `// Native W3C Sanitizer API with strict DOMPurify fallback
if ('setHTML' in Element.prototype) {
  container.setHTML(untrustedHtml, {
    sanitizer: { elements: ['b', 'i', 'em', 'strong', 'code'] },
  });
} else {
  container.innerHTML = DOMPurify.sanitize(untrustedHtml, {
    ALLOWED_TAGS: ['b', 'i', 'em', 'strong', 'code'],
    ALLOWED_ATTR: [],
  });
}`,
  },
  {
    id: 'cs-jwt-cookie',
    category: 'A02 & A08 · JWT & Session Integrity',
    title: 'JWT Verification & Signed Cookie Hardening',
    summary:
      'Preventing alg:none bypasses, weak HMAC dictionary secrets, and unsigned Base64 cookie tampering.',
    keyPoints: [
      'Any token or cookie starting with "eyJ" is Base64/Base64URL JSON—decode it first to inspect role, sub, admin, or plan fields.',
      'Test JWT verifiers against {"alg":"none"} (with trailing dot: header.payload.) and audit HS256 keys against common default secrets.',
      'Defense: Enforce explicit server-side algorithm allowlists (RFC 8725), 256-bit random secrets, and timingSafeEqual HMAC checks.',
    ],
    snippetLabel: 'Hardened HS256 Verification Checklist',
    snippet: `// 1. Enforce strict server-defined algorithm (NEVER dynamic from token header)
if (header.alg !== 'HS256' || !signature) throw new Error('Invalid JWT alg');

// 2. Constant-time HMAC comparison with >= 256-bit random secret
const expected = hmacSha256(rawHeader + '.' + rawPayload, env.JWT_256BIT_KEY);
if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
  throw new Error('Signature mismatch');
}`,
  },
  {
    id: 'cs-ssrf',
    category: 'A10 · Server-Side Request Forgery',
    title: 'SSRF IPv4 Encodings & Cloud IMDSv2 Defense',
    summary:
      'Why string blacklists fail against WHATWG/OS URL parsers and how allowlists + IMDSv2 protect cloud workloads.',
    keyPoints: [
      '169.254.169.254 (Cloud IMDS) equals Hex 0xa9fea9fe and Decimal 2852039166; 127.0.0.1 equals 0x7f000001, 2130706433, and shorthand 127.1.',
      'Attackers also bypass naive checks via HTTP 302 open redirects, IPv6 [::ffff:169.254.169.254], or DNS rebinding.',
      'Defense: Parse with WHATWG new URL(), enforce strict HTTPS hostname allowlists (or socket-level private CIDR blocking), and require AWS IMDSv2.',
    ],
    snippetLabel: 'Alternate Loopback & IMDS IPv4 Forms',
    snippet: `# AWS / GCP / Azure Metadata IP (169.254.169.254):
http://0xa9fea9fe/latest/meta-data/iam/security-credentials/
http://2852039166/latest/meta-data/

# Loopback (127.0.0.1):
http://127.1/          http://0x7f000001/          http://2130706433/`,
  },
  {
    id: 'cs-xxe-auth',
    category: 'A05 & A07 · XXE & Auth Rate-Limiting',
    title: 'XML External Entity (XXE) & Proxy Header Trust',
    summary:
      'Locking down XML parsers against DOCTYPE entities and hardening MFA/login rate limiters against X-Forwarded-For spoofing.',
    keyPoints: [
      'XXE: Any XML parser accepting <!DOCTYPE foo [ <!ENTITY x SYSTEM "file://..."> ]> can leak local files or trigger internal SSRF.',
      'Rate Limits: Never trust X-Forwarded-For, X-Real-IP, or Forwarded unless stripped and overwritten by your own edge proxy.',
      'Defense: Reject <!DOCTYPE / <!ENTITY outright in untrusted XML, and enforce OTP lockout counters per target user account.',
    ],
    snippetLabel: 'Safe XML Guard & Account-Scoped OTP Lockout',
    snippet: `// 1. Reject XML DTDs / external entities before parsing
if (/<!DOCTYPE|<!ENTITY/i.test(rawXml)) {
  return res.status(400).json({ error: 'XML DTDs are disabled' });
}

// 2. Key MFA attempt limits by target account, not spoofable X-Forwarded-For
if ((failedAttemptsByUser.get(username) ?? 0) >= 3) {
  return res.status(429).json({ error: 'OTP invalidated. Re-authenticate.' });
}`,
  },
];

export const EXTERNAL_RESOURCES: ExternalResourceItem[] = [
  {
    id: 'res-owasp-top10',
    category: 'OWASP Standards',
    title: 'OWASP Top 10 Web Application Security Risks',
    org: 'OWASP Foundation',
    description:
      'The globally recognized baseline awareness document categorizing the most critical web application security risks (A01 Broken Access Control through A10 SSRF).',
    url: 'https://owasp.org/www-project-top-ten/',
    relatedLabs: ['A01', 'A02', 'A03', 'A04', 'A05', 'A07', 'A08', 'A10'],
  },
  {
    id: 'res-owasp-cheatsheets',
    category: 'OWASP Standards',
    title: 'OWASP Cheat Sheet Series',
    org: 'OWASP Foundation',
    description:
      'Concise, engineer-focused remediation guides covering SQL Injection Prevention, XSS Prevention, JWT Security for Java/Node, SSRF Prevention, and XML External Entity Prevention.',
    url: 'https://cheatsheetseries.owasp.org/',
    relatedLabs: ['SQLi', 'XSS', 'JWT', 'SSRF', 'XXE'],
  },
  {
    id: 'res-owasp-asvs',
    category: 'OWASP Standards',
    title: 'OWASP Application Security Verification Standard (ASVS)',
    org: 'OWASP Foundation',
    description:
      'Concrete architectural and code-review security requirements for authentication, session management, access control, validation, and cryptography.',
    url: 'https://owasp.org/www-project-application-security-verification-standard/',
    relatedLabs: ['Auth', 'Access Control', 'Crypto'],
  },
  {
    id: 'res-owasp-wstg',
    category: 'Testing Methodology',
    title: 'OWASP Web Security Testing Guide (WSTG)',
    org: 'OWASP Foundation',
    description:
      'Comprehensive step-by-step penetration testing methodology for systematically auditing authentication, authorization, business logic, and input validation.',
    url: 'https://owasp.org/www-project-web-security-testing-guide/',
    relatedLabs: ['Methodology', 'Recon'],
  },
  {
    id: 'res-portswigger-academy',
    category: 'Hands-On Practice',
    title: 'PortSwigger Web Security Academy',
    org: 'PortSwigger (Creators of Burp Suite)',
    description:
      'Free in-depth research articles, interactive cloud labs, and advanced exploitation techniques across SQLi, XSS, JWT, XXE, SSRF, HTTP Request Smuggling, and Business Logic.',
    url: 'https://portswigger.net/web-security',
    relatedLabs: ['All Topics'],
  },
  {
    id: 'res-owasp-juiceshop',
    category: 'Hands-On Practice',
    title: 'OWASP Juice Shop & Vulnerable Web Apps Directory',
    org: 'OWASP Foundation',
    description:
      'Additional intentionally vulnerable full-stack applications and OWASP’s directory of offline/containerized training targets once you finish all 10 PwnAcademy modules.',
    url: 'https://owasp.org/www-project-vulnerable-web-applications-directory/',
    relatedLabs: ['Practice Apps'],
  },
  {
    id: 'res-mitre-cwe',
    category: 'Specs & Taxonomies',
    title: 'MITRE CWE Top 25 Most Dangerous Software Weaknesses',
    org: 'MITRE Corporation',
    description:
      'Canonical root-cause weakness dictionary referenced across every PwnAcademy lesson (CWE-89 SQLi, CWE-79 XSS, CWE-639 IDOR, CWE-918 SSRF, CWE-347 JWT, CWE-611 XXE).',
    url: 'https://cwe.mitre.org/top25/',
    relatedLabs: ['CWE Mappings'],
  },
  {
    id: 'res-rfc-8725',
    category: 'Specs & Taxonomies',
    title: 'IETF RFC 8725 — JSON Web Token Best Current Practices',
    org: 'IETF OAuth Working Group',
    description:
      'Authoritative cryptographic specification detailing mandatory algorithm verification, stopping "alg: none" and RS256/HS256 confusion, and validating audience/issuer claims.',
    url: 'https://datatracker.ietf.org/doc/html/rfc8725',
    relatedLabs: ['A02 JWT'],
  },
  {
    id: 'res-mdn-security',
    category: 'Specs & Taxonomies',
    title: 'MDN Web Security & W3C HTML Sanitizer API',
    org: 'Mozilla Developer Network',
    description:
      'Browser-platform security documentation covering Content Security Policy (CSP), SameSite/HttpOnly cookies, CORS, and native DOM sanitization via Element.setHTML().',
    url: 'https://developer.mozilla.org/en-US/docs/Web/Security',
    relatedLabs: ['A03 XSS', 'A08 Cookies'],
  },
  {
    id: 'res-burp-docs',
    category: 'Testing Methodology',
    title: 'Burp Suite Repeater, Proxy & Decoder Documentation',
    org: 'PortSwigger',
    description:
      'Official workflow guides on intercepting localhost HTTP traffic, replaying tampered requests in Repeater, decoding tokens, and automating rate-limit tests.',
    url: 'https://portswigger.net/burp/documentation/desktop/tools/repeater',
    relatedLabs: ['Security Tools'],
  },
];
