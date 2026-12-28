import { LabId, LessonModule } from './types';

export const LESSONS_CATALOG: LessonModule[] = [
  {
    labId: 'idor-billing',
    shortTitle: 'Broken Access Control (IDOR)',
    readingTimeMin: 4,
    tagline:
      'When an application checks that you are logged in, but forgets to check whether the record you requested actually belongs to you.',
    whatIsIt:
      'Insecure Direct Object Reference (IDOR)—also called Broken Object Level Authorization (BOLA) in modern API security—happens when a web app exposes a database key in a URL, query parameter, or JSON field (such as /invoices/1042) and fetches that row without checking ownership against the logged-in user session.',
    mentalModel:
      'Think of a hotel that checks your photo ID at the front desk (authentication), hands you keycard #1042, and then lets that keycard open suite #1001 simply because the door lock only checks "is this a valid hotel guest?" rather than "is this room assigned to this guest?"',
    attackSteps: [
      {
        stepTitle: '1. Observe how normal objects are referenced',
        explanation:
          'Sign in or use the application normally and watch what identifier appears in URLs or API requests when viewing your own data.',
        snippet: 'GET /api/target/idor/invoices/1042\nX-Session-User: rakesh',
      },
      {
        stepTitle: '2. Test another user’s predictable identifier',
        explanation:
          'Sequential integers (1042, 1043) suggest earlier records exist (like 1001). Change only the ID while keeping your own low-privileged session active.',
        snippet: 'GET /api/target/idor/invoices/1001\nX-Session-User: rakesh',
      },
      {
        stepTitle: '3. Compare server enforcement',
        explanation:
          'A vulnerable server returns 200 OK with the other user’s confidential record. A properly patched server checks owner_user = current_user and returns 403 Forbidden (or 404 Not Found).',
      },
    ],
    realWorldImpact: [
      'Mass exposure of private customer invoices, medical records, tax documents, or direct messages by iterating sequential numeric IDs.',
      'Account takeover or unauthorized modification when PUT/DELETE endpoints suffer from the same missing ownership check.',
    ],
    defenseRules: [
      'Enforce object-level ownership inside every database query (WHERE id = ? AND owner_user = ?) using the server-verified session identity.',
      'Use unpredictable UUIDs/ULIDs to prevent trivial enumeration, while never relying on unguessable IDs alone as a substitute for authorization.',
      'Write automated negative authorization unit tests verifying User A receives 403/404 when requesting User B’s resource.',
    ],
  },
  {
    labId: 'jwt-forgery',
    shortTitle: 'JWT Forgery & Weak Secrets',
    readingTimeMin: 5,
    tagline:
      'JSON Web Tokens let servers trust client-held claims—only as long as the cryptographic signature is strictly verified.',
    whatIsIt:
      'A JSON Web Token (JWT) has three Base64URL-encoded segments separated by dots: Header.Payload.Signature. Crucially, standard JWTs are merely encoded, NOT encrypted—anyone can decode and edit the JSON payload. Security depends entirely on the server verifying the signature with a strong secret and a fixed algorithm.',
    mentalModel:
      'Imagine a self-written VIP backstage pass where the attendee gets to write on the badge: "Verification Method: Don’t check my stamp (alg: none)"—and the security guard obeys whatever verification rule is written on the fake badge itself.',
    attackSteps: [
      {
        stepTitle: '1. Decode the three Base64URL segments',
        explanation:
          'Split the Bearer token on "." and Base64URL-decode the header and payload to inspect your current role and signing algorithm.',
        snippet: 'Header : {"alg": "HS256", "typ": "JWT"}\nPayload: {"sub": "rakesh", "role": "viewer"}',
      },
      {
        stepTitle: '2. Test the "alg: none" signature bypass',
        explanation:
          'Legacy or misconfigured JWT libraries honor "alg": "none" from the untrusted token header, treating an empty signature (note the trailing dot!) as valid.',
        snippet:
          'Header : {"alg": "none", "typ": "JWT"}\nPayload: {"sub": "rakesh", "role": "admin"}\nToken  : eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJyYWtlc2giLCJyb2xlIjoiYWRtaW4ifQ.',
      },
      {
        stepTitle: '3. Audit weak HMAC signing secrets',
        explanation:
          'Even if "alg: none" is disabled, if HS256 uses a weak placeholder secret like "secret123", attackers can crack it offline and mint arbitrary valid admin tokens.',
      },
    ],
    realWorldImpact: [
      'Complete authentication bypass and instant privilege escalation from guest/viewer to super-administrator across stateless microservices.',
      'Offline secret cracking requires zero noisy network requests once a single valid HS256 JWT is captured.',
    ],
    defenseRules: [
      'Pass an explicit server-side algorithm allowlist (e.g. algorithms: ["HS256"] or ["RS256"]) to your JWT verifier—never trust header.alg.',
      'Generate HMAC signing secrets with at least 256 bits (32 random bytes) from a CSPRNG, never human-typed passwords.',
      'Validate iss (issuer), aud (audience), and short exp (expiration) claims on every protected request.',
    ],
  },
  {
    labId: 'sqli-union',
    shortTitle: 'SQL Injection (UNION Exfiltration)',
    readingTimeMin: 5,
    tagline:
      'Concatenating user input directly into SQL query strings lets attackers rewrite the query logic and dump hidden database tables.',
    whatIsIt:
      'SQL Injection (SQLi) occurs when untrusted input is glued directly into a SQL command string instead of being passed as a separate bound parameter. A single quote (\') breaks out of the data string literal and lets the user supply arbitrary SQL keywords like OR or UNION SELECT.',
    mentalModel:
      'It is like filling out a paper bank slip where writing "50 — AND ALSO EMPTY THE VAULT INTO MY BAG" causes the teller to execute the second sentence as an official bank instruction because instructions and data were written on the same line.',
    attackSteps: [
      {
        stepTitle: '1. Probe for string-literal breakout',
        explanation:
          'Inject a single quote followed by a boolean condition and SQL comment (--) to confirm user input alters query results.',
        snippet: "Category input: Hardware' OR 1=1 --",
      },
      {
        stepTitle: '2. Match column count and data types',
        explanation:
          'A UNION SELECT query must return the exact same number of columns as the original SELECT (here 4 columns: id, name, category, price).',
        snippet: 'SELECT id, name, category, price FROM products WHERE ...',
      },
      {
        stepTitle: '3. Append UNION SELECT against sensitive tables',
        explanation:
          'Combine results from another table (such as staff_users) into the product table columns returned to your browser.',
        snippet: "Hardware' UNION SELECT id, username, api_secret, 1337 FROM staff_users --",
      },
    ],
    realWorldImpact: [
      'Full database disclosure—password hashes, API keys, PII, and secret tokens across every table accessible to the DB user.',
      'In less restricted configurations, authentication bypass, data tampering, or host OS command execution.',
    ],
    defenseRules: [
      'Always use parameterized prepared statements (? or $1 placeholders) so the database engine treats user input strictly as scalar data.',
      'For dynamic column names or sort directions (which cannot be bound as value parameters), validate against a strict hardcoded allowlist.',
      'Connect application services using a least-privilege DB role that cannot read unrelated admin tables or invoke filesystem extensions.',
    ],
  },
  {
    labId: 'xss-dom-sink',
    shortTitle: 'Stored XSS & Unsafe HTML Sinks',
    readingTimeMin: 4,
    tagline:
      'Rendering untrusted user text as live HTML lets attackers run JavaScript inside every victim’s browser session.',
    whatIsIt:
      'Stored Cross-Site Scripting (XSS) happens when an application saves user-supplied text (such as a product review, display name, or ticket comment) and later injects it raw into another user’s page using an unsafe HTML sink like element.innerHTML without sanitization or escaping.',
    mentalModel:
      'Imagine a community bulletin board where pinning up a note written in invisible magic ink forces anyone who merely walks past and reads the board to hand over their wallet.',
    attackSteps: [
      {
        stepTitle: '1. Test harmless HTML formatting tags',
        explanation:
          'Post benign formatting like <b>hello</b>. If it renders bold rather than literal "<b>hello</b>", raw HTML parsing is active.',
      },
      {
        stepTitle: '2. Use an inline event handler (why <script> often fails)',
        explanation:
          'Modern browsers ignore <script> tags inserted dynamically via innerHTML, so attackers trigger JavaScript through HTML attributes like onerror or onload.',
        snippet: '<img src="x" onerror="alert(document.cookie)">',
      },
      {
        stepTitle: '3. Observe session impact when an admin views the feed',
        explanation:
          'When a moderator or administrator loads the review feed, the browser executes the event handler under the admin’s origin, exposing non-HttpOnly cookies or performing actions as that admin.',
      },
    ],
    realWorldImpact: [
      'Silent hijacking of active moderator/admin sessions, CSRF token theft, or unauthorized account actions performed from the victim’s browser.',
      'Credential harvesting overlays and wormable self-propagating payloads across multi-user platforms.',
    ],
    defenseRules: [
      'Use textContent (not innerHTML) whenever rendering plain user text.',
      'When rich HTML formatting is genuinely required, sanitize with the native browser Sanitizer API (el.setHTML) backed by a strict DOMPurify tag allowlist with zero inline event attributes.',
      'Mark session cookies HttpOnly; Secure; SameSite=Lax and deploy a strict Content-Security-Policy (CSP) blocking inline scripts.',
    ],
  },
  {
    labId: 'logic-checkout',
    shortTitle: 'Business Logic Flaws',
    readingTimeMin: 4,
    tagline:
      'Valid JSON syntax and parameterized SQL cannot save an endpoint whose own business math forgets real-world rules.',
    whatIsIt:
      'Business Logic vulnerabilities abuse legitimate application workflows in ways the developer never anticipated. Scanners often miss them because there is no malformed SQL or HTML tag—just valid numbers (like a negative add-on quantity) that break an unwritten domain assumption.',
    mentalModel:
      'A self-checkout kiosk blocks you from typing "-1" on its touchscreen, so you scan a $500 laptop and feed the barcode API a "-9" coupon quantity for $50 cables—reducing your final bill to $50.',
    attackSteps: [
      {
        stepTitle: '1. See how the normal web UI restricts input',
        explanation:
          'In the storefront browser UI, the quantity box has min="0", preventing normal shoppers from entering negative numbers.',
      },
      {
        stepTitle: '2. Inspect the raw JSON API payload',
        explanation:
          'Send a normal checkout attempt to HTTP Repeater (or Burp Proxy) and look at how line-item quantities are sent to the server.',
        snippet: 'POST /api/target/logic/checkout\n\n{\n  "rigQty": 1,\n  "cablePackQty": 1\n}',
      },
      {
        stepTitle: '3. Violate the server’s unguarded math invariant',
        explanation:
          'Because the server computes (rigQty * 500) + (cablePackQty * 50) and only checks total > 0 && total <= 50, setting cablePackQty to -9 makes $500 + (-$450) = $50!',
        snippet: '{\n  "rigQty": 1,\n  "cablePackQty": -9\n}',
      },
    ],
    realWorldImpact: [
      'Purchasing high-value goods or credits for pennies, minting negative-transfer wallet balances, or replaying single-use promotional discounts.',
      'Bypassing multi-step approval or KYC workflows by calling the final step endpoint directly.',
    ],
    defenseRules: [
      'Treat browser form constraints (min="0", disabled, maxlength) purely as UX—re-validate every domain invariant on the server.',
      'Enforce strict per-item bounds (Number.isInteger(qty) && qty >= 0) and compute authoritative prices exclusively from server-side catalog records.',
      'Test edge values explicitly: 0, negative integers, NaN, huge floats, and concurrent race requests.',
    ],
  },
  {
    labId: 'misconfig-debug',
    shortTitle: 'Security Misconfiguration',
    readingTimeMin: 3,
    tagline:
      'Debug endpoints, staging headers, and verbose environment dumps turn harmless status checks into full secret leaks.',
    whatIsIt:
      'Security Misconfiguration happens when development conveniences—like framework actuator routes (/actuator/env), verbose debug response headers, default credentials, or stack traces—are left reachable in internet-facing deployments.',
    mentalModel:
      'Installing a reinforced steel vault door on the front of the bank, while leaving the architect’s blueprint and master combination taped to the maintenance window around the corner.',
    attackSteps: [
      {
        stepTitle: '1. Inspect all HTTP response headers, not just the page UI',
        explanation:
          'Web browsers hide custom HTTP headers from normal users. Sending a baseline request in HTTP Repeater reveals leaked diagnostic headers.',
        snippet: 'HTTP/1.1 200 OK\nX-Debug-Endpoint: /api/target/misconfig/actuator/env',
      },
      {
        stepTitle: '2. Query the exposed diagnostic route or debug header',
        explanation:
          'Navigate to the leaked actuator path (or attach the hinted debug header) to check whether authentication is missing.',
        snippet: 'GET /api/target/misconfig/actuator/env\nX-Nexus-Debug: true',
      },
      {
        stepTitle: '3. Verify hardening removes both headers and routes',
        explanation:
          'A hardened production profile disables internal actuator dumps (404) and strips diagnostic response headers completely.',
      },
    ],
    realWorldImpact: [
      'Instant leak of cloud API keys, database connection strings, JWT signing secrets, and internal network topology from environment dumps.',
    ],
    defenseRules: [
      'Disable framework diagnostic/actuator routes (/actuator/env, /debug, phpinfo, GraphQL introspection) by default in production builds.',
      'Never toggle debug output based on client-controllable HTTP headers like X-Debug: true.',
      'Automate CI security checks scanning deployed staging/prod headers and well-known diagnostic paths.',
    ],
  },
  {
    labId: 'xxe-invoice',
    shortTitle: 'XML External Entities (XXE)',
    readingTimeMin: 4,
    tagline:
      'Legacy XML features allow documents to define dynamic variables backed by local server files or internal URLs.',
    whatIsIt:
      'XML External Entity (XXE) injection exploits XML parsers that allow Document Type Definitions (<!DOCTYPE>) containing external SYSTEM entities. When the parser processes &xxe; inside an element, it reads the referenced file:// URI or internal HTTP URL and substitutes its contents right into the parsed text.',
    mentalModel:
      'Submitting an expense form where, instead of typing your company name, you write a mail-merge macro: "INSERT CONTENTS OF /etc/secrets/passwords.txt HERE"—and the accounting software prints the secret back on your receipt.',
    attackSteps: [
      {
        stepTitle: '1. Identify an endpoint that parses XML and reflects a field',
        explanation:
          'The supplier invoice uploader accepts application/xml and echoes <vendorName> back in its confirmation response.',
        snippet: '<invoice>\n  <vendorName>Acme Microsystems</vendorName>\n  <amount>2400</amount>\n</invoice>',
      },
      {
        stepTitle: '2. Declare a DOCTYPE with an external SYSTEM entity',
        explanation:
          'Define an entity named xxe pointing to a local file URI (in PwnAcademy, safely isolated inside an in-memory virtual filesystem).',
        snippet:
          '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE invoice [\n  <!ENTITY xxe SYSTEM "file:///etc/pwnacademy/flag.txt">\n]>\n<invoice>\n  <vendorName>&xxe;</vendorName>\n  <amount>2400</amount>\n</invoice>',
      },
      {
        stepTitle: '3. Read the disclosed file content in the response',
        explanation:
          'The vulnerable XML parser expands &xxe; before extracting <vendorName>, returning the secret file contents in the JSON receipt.',
      },
    ],
    realWorldImpact: [
      'Arbitrary read of server configuration files, source code, SSH keys, Kubernetes service account tokens, or /etc/passwd.',
      'Server-Side Request Forgery (SSRF) against internal services via http:// SYSTEM entities, or Denial of Service via recursive "Billion Laughs" entities.',
    ],
    defenseRules: [
      'Disable DTDs (DOCTYPE) and external entity resolution completely in your XML parser configuration before parsing any untrusted input.',
      'Prefer simpler, safer data formats like JSON (validated with strict schemas) over XML whenever legacy B2B compatibility is not required.',
    ],
  },
  {
    labId: 'auth-ratelimit',
    shortTitle: 'Rate-Limit Bypass & MFA Brute-Force',
    readingTimeMin: 4,
    tagline:
      'Rate limiting by IP fails instantly if the server trusts a client-spoofable X-Forwarded-For header.',
    whatIsIt:
      'Short recovery PINs or 4-to-6-digit OTPs rely entirely on strict rate limiting to stay secure. A common mistake is tracking failed attempts per IP address using req.headers["x-forwarded-for"] without verifying that the header came from a trusted reverse proxy—and forgetting to lock the target user account itself.',
    mentalModel:
      'A bouncer says "Only 3 password guesses per person!"—but lets you put on a different paper nametag ("X-Forwarded-For: 198.51.100.16") after every guess and gives you 3 brand-new tries each time.',
    attackSteps: [
      {
        stepTitle: '1. Trigger the normal IP lockout',
        explanation:
          'Try 3 wrong OTP codes in the Sentinel MFA Recovery app. On attempt 4, the server responds with 429 Too Many Requests for your IP.',
      },
      {
        stepTitle: '2. Test spoofing X-Forwarded-For in Security Tools',
        explanation:
          'Change X-Forwarded-For to a fresh IP address. If the server accepts the attempt instead of returning 429, its rate limiter trusts client headers!',
        snippet: 'POST /api/target/auth/verify-otp\nX-Forwarded-For: 198.51.100.77\n\n{"username": "soc_lead", "otpCode": "19"}',
      },
      {
        stepTitle: '3. Automate rotating IPs across candidate codes',
        explanation:
          'Use the Rate-Limit Header Policy Tester in Security Tools → Encoders, IP & Rate-Limit Utils (rotating a new X-Forwarded-For IP on every guess) to sweep candidate codes without ever hitting the 3-try per-IP cap.',
      },
    ],
    realWorldImpact: [
      'Full account takeover of MFA-protected accounts by brute-forcing 4- or 6-digit SMS/email recovery codes in seconds.',
      'Credential stuffing and password spraying across thousands of accounts undetected by IP-only WAF rules.',
    ],
    defenseRules: [
      'Track and enforce MFA failure thresholds on the target account / OTP token itself—invalidate the recovery code after 3–5 failed tries regardless of IP.',
      'Never read X-Forwarded-For directly unless Express/proxy trust is explicitly configured exclusively for your own load balancer subnet.',
      'Use high-entropy recovery tokens (128-bit single-use links or backup codes) rather than short numeric PINs.',
    ],
  },
  {
    labId: 'integrity-cookie',
    shortTitle: 'Unsigned Cookie & Session Tampering',
    readingTimeMin: 4,
    tagline:
      'Base64 encoding is NOT encryption or signing—storing raw JSON roles in an unsigned cookie hands admin rights to anyone who decodes it.',
    whatIsIt:
      'Developers sometimes confuse encoding (Base64) with cryptographic integrity (HMAC). If an application serializes user permissions like {"user":"rakesh","isAdmin":false} into Base64 inside a Cookie without verifying a server-side signature, any user can decode the cookie, flip "isAdmin":true, re-encode it, and gain admin access.',
    mentalModel:
      'Writing your movie ticket tier in Pig Latin instead of putting a tamper-proof hologram on it—anyone who knows Pig Latin can rewrite "Standard Seat" as "Director’s Box".',
    attackSteps: [
      {
        stepTitle: '1. Spot Base64-encoded cookies in HTTP traffic',
        explanation:
          'Strings starting with "eyJ" are almost always Base64-encoded JSON objects (because "{\\"" encodes to "eyJ").',
        snippet: 'Cookie: pa_session=eyJ1c2VyIjoicmFrZXNoIiwicGxhbiI6ImZyZWUiLCJpc0FkbWluIjpmYWxzZX0=',
      },
      {
        stepTitle: '2. Base64-decode and inspect the serialized fields',
        explanation:
          'Paste the cookie value into Security Tools → Encoders, IP & Rate-Limit Utils to reveal the cleartext JSON.',
        snippet: '{"user":"rakesh","plan":"free","isAdmin":false}',
      },
      {
        stepTitle: '3. Escalate privileges and re-encode',
        explanation:
          'Change "isAdmin": true, Base64-encode the JSON, and replay GET /api/target/integrity/export with the modified pa_session cookie.',
        snippet: '{"user":"rakesh","plan":"enterprise","isAdmin":true}',
      },
    ],
    realWorldImpact: [
      'Trivial vertical privilege escalation to administrator, plan/tier paywall bypass, or impersonation of arbitrary usernames.',
      'In frameworks that deserialize binary objects (Java, PHP, Python pickle), untrusted deserialization can escalate directly to Remote Code Execution (RCE).',
    ],
    defenseRules: [
      'Prefer opaque, cryptographically random session IDs stored in server-side memory/Redis/DB so privilege state never lives on the client.',
      'If stateless cookies are used, sign and verify every cookie with HMAC-SHA256 using constant-time comparison before parsing JSON—never deserialize unauthenticated bytes.',
    ],
  },
  {
    labId: 'ssrf-imds',
    shortTitle: 'SSRF & Cloud Metadata Bypass',
    readingTimeMin: 5,
    tagline:
      'Tricking a backend server into fetching URLs on your behalf lets you pivot past firewalls into internal networks and cloud IAM metadata.',
    whatIsIt:
      'Server-Side Request Forgery (SSRF) occurs when an application accepts a URL from a user (for webhooks, link previews, PDF generators, or avatar imports) and fetches it from the backend server. In cloud environments like AWS, GCP, and Azure, non-routable link-local IP 169.254.169.254 serves instance metadata and temporary IAM credentials exclusively to local processes on that VM.',
    mentalModel:
      'You aren’t allowed inside the restricted server room, so you ask a helpful mail clerk already inside the room: "Could you take a photo of http://169.254.169.254/iam-keys and show me the preview?"',
    attackSteps: [
      {
        stepTitle: '1. Test how the URL previewer validates destinations',
        explanation:
          'Submitting http://169.254.169.254/... directly is blocked by a naive substring filter checking url.includes("169.254.169.254").',
      },
      {
        stepTitle: '2. Convert 169.254.169.254 into alternative IPv4 syntax',
        explanation:
          'Standard OS & WHATWG URL parsers accept IPv4 addresses written as a single 32-bit Hex integer (0xa9fea9fe) or Decimal integer (2852039166) and normalize them right back to 169.254.169.254!',
        snippet: 'Dotted : 169.254.169.254\nHex    : 0xa9fea9fe\nDecimal: 2852039166',
      },
      {
        stepTitle: '3. Bypass the string blocklist and read cloud IAM credentials',
        explanation:
          'Submit the hex-encoded metadata URL. It slips past the string check, resolves to 169.254.169.254 inside the URL fetcher, and leaks the IAM secret key.',
        snippet: 'http://0xa9fea9fe/latest/meta-data/iam/security-credentials/prod-admin',
      },
    ],
    realWorldImpact: [
      'Theft of cloud instance IAM role credentials (famously central to major real-world cloud breaches), leading to S3/database compromise.',
      'Port scanning and unauthenticated exploitation of internal admin services (Redis, Kubernetes APIs, internal microservices) bound to localhost or private VPCs.',
    ],
    defenseRules: [
      'Never defend against SSRF with string or regex blacklists—URL parsers support hex, decimal, octal, shorthand (127.1), IPv6-mapped IPv4, DNS rebinding, and HTTP 302 redirects.',
      'Enforce an explicit HTTPS hostname allowlist when possible; otherwise resolve DNS once, block all loopback/link-local/RFC-1918 private CIDRs on the resolved IP socket, and disable redirects.',
      'Enforce Cloud IMDSv2 (session-oriented PUT token requirement with hop-limit 1) across all cloud compute instances.',
    ],
  },
];

export function getLessonForLab(labId: LabId): LessonModule {
  return LESSONS_CATALOG.find((m) => m.labId === labId) || LESSONS_CATALOG[0];
}
