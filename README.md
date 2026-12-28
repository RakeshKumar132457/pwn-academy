# PwnAcademy — Self-Hosted OWASP Top 10 & Web Security Lab

**PwnAcademy** is a locally hosted, PortSwigger Web Security Academy–inspired learning platform covering **10 hands-on OWASP Top 10 & classic web security modules**, organized into four distinct workspaces so target apps and testing utilities never get mixed together:

1. **Learn** — Plain-English concept lessons, step-by-step walkthroughs, real-world impact, and side-by-side Vulnerable vs. Remediated code comparisons.
2. **Vulnerable Labs** — 10 isolated simulated target web applications with live **Vulnerable ↔ Patched** server mode switches and progressive hints.
3. **Security Tools** — Standalone **HTTP Repeater**, **HTTP Traffic Log**, **JWT Inspector**, **Base64/URL/Cookie Codecs**, **IPv4 Format Converter**, and **Rate-Limit Header Tester** (plus full compatibility with external **Burp Suite / Caido / `curl`** against `127.0.0.1:3000/api/target/*`).
4. **Resources** — Local proxy/CLI setup guides, expandable security cheat sheets, and curated OWASP, PortSwigger, MITRE CWE, and IETF RFC references.

When hosted statically on **GitHub Pages**, PwnAcademy automatically switches to a deterministic in-browser sandbox so every lesson, vulnerable app, HTTP Repeater request, flag check, and patch toggle works without a backend.

---

## Safety by Design

- **Loopback-Bound (`127.0.0.1`)**: Both `npm start` and `docker-compose.yml` bind strictly to `127.0.0.1:3000` by default so intentionally vulnerable endpoints are never exposed to your LAN.
- **Zero OS / Disk / Network Egress Risk**:
  - **SQL Injection** runs against an isolated, 1-click-resettable `:memory:` `node:sqlite` database.
  - **XXE** resolves `SYSTEM "file://..."` entities strictly against an in-memory virtual Linux filesystem (`/etc/passwd`, `/etc/pwnacademy/flag.txt`).
  - **SSRF** canonicalizes URLs (`0xa9fea9fe`, `2852039166`, `127.1`) against an internal simulated AWS IMDSv1 & loopback router—never opening outbound network sockets.
  - **No `child_process` or `eval`** is ever executed.

---

## Included 10 Labs

| # | OWASP | Lab Title | Difficulty | Target Endpoint |
| :- | :--- | :--- | :--- | :--- |
| 1 | **A01** | Horizontal & Executive IDOR on Billing Invoices | Apprentice | `GET /api/target/idor/invoices/:id` |
| 2 | **A02** | JWT `"alg: none"` & Weak HMAC Secret Elevation | Practitioner | `GET /api/target/jwt/vault` |
| 3 | **A03** | SQL Injection `UNION SELECT` Schema Exfiltration | Apprentice | `GET /api/target/sqli/products?category=...` |
| 4 | **A03** | Stored HTML Sink XSS & Moderator Cookie Leak | Apprentice | `POST /api/target/xss/reviews` |
| 5 | **A04** | Business Logic Negative Add-On Quantity Bypass | Practitioner | `POST /api/target/logic/checkout` |
| 6 | **A05** | Exposed Actuator Environment & Debug Header Leak | Apprentice | `GET /api/target/misconfig/actuator/env` |
| 7 | **A05** | XXE External Entity Virtual File Disclosure | Practitioner | `POST /api/target/xxe/import` |
| 8 | **A07** | `X-Forwarded-For` Rate-Limit Bypass & OTP Brute-Force | Practitioner | `POST /api/target/auth/verify-otp` |
| 9 | **A08** | Unsigned Base64 Serialized Session Cookie Tampering | Practitioner | `GET /api/target/integrity/export` |
| 10 | **A10** | SSRF Cloud Metadata (`169.254.169.254`) Blacklist Bypass | Expert | `POST /api/target/ssrf/fetch` |

---

## Quick Start

### Docker (Recommended)
```bash
docker compose up -d --build
# Open http://127.0.0.1:3000
```

### Node.js 22.5+
```bash
npm install
npm run build
npm start

# Run TypeScript check + automated exploit-vs-patch test suite across all 10 labs
npm run typecheck
npm test
```
