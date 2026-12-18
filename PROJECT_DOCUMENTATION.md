# WebShield — Complete Project Documentation (v1.0 → v2.0 + UI Redesign)

**Project Name:** WebShield — Automated Web Application Security & Exposure Testing Platform  
**Current Version:** `2.0.0` (Phase 1 Core Engine + Phase 2 Live Console, Learning, Fix Packs, History & Reports + Results UI Redesign)  
**Workspace Root:** `e:\websheild`  
**Stack:** Python `3.12.10`, Flask `3.1.3`, SQLite3 (WAL mode), Requests `2.34.2`, BeautifulSoup4 `4.15.0`, ReportLab `4.5.1`, pypdf `5.9.0`, pytest `8.4.2`, Vanilla HTML5 / CSS3 / JavaScript (zero external JS frameworks).

---

## 1. Project Overview & Evolution

WebShield is a lightweight, zero-cost, browser-based **non-intrusive web security auditing platform**. It inspects authorized `http://` and `https://` targets across **7 read-only security checks** mapped to **OWASP Top 10:2025**, filters false positives using a **Custom-404 (Soft-404) baseline**, computes a **0–100 score** and **A–F letter grade**, streams progress live over **Server-Sent Events (SSE)**, teaches each security concept in plain English, provides **4-stack copy-paste remediation snippets** (`Nginx`, `Apache`, `Express.js`, `Flask`), persists audit history in **SQLite**, and exports **JSON, standalone HTML, and A4 PDF** reports.

### What Was Built Across Each Stage

1. **Phase 1 — Core Engine & Dark Terminal UI (`v1.0`)**:
   - Modular Python scanner architecture (`scanner/`, `rules/knowledge.json`, `config.py`, `db.py`, `app.py`).
   - Safe URL validator, mandatory authorization gate, `RequestBudget` cap (`20` requests/scan), polite rate limiting (`0.12s`), and redirect-safe SSRF guard.
   - All 7 non-intrusive audit modules (`01_tls_ssl` through `07_forms_hygiene`) + Custom-404 Soft-404 filter.
   - 0–100 clamped risk scoring engine, A–F grading, SQLite schema (`scans`, `findings`), and built-in offline demo targets (`/demo-weak` → Grade `F`, `/demo-secure` → Grade `A`).
   - Dark Terminal UI (`tokens.css`, `terminal.css`, `app.js`) with Retro Pixel `Silkscreen` accents and `#10b981` Terminal Emerald.

2. **Phase 2 — Live Console, Education, Fix Packs, History & Reports (`v2.0`)**:
   - **Live Scan Streaming (SSE):** In-memory `JobManager` (`scanner/jobs.py`), `/scan/start`, `/scan/stream/<job_id>` with 15s keepalive heartbeats and `Last-Event-ID` replay, 7-segment progress console, live log viewer (`live_scan.js`), and synchronous `POST /scan` no-JS fallback.
   - **Learn the Concept:** Beginner-friendly explanations and 14-term A–Z glossary in `rules/concepts.json`, rendered inline on results cards and on `/learn`.
   - **4-Stack Copy-Paste Fixes:** Remediation snippets in `rules/fixes.json` across 29 standardized `ISSUE_KEYS_BY_MODULE`, synced ARIA tabs (`fix_tabs.js`), `localStorage` stack memory, and clipboard copy with fallback.
   - **History Dashboard (`/history`):** Searchable (LIKE-escaped `%`, `_`, `\`), grade-filtered, paginated (15/page) history table with stats strip, A–F distribution bars, pre-filled `[rescan]`, and cascading `[delete]`.
   - **Exportable Reports (`reports/`):** Redacted JSON, standalone printable HTML (`templates/report.html`), and ReportLab A4 PDF with XML escaping, WinAnsi ASCII sanitization, and color-coded summary table.
   - **Self-Hardening:** Local `Host` allowlist, same-origin `POST` protection, `DEBUG = False` default, non-demo defensive headers, zero `Set-Cookie` on WebShield pages, and strict isolation of `/demo-weak` and `/demo-secure`.
   - **Idempotent DB Migration:** `PRAGMA user_version = 1` migration adding `duration_ms`, `requests_used`, `app_version`, and indexes while preserving Phase 1 databases.

3. **Results UI Readability Redesign**:
   - **Inverted-Pyramid Top Summary:** Grade badge, crisp `JetBrains Mono` numeric score (`0/100`), `> top priorities to fix first` (top 3 highest-impact fixes), and a 5-second **7-Check Executive Scorecard Table**.
   - **Single Global Control Bar:** `[All Checks (7)]` / `[Issues Only]` filter toggle + single global stack switcher (`Nginx`, `Apache`, `Express.js`, `Flask`) with dynamic 1-line placement guide (eliminating duplicate instructions inside cards).
   - **Decluttered Progressive Cards:** Ordered Issues First (`FAIL` → `WARN` → `PASS`), 4px left-edge status stripes, 3 clean inner mode tabs (`Findings & Action` | `Code Fix` | `Learn Concept`), compact 1-line `[OK]` strips for passing checks, F-pattern bold lead-in findings, and muted `> probe_notes:` footer separating baseline/optional messages from real alerts.

---

## 2. Complete Directory & File Inventory

| Path | Role |
|---|---|
| [app.py](file:///e:/websheild/app.py) | Flask app factory (`create_app`), routes, SSE endpoints, Host/Origin/header guards, error handlers (`400`/`403`/`404`/`405`/`500`), `WebShieldRequestHandler`, and offline `/demo-weak` + `/demo-secure` targets. |
| [config.py](file:///e:/websheild/config.py) | Centralized constants: timeouts, budget caps, delays, grade bands, weights, concurrency/TTL/SSE/history/PDF limits, `DEBUG` toggle, and `ALLOWED_HOSTNAMES`. |
| [db.py](file:///e:/websheild/db.py) | Per-call SQLite WAL connection helper (`timeout=10s`, `PRAGMA foreign_keys = ON`), idempotent `init_db()` + `migrate_db()`, `save_scan`, `get_scan`, `get_findings`, `list_scans`, `history_stats`, `delete_scan`. |
| [requirements.txt](file:///e:/websheild/requirements.txt) | Python dependencies: `Flask`, `requests`, `beautifulsoup4`, `pytest`, `reportlab`, `pypdf`. |
| [README.md](file:///e:/websheild/README.md) | Quick-start Windows PowerShell setup, run, and troubleshooting instructions. |
| [.gitignore](file:///e:/websheild/.gitignore) | Excludes `.venv/`, `__pycache__/`, `.pytest_cache/`, `webshield.db*`, `.coverage`. |
| [rules/knowledge.json](file:///e:/websheild/rules/knowledge.json) | OWASP Top 10:2025 module metadata, header rules, sensitive paths list, CSRF identifiers, heuristic disclaimer. |
| [rules/concepts.json](file:///e:/websheild/rules/concepts.json) | Plain-English Learn-the-Concept entries (7 modules, 120–220 words each) + 14-term glossary + curated OWASP/MDN/RFC reference links. |
| [rules/fixes.json](file:///e:/websheild/rules/fixes.json) | 29 issue entries with 4-stack remediation snippets (`nginx`, `apache`, `express`, `flask`) and verification commands. |
| [scanner/\_\_init\_\_.py](file:///e:/websheild/scanner/__init__.py) | Cached JSON loaders (`load_knowledge`, `load_concepts`, `load_fixes`) and `build_result()` schema builder. |
| [scanner/validator.py](file:///e:/websheild/scanner/validator.py) | `validate_target_url()`, DNS/IP SSRF blocker, `RequestBudget`, `SafeRequestError`, redirect-safe `safe_request()`. |
| [scanner/scoring.py](file:///e:/websheild/scanner/scoring.py) | `calculate_score()`, `map_grade()`, `summarize_counts()`, `score_scan()`. |
| [scanner/events.py](file:///e:/websheild/scanner/events.py) | SSE event catalogue (`scan_started`, `module_started`, `log`, `module_finished`, `scan_finished`, `scan_error`) and log truncation helpers. |
| [scanner/issue_keys.py](file:///e:/websheild/scanner/issue_keys.py) | `ISSUE_KEYS_BY_MODULE` single source of truth (29 keys across 7 modules) and `normalize_issue_keys()`. |
| [scanner/jobs.py](file:///e:/websheild/scanner/jobs.py) | Thread-safe `ScanJob` + `JobManager` (TTL/max-stored purge, concurrency cap, background worker wrapper) and `iter_sse_stream()`. |
| [scanner/controller.py](file:///e:/websheild/scanner/controller.py) | `run_scan()` orchestrating URL validation, initial fetch, 7 sequential modules with defensive `ERROR` isolation, progress callbacks, scoring, and SQLite save. |
| [scanner/tls_audit.py](file:///e:/websheild/scanner/tls_audit.py) | Module 1 (`01_tls_ssl`): TLS handshake, cert trust/expiry, HTTP→HTTPS redirect, localhost HSTS awareness. |
| [scanner/headers_audit.py](file:///e:/websheild/scanner/headers_audit.py) | Module 2 (`02_http_headers`): 6 defensive headers + value quality validation. |
| [scanner/cookies_audit.py](file:///e:/websheild/scanner/cookies_audit.py) | Module 3 (`03_cookie_security`): Multi-`Set-Cookie` extraction (`getlist`) + `HttpOnly`/`Secure`/`SameSite` flags. |
| [scanner/cors_methods.py](file:///e:/websheild/scanner/cors_methods.py) | Module 4 (`04_cors_methods`): Untrusted `Origin` CORS check + safe `OPTIONS` risky HTTP methods check. |
| [scanner/paths_audit.py](file:///e:/websheild/scanner/paths_audit.py) | Module 5 (`05_exposed_paths`): Soft-404 baseline filter + rate-limited sensitive & info path checks. |
| [scanner/banners_audit.py](file:///e:/websheild/scanner/banners_audit.py) | Module 6 (`06_version_disclosure`): `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator` version banner audit. |
| [scanner/forms_audit.py](file:///e:/websheild/scanner/forms_audit.py) | Module 7 (`07_forms_hygiene`): Passive POST anti-CSRF token check + single benign GET canary reflection check. |
| [scanner/repo_audit.py](file:///e:/websheild/scanner/repo_audit.py) | SSRF-guarded public GitHub repository `.env`, private key, `.gitignore`, and masked API-key leak checker (`/repo-audit`). |
| [reports/model.py](file:///e:/websheild/reports/model.py) | `redact()`, `sanitize_download_filename()`, `build_report_model()`, `build_results_view()`, scannable finding formatter, top priorities, and `STACK_USAGE_GUIDE`. |
| [reports/json_report.py](file:///e:/websheild/reports/json_report.py) | Redacted JSON report serializer (only format including `evidence`). |
| [reports/html_report.py](file:///e:/websheild/reports/html_report.py) | Standalone HTML report renderer using [templates/report.html](file:///e:/websheild/templates/report.html). |
| [reports/pdf_report.py](file:///e:/websheild/reports/pdf_report.py) | ReportLab Platypus A4 PDF builder with WinAnsi/XML safety, `wordWrap='CJK'`, color-coded summary table, and page footers. |
| [templates/](file:///e:/websheild/templates/base.html) | Jinja2 templates: `base.html`, `index.html`, `results.html`, `history.html`, `learn.html`, `error.html`, `report.html`, and `_partials/` (`concept_panel.html`, `fix_pack.html`, `grade_pill.html`). |
| [static/](file:///e:/websheild/static/css/tokens.css) | Stylesheets (`tokens.css`, `terminal.css`, `phase2.css`) and vanilla JS (`app.js`, `live_scan.js`, `fix_tabs.js`, `history.js`). |
| [tests/](file:///e:/websheild/tests/conftest.py) | `conftest.py`, `fixtures/` (`baseline_scores.json`, `phase1.db`), and 11 test modules (48 automated tests total). |

---

## 3. Detailed Reference: All 7 Security Tests

### Shared Execution & Safety Pipeline
1. **Authorization Gate:** `POST /scan` and `POST /scan/start` reject requests unless `authorized` is explicitly checked.
2. **SSRF & Scheme Guard:** `validate_target_url()` accepts only `http://` and `https://`, rejects embedded URL credentials (`user:pass@`), resolves DNS via `socket.getaddrinfo()`, and blocks:
   - `169.254.0.0/16` (Link-local & Cloud Metadata `169.254.169.254`)
   - `0.0.0.0/8` and `::/128` (Unspecified)
   - `224.0.0.0/4` (Multicast)
   - `fe80::/10` (IPv6 Link-local)
   - `127.0.0.0/8` / `::1` when `allow_localhost=False` (`ALLOW_LOCALHOST = True` in `config.py` for offline demos; RFC1918 private LAN IPs `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` are permitted so local staging servers can be audited).
   - IPv4-mapped IPv6 addresses (`::ffff:...`) are unwrapped and checked against the same rules.
3. **Budget & Redirect Safety:** `RequestBudget` enforces a maximum of `20` requests per scan (`REQUEST_TIMEOUT = 6` seconds). `safe_request()` disables `requests` automatic redirects (`allow_redirects=False`) and re-validates every redirect `Location` (up to `MAX_REDIRECTS = 3`) before sending the next request.
4. **Standardized Module Schema:** Every module returns these exact 11 keys:
   `module_id`, `module_name`, `status` (`PASS`/`WARN`/`FAIL`/`INFO`/`ERROR`), `severity` (`High`/`Medium`/`Low`/`Info`), `score_deduction` (`0–20`), `owasp_category`, `summary`, `findings`, `remediation`, `heuristic_note`, `evidence` (containing `issue_keys`).

---

### Module 1: TLS / SSL Transport Audit (`01_tls_ssl`)
- **OWASP Category:** `A04:2025 - Cryptographic Failures`
- **What It Tests:**
  - `https://` targets: connects with `ssl.create_default_context()`, checks negotiated TLS version (`TLSv1.2`/`TLSv1.3` required vs deprecated `< TLS 1.2` → `FAIL -20`), certificate trust/verification (`FAIL -20`), expiration (`< 0 days` → `FAIL -20`, `< 30 days` → `WARN -10`), and whether `http://` port 80 redirects to `https://`.
  - `http://` loopback (`localhost` / `127.0.0.1`): if valid `Strict-Transport-Security` header is already present (like `/demo-secure`), reports `WARN (Low, -5)` noting production reverse-proxy HTTPS deployment; otherwise reports `FAIL (High, -20)`.
  - `http://` non-loopback: verifies whether it redirects cleanly to `https://` and audits the HTTPS destination (`WARN -5` if valid HTTPS after HTTP redirect, else `FAIL -20`).
- **Why It Is Important:** Transport encryption protects all credentials, cookies, and form submissions in transit.
- **Losses If Unsecure:** Man-in-the-Middle eavesdropping/tampering on public networks, browser "Not Secure" warnings blocking visitors, lost revenue/trust, and compliance violations (PCI-DSS, GDPR).
- **Data Taken From Target:** URL scheme/host/port, negotiated TLS version (`ssock.version()`), X.509 certificate `notAfter`/`issuer`/`subject`, port-80 redirect status/`Location`, and `Strict-Transport-Security` header.
- **Key Terms:** TLS/SSL, HTTPS, TLS Handshake, Certificate Authority (CA), X.509 `notAfter`, HSTS, 301 Redirect.
- **Issue Keys:** `tls_no_https`, `tls_dev_http`, `tls_cert_expired`, `tls_cert_untrusted`, `tls_deprecated_protocol`, `tls_cert_expiring_soon`, `tls_no_https_redirect`.

### Module 2: HTTP Security Headers (`02_http_headers`)
- **OWASP Category:** `A02:2025 - Security Misconfiguration`
- **What It Tests:** Checks presence and directive quality of 6 headers on the initial response (0 extra requests):
  1. `Content-Security-Policy` (flags `'unsafe-inline'`, `'unsafe-eval'`, wildcard `*`)
  2. `Strict-Transport-Security` (`max-age >= 15552000` / 6 months)
  3. `X-Frame-Options` (`DENY` / `SAMEORIGIN`, or CSP `frame-ancestors`)
  4. `X-Content-Type-Options` (`nosniff`)
  5. `Referrer-Policy` (safe policies such as `strict-origin-when-cross-origin`, `no-referrer`, `same-origin`)
  6. `Permissions-Policy`
  - Scoring: 0 missing & 0 weak → `PASS (0)`; 1–2 missing or weak → `WARN (-10)`; 3+ missing → `FAIL (-20)`.
- **Why It Is Important:** Browsers enforce built-in script, framing, MIME, and privacy restrictions only when instructed by these headers.
- **Losses If Unsecure:** Clickjacking attacks, wider XSS blast radius, MIME-sniffing script execution, URL token leakage via `Referer`, and unauthorized camera/mic/geolocation API access.
- **Data Taken From Target:** Only the string values of those 6 HTTP response headers.
- **Key Terms:** Content-Security-Policy (CSP), Clickjacking, MIME Sniffing (`nosniff`), HSTS `max-age`, Referrer-Policy, Permissions-Policy, Defense-in-Depth.
- **Issue Keys:** `hdr_csp`, `hdr_hsts`, `hdr_xfo`, `hdr_xcto`, `hdr_referrer`, `hdr_permissions`.

### Module 3: Cookie Security Flags (`03_cookie_security`)
- **OWASP Category:** `A02:2025 - Security Misconfiguration`
- **What It Tests:** Extracts every `Set-Cookie` header via `response.raw.headers.getlist('Set-Cookie')` (with a date-comma-safe regex fallback so `Expires=Wed, 21 Oct 2026 07:28:00 GMT` never breaks parsing). Checks `HttpOnly`, `Secure`, and `SameSite` (`Strict` / `Lax` / `None` with `Secure`).
  - Scoring: All valid or no cookies → `PASS (0)`; `SameSite` missing/unsafe only → `WARN (Low, -5)`; missing `HttpOnly` or `Secure` → `FAIL (Medium, -10)`, or `FAIL (High, -20)` if a session-like cookie (`session`, `sessionid`, `session_id`, `sid`, `token`, `auth`, `jwt`) lacks both `HttpOnly` and `Secure`.
- **Why It Is Important:** Session cookies act as temporary account keys.
- **Losses If Unsecure:** Session hijacking via `document.cookie` or plaintext traffic sniffing, account takeover without passwords, CSRF risk, and breach liability.
- **Data Taken From Target:** `Set-Cookie` cookie names and flag attributes (`HttpOnly`, `Secure`, `SameSite`). Raw cookie values are masked to `[REDACTED]` in reports.
- **Key Terms:** `Set-Cookie`, `HttpOnly`, `Secure` Flag, `SameSite` (`Strict`/`Lax`/`None`), Session Cookie, Session Hijacking.
- **Issue Keys:** `cookie_httponly`, `cookie_secure`, `cookie_samesite`.

### Module 4: CORS Policy & HTTP Methods (`04_cors_methods`)
- **OWASP Category:** `A02:2025 - Security Misconfiguration`
- **What It Tests:**
  1. Sends one safe `GET` with `Origin: https://untrusted-audit-check.example` and checks `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.
  2. Sends one safe `OPTIONS` request and checks `Allow` and `Access-Control-Allow-Methods` for risky methods (`PUT`, `DELETE`, `TRACE`, `CONNECT`).
  - Scoring: Arbitrary origin reflected + `credentials: true` (or permissive CORS + risky methods) → `FAIL (High, -20)`; wildcard `*`/reflected origin alone OR risky methods alone → `WARN (Medium, -10)`; clean → `PASS (0)`.
- **Why It Is Important:** Misconfigured CORS bypasses the browser's Same-Origin Policy; risky HTTP methods expand server attack surface.
- **Losses If Unsecure:** Malicious third-party websites reading authenticated user data silently in the background; unauthorized write/delete/diagnostic exposure.
- **Data Taken From Target:** `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Allow`, `Access-Control-Allow-Methods` headers, and `OPTIONS` HTTP status code.
- **Key Terms:** Same-Origin Policy (SOP), CORS, Origin Reflection, `Access-Control-Allow-Credentials`, HTTP `OPTIONS`, `TRACE` / `PUT` / `DELETE`, Least Privilege.
- **Issue Keys:** `cors_reflected_credentials`, `cors_wildcard`, `methods_risky`.

### Module 5: Exposed Paths & Soft-404 Baseline (`05_exposed_paths`)
- **OWASP Category:** `A02:2025 - Security Misconfiguration`
- **What It Tests:**
  1. **Custom-404 Baseline First:** Probes `{probe_base}/webshield-nonexistent-<hex>`, recording `baseline_status`, `baseline_length`, and normalized 300-char snippet. If the server returns `200` on missing routes (Soft-404), subsequent `200` probes matching length (`±max(60, 15%)`) or normalized snippet are filtered as false positives.
  2. **Rate-Limited Probes (`0.12s` delay):**
     - Critical (`High, -20`): `/.env`, `/.git/config`, `/phpinfo.php`, `/server-status`
     - Medium (`Medium, -10`): `/admin`
     - Informational (`Info, 0`): `/robots.txt`, `/.well-known/security.txt` (noted positively when found; emits `missing_security_txt` when absent)
  - Demo routes `/demo-weak` and `/demo-secure` probe under their own path prefix; other URLs probe under `{scheme}://{netloc}{path}`.
- **Why It Is Important:** Exposing project dotfiles or admin panels is a leading cause of instant credential and source-code breaches.
- **Losses If Unsecure:** Leaked database passwords and cloud API keys (`/.env`), source code exposure (`/.git/config`), internal server/runtime leaks (`/phpinfo.php`, `/server-status`), admin panel takeover (`/admin`), ransom/downtime.
- **Data Taken From Target:** HTTP status codes, response byte lengths, and a temporary 300-char comparison snippet. Response bodies and `.env` secret strings are omitted/redacted from exports.
- **Key Terms:** Soft-404 (Custom-404), Baseline Filter, False Positive, Dotfiles (`.env`, `.git/config`), `security.txt` (RFC 9116), Rate Limiting.
- **Issue Keys:** `exposed_env`, `exposed_git`, `exposed_phpinfo`, `exposed_server_status`, `exposed_admin`, `missing_security_txt`.

### Module 6: Server Banner & Version Disclosure (`06_version_disclosure`)
- **OWASP Category:** `A02:2025 - Security Misconfiguration`
- **What It Tests:** Checks `Server`, `X-Powered-By`, `X-AspNet-Version`, and `X-Generator` headers on the initial response (0 extra requests), distinguishing generic headers (`WebShield-Hardened`) from explicit version digits (`Apache/2.4.49`, `PHP/7.4.3`, `Werkzeug/3.x`) or framework banners.
  - Scoring: Both `Server` version and `X-Powered-By` leaked → `WARN (Medium, -10)`; single banner/version disclosed → `WARN (Low, -5)`; none → `PASS (0)`.
- **Why It Is Important:** Exact version strings let automated bots match targets directly to public CVE vulnerability exploits.
- **Losses If Unsecure:** Faster targeted exploitation whenever new server/framework vulnerabilities are published.
- **Data Taken From Target:** Only `Server`, `X-Powered-By`, `X-AspNet-Version`, and `X-Generator` response header values.
- **Key Terms:** Server Banner, Version Fingerprinting, `ServerTokens`, `X-Powered-By`, CVE.
- **Issue Keys:** `banner_server`, `banner_framework`.

### Module 7: Forms, CSRF & Reflection Hygiene (`07_forms_hygiene`)
- **OWASP Category:** `A05:2025 - Injection / CSRF Hygiene`
- **What It Tests:**
  1. **Passive Anti-CSRF Check:** Parses HTML with `BeautifulSoup`, inspecting all `<form method="POST">` elements for hidden inputs matching `csrf`, `xsrf`, `_token`, `authenticity_token`, or `nonce` (never submits POST forms).
  2. **Benign Reflection Check:** Sends **1 safe `GET` request** with harmless non-executable canary `wsProbe7391"'<>` (`ws_check` or first GET text input) and checks if raw unescaped quotes/angle brackets appear verbatim in the response.
  - Always attaches `heuristic_note`: *"Heuristic check only: Passive form inspection and benign canary reflection highlight potential risks but require manual developer confirmation to prove exploitability."*
  - Scoring: Unencoded reflection → `FAIL (High, -20)`; missing POST CSRF token only → `WARN (Medium, -10)`; clean → `PASS (0)`.
- **Why It Is Important:** Unprotected POST forms allow cross-site forged actions; unencoded reflection indicates potential XSS risk.
- **Losses If Unsecure:** Forged account/password/financial actions (CSRF) and Cross-Site Scripting (session theft, fake login overlays, malware injection, reputational damage).
- **Data Taken From Target:** HTML `<form>`/`<input>` structure (`method`, `action`, hidden `type`/`name`) and whether the harmless canary string echoes verbatim in that single `GET` response.
- **Key Terms:** CSRF, Anti-CSRF Token, XSS (Cross-Site Scripting), Contextual HTML Encoding, Canary Probe, Heuristic Check.
- **Issue Keys:** `forms_csrf_missing`, `forms_unencoded_reflection`.

---

## 4. How WebShield Uses OWASP Top 10:2025

1. **Direct Module Mapping:** Every check maps to `A02:2025` (5 modules), `A04:2025` (Module 1), or passive/heuristic `A05:2025` (Module 7).
2. **Compliance-Ready Reports:** Every web card, JSON export, HTML report, and PDF page displays the OWASP category tag.
3. **Standards-Aligned Guidance & Fixes:** `rules/concepts.json` references official OWASP Cheat Sheet Series docs (`cheatsheetseries.owasp.org`, `owasp.org`), and `rules/fixes.json` implements OWASP-recommended configurations.
4. **Defensive Self-Hardening:** WebShield itself mitigates `A01:2025` SSRF (`validator.py`), `A02:2025` Misconfiguration (`DEBUG = False`, `Host` allowlist, origin checks, hardening headers), and `A05:2025` Output Encoding (Jinja autoescape, JS `textContent`, ReportLab `saxutils.escape`).
5. **Scope Honesty (Categories Intentionally Deferred or Unsuitable for Read-Only HTTP Scans):** `A06` (Insecure Design) and `A09` (Logging & Alerting Failures) require internal architecture/log access; active exploitation checks under `A01` (IDOR), `A05` (SQLi/RCE fuzzing), and `A07` (brute-force) are excluded to keep WebShield strictly non-intrusive. Passive checks for `A03`/`A08` (SRI, JS versions) and `A10` (stack trace exposure) remain clean future Phase 3 candidates.

---

## 5. Offline Demo Targets & 4-Stack Remediation Packs

### Built-In Offline Demo Targets (`app.py`)
- **`/demo-weak` (Baseline Score `0/100`, Grade `F`):**
  - Plaintext HTTP with no HSTS (`01`: `FAIL -20`)
  - Missing all 6 security headers (`02`: `FAIL -20`)
  - Insecure `session_id=demo123; Path=/` cookie missing `HttpOnly`, `Secure`, `SameSite` (`03`: `FAIL -20`)
  - `Access-Control-Allow-Origin: *` + `OPTIONS` advertising `PUT, DELETE, TRACE` (`04`: `FAIL -20`)
  - Exposed `/demo-weak/.env`, `/demo-weak/.git/config`, `/demo-weak/admin` + clean 404 on random paths (`05`: `FAIL -20`)
  - Leaked `Server: Apache/2.4.49 (DemoWeak)` and `X-Powered-By: PHP/7.4.3` (`06`: `WARN -10`)
  - Unprotected `<form method="POST">` + unescaped `ws_check` reflection (`07`: `FAIL -20`)
- **`/demo-secure` (Baseline Score `95/100`, Grade `A`):**
  - Localhost HTTP with valid HSTS header (`01`: `WARN -5` — notes production HTTPS reverse-proxy deployment)
  - All 6 strong headers (`02`: `PASS 0`)
  - Hardened `session_id=hardened999; HttpOnly; Secure; SameSite=Strict; Path=/demo-secure` (`03`: `PASS 0`)
  - Restricted `Allow: GET, HEAD, OPTIONS`, no wildcard CORS (`04`: `PASS 0`)
  - Returns 404 on sensitive paths + `200` on `/demo-secure/.well-known/security.txt` (`05`: `PASS 0`)
  - Stripped `X-Powered-By`, generic `Server: WebShield-Hardened` via `WebShieldRequestHandler` (`06`: `PASS 0`)
  - Anti-CSRF hidden token + HTML-escaped query echo (`07`: `PASS 0`)

### Why 4 Fix Stacks Are Provided (`Nginx`, `Apache`, `Express.js`, `Flask`)
WebShield audits any web app regardless of backend technology. Each fix pack offers **4 tabs** so users pick **only the 1 stack their site uses**:
- **Nginx & Apache:** Front-end web servers / reverse proxies (HTTPS, security headers, dotfile blocking, minimal server tokens).
- **Express.js (Node.js) & Flask (Python):** Backend application frameworks (cookie flags, CORS allowlists, CSRF tokens, contextual HTML escaping).

---

## 6. Database Schema, Routes & Configuration

### SQLite Schema (`db.py`)
- **`scans`:** `id`, `target_url`, `score`, `grade`, `summary_counts_json`, `created_at`, plus Phase 2 nullable columns `duration_ms`, `requests_used`, `app_version` (migrated via `PRAGMA user_version = 1`), indexed by `idx_scans_created_at` and `idx_scans_grade`.
- **`findings`:** `id`, `scan_id` (`FOREIGN KEY ... ON DELETE CASCADE`), `module_id`, `module_name`, `status`, `severity`, `score_deduction`, `owasp_category`, `summary`, `findings_json`, `remediation_json`, `heuristic_note`, `evidence_json`, indexed by `idx_findings_scan_id`.

### Key Flask Routes (`app.py`)
| Method & Route | Purpose |
|---|---|
| `GET /` | Audit console homepage (accepts `?target=<url>` prefill, never auto-submits). |
| `POST /scan` | Classic synchronous fallback scan (no-JS compatible) → `302` redirect to `/results/<id>`. |
| `POST /scan/start` | Starts background SSE job (`200` JSON `{ok, job_id, stream_url}`, `400` invalid, `403` cross-origin, `429` concurrency limit with `Retry-After: 5`). |
| `GET /scan/stream/<job_id>` | SSE `text/event-stream` with `retry: 2000`, `15s` heartbeats, `Last-Event-ID` replay, closes on terminal event. |
| `GET /results/<int:scan_id>` | Redesigned Audit Results Dashboard (`build_results_view`). |
| `GET /history` | Searchable, grade-filtered, paginated scan history with stats strip, compare checkboxes, and modal delete confirmation. |
| `GET /history/compare?a=<id>&b=<id>` | Side-by-side Before/After score diff comparing two saved scans across all 7 audit modules. |
| `POST /history/<int:scan_id>/delete` | Same-origin protected cascading delete → `303` redirect to `/history`. |
| `GET /learn` | Full 7-module Learn-the-Concept guide with Calm Spotlight view, progress tracker, live filter, playable 3-step SVG packet scrubbers, Before/After drag wipe sliders, Stripe-style live HTTP header playground, and A–Z glossary. |
| `GET / POST /repo-audit` | Public GitHub repository `.env`, `.gitignore`, private key & masked API-key secret checker (plus built-in offline Weak/Safe repo demos). |
| `GET /about` | Interactive 3D SecOps methodology showcase with multi-plane Hero & Perimeter Nano Banana 3D renders, animated telemetry Bento SVG charts, Dual-Engine packet-trace playback, 7-module click inspector, 10-tile OWASP Top 10:2025 heatmap, and Advantages vs. Honest Limitations. |
| `GET /favicon.ico` | Serves WebShield's vector shield emblem ([favicon.svg](file:///e:/websheild/static/favicon.svg)). |
| `GET /scan/<int:scan_id>/report.json` | Redacted JSON download (includes redacted `evidence`). |
| `GET /scan/<int:scan_id>/report.html` | Standalone print-ready HTML report (`?inline=1` to preview). |
| `GET /scan/<int:scan_id>/report.pdf` | ReportLab A4 PDF download (`?inline=1` to preview). |
| `GET /badge/<int:scan_id>.svg` | Dynamic GitHub README security score & grade SVG badge. |

---

## 7. Automated Verification & Launch Commands

### Test Suite Coverage (`78/78 Automated Tests`)
- [test_repo_audit_and_about.py](file:///e:/websheild/tests/test_repo_audit_and_about.py) — GitHub URL SSRF/allowlist validation, secret detection & mandatory masking, placeholder exclusion, Layer A `.gitignore` & `.env`/key checks, mocked GitHub API error handling, offline Weak/Safe repo demos, and `/about` honesty matrix.
- [test_visual_charts_p3.py](file:///e:/websheild/tests/test_visual_charts_p3.py) — Header layout deduplication, Nano Banana asset existence/size, UI `redact(evidence)` enforcement, normalized 7-axis Radar geometry & Before/After overlay, Effort-vs-Impact 2D Priority Quadrant SVG, Interactive 6-Header Tile Inspector Drawer, Traffic-Light Header/Cookie/Probe/Script matrices, What-If simulator, History Donut/Trend SVGs, inline HTML/ReportLab PDF charts, `/learn` Spotlight stage + 3 interactive labs (Packet Scrubber, Wipe Slider, HTTP Playground), and zero-cost CSP/HTML/banner checks.
- [test_deep_security.py](file:///e:/websheild/tests/test_deep_security.py) — Deep engine checks: SSRF edge vectors/port bounds, transient idempotent single retry, weak TLS ciphers + SAN mismatch detection, cookie/CORS edge cases, HTML catch-all filtering + `A10:2025` stack-trace leaks (`paths_debug_leak`), CVE version advisories, passive SRI / outdated JS / plaintext password form hygiene (`forms_supply_chain_sri`).
- [test_ux_v3.py](file:///e:/websheild/tests/test_ux_v3.py) — Batch 2 UX & security invariants: `/favicon.ico`, zero `Set-Cookie`, Bento grid & theme toggle, SVG radial score gauge, `Non-Technical View` toggle, collapsible triangle accordion cards, `previous_scan` delta badge, `/history/compare` diff & error handling, `/learn` filter + 7 distinct inline SVG flow diagrams, and static `|safe` / `innerHTML` / inline-handler checks.
- [test_validator.py](file:///e:/websheild/tests/test_validator.py) — URL validation, SSRF IP blocking, DNS rebinding mock, redirect-to-SSRF blocking, `RequestBudget` cap.
- [test_scoring.py](file:///e:/websheild/tests/test_scoring.py) — Score clamping (`0–100`), all `A`/`B`/`C`/`D`/`F` grade boundaries, summary counts.
- [test_scanners.py](file:///e:/websheild/tests/test_scanners.py) — Standardized schema across all 7 modules, multi-`Set-Cookie` date-comma handling, Soft-404 baseline filter, Module 7 heuristic note.
- [test_e2e_demos.py](file:///e:/websheild/tests/test_e2e_demos.py) — Phase 1 Flask test client gates + live threaded `/demo-weak` & `/demo-secure` scans.
- [test_phase1_regression.py](file:///e:/websheild/tests/test_phase1_regression.py) — Locks `/demo-weak` & `/demo-secure` scores, headers, and cookies against [baseline_scores.json](file:///e:/websheild/tests/fixtures/baseline_scores.json).
- [test_jobs_sse.py](file:///e:/websheild/tests/test_jobs_sse.py) — `JobManager` TTL/cap/429, SSE framing, `Last-Event-ID` replay, heartbeats, worker & module error isolation.
- [test_knowledge_files.py](file:///e:/websheild/tests/test_knowledge_files.py) — `concepts.json` schema/word-count/allowlisted HTTPS URLs, `fixes.json` schema/line-limit/truth test against Module 2.
- [test_reports.py](file:///e:/websheild/tests/test_reports.py) — `redact()` rules, filename sanitization, JSON keys, HTML escaping & zero-script check, PDF `%PDF-` + `pypdf` readback.
- [test_history.py](file:///e:/websheild/tests/test_history.py) — Pagination, literal `%`/`_` LIKE escaping, stats, cascade delete, `msg` whitelist, migration of [phase1.db](file:///e:/websheild/tests/fixtures/phase1.db).
- [test_security_p2.py](file:///e:/websheild/tests/test_security_p2.py) — `Host` allowlist, same-origin POST guard, non-demo headers, zero `Set-Cookie`, `DEBUG` default `False`, styled `500` handler.
- [test_e2e_phase2.py](file:///e:/websheild/tests/test_e2e_phase2.py) — Live SSE, reports, history, failure paths, and no-JS `POST /scan` fallback.
- [test_vercel_compat.py](file:///e:/websheild/tests/test_vercel_compat.py) — `vercel.json` zero-config Flask setup (`app.py`), static asset serving, `IS_VERCEL` `/tmp` DB & `ALLOW_LOCALHOST` defaults, `.vercel.app` host guard, `ProxyFix`, and single-request `/scan/stream` NDJSON.
- [test_ux_ai_learn.py](file:///e:/websheild/tests/test_ux_ai_learn.py) — Beginner-friendly `/learn` (`Simple Overview` vs `Full Technical Guide`), `Unsafe vs. Safe` examples, `[Copy AI Fix Prompt]` (master + per-module), stack file-placement guides, `re-scan` prefill, report impact notes, and Vercel `localhost` guidance.

### Run Tests & Launch WebShield (Windows PowerShell)
```powershell
cd e:\websheild
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1

# Run full automated test suite (73 tests)
.\.venv\Scripts\python.exe -m pytest -v

# Start WebShield (debug OFF by default; open http://127.0.0.1:5000)
.\.venv\Scripts\python.exe app.py
```

### Known Limitations
- **In-memory SSE Jobs:** Live `JobManager` entries exist only in memory and clear on server restart (completed scan records remain saved in `webshield.db` under `/history`).
- **Separate DNS Resolution:** `validate_target_url()` resolves DNS prior to `requests.request()` opening the socket (a preserved Phase 1 design choice).
- **Empty-DB History Demo Buttons:** On `/history` empty state, the demo buttons submit synchronously to `POST /scan` rather than opening the SSE console on `/`.
