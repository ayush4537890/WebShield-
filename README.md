# WebShield v2.0 — Phase 2 (Live Audit Console, Learning, Fix Packs, History & Reports)

WebShield is a lightweight, zero-cost, browser-based non-intrusive web application security and exposure auditing platform built with Python, Flask, SQLite, ReportLab, and vanilla HTML5/CSS3/JS.

## Features (Phase 1 + Phase 2)

- **Safety & SSRF Guard (`scanner/validator.py`)**: Enforces `http`/`https` schemes, blocks credentials in URLs, checks DNS resolutions against link-local/cloud metadata (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), multicast (`224.0.0.0/4`), and IPv6 link-local (`fe80::/10`) ranges, caps per-scan requests (`MAX_REQUESTS_PER_SCAN = 20`), and re-validates every redirect hop.
- **Self-Hardening (`app.py`)**: Local Host allowlist (`127.0.0.1`, `localhost`), same-origin POST validation, non-demo defensive headers, and `DEBUG = False` by default (while keeping `/demo-weak` and `/demo-secure` strictly isolated).
- **Live Scan Streaming (SSE)**: Background job registry (`scanner/jobs.py`), `/scan/start`, `/scan/stream/<job_id>` with 15s heartbeats and `Last-Event-ID` replay, 7-segment progress console, live log stream, and automatic synchronous fallback (`POST /scan`) when JavaScript is disabled.
- **7 Non-Intrusive Audit Modules (OWASP Top 10:2025 aligned)**:
  1. `01_tls_ssl`: TLS/SSL protocol version, certificate expiry/trust, HTTP-to-HTTPS redirect check, and localhost HSTS awareness.
  2. `02_http_headers`: Evaluates `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
  3. `03_cookie_security`: Multi-`Set-Cookie` extraction (`getlist`) and `HttpOnly`, `Secure`, `SameSite` auditing.
  4. `04_cors_methods`: Origin reflection + credentials check and safe `OPTIONS` risky method check.
  5. `05_exposed_paths`: Custom-404 (Soft-404) baseline filter followed by rate-limited checks (`/.env`, `/.git/config`, `/phpinfo.php`, `/server-status`, `/admin`, `/robots.txt`, `/.well-known/security.txt`).
  6. `06_version_disclosure`: Detects explicit server version banners and `X-Powered-By` / framework leaks.
  7. `07_forms_hygiene`: Passive HTML POST anti-CSRF token check and single benign GET canary reflection check with heuristic disclaimer.
- **Learn the Concept & 4-Stack Copy-Paste Fixes**: Inline `<details>` concept explainers on every audit card, `/learn` concept & A–Z glossary guide (`rules/concepts.json`), and accessible 4-stack fix tabs (`Nginx`, `Apache`, `Express.js`, `Flask` in `rules/fixes.json`).
- **History & Reports**: Searchable, grade-filtered, paginated `/history` page with statistics and delete cascade; per-scan redacted JSON, standalone printable HTML, and A4 PDF report exports (`/scan/<id>/report.{json,html,pdf}`).
- **Built-In Offline Demo Targets**: `/demo-weak` (Grade **F**, score `< 40`) and `/demo-secure` (Grade **A**, score `90–100`).

## Quick Start: Scan Your Own `localhost` App Locally

Because cloud servers cannot reach `localhost` on your personal PC, clone and run WebShield locally when testing local projects (`http://localhost:3000`, `http://127.0.0.1:8000`, etc.):

```bash
git clone https://github.com/ayush4537890/WebShield-.git
cd WebShield-
python -m venv .venv
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser (`ALLOW_LOCALHOST` is enabled automatically when running locally).

## Windows PowerShell Setup & Launch

1. Open PowerShell in `e:\websheild`:
   ```powershell
   python --version
   python -m venv .venv
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\.venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```
2. Run the full automated test suite:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
3. Launch WebShield (debug mode is OFF by default):
   ```powershell
   .\.venv\Scripts\python.exe app.py
   ```
   Optional local debugging only:
   ```powershell
   $env:WEBSHIELD_DEBUG='1'
   .\.venv\Scripts\python.exe app.py
   ```
4. Open `http://127.0.0.1:5000` in your browser.

## Using SSE Streaming, History & Reports

- **Live Streaming Scan**: Enter a target URL, check the authorization box (or click `test /demo-weak [F]` / `test /demo-secure [A]`), and watch the 7 audit modules stream live before redirecting to `/results/<scan_id>`.
- **Report Downloads**: On any results page or `/history`, download redacted JSON (`/scan/<id>/report.json`), standalone printable HTML (`/scan/<id>/report.html`, add `?inline=1` to preview in browser), or A4 PDF (`/scan/<id>/report.pdf`, add `?inline=1` to preview).

## Deploying to Vercel

WebShield uses Vercel zero-config Flask detection via [app.py](app.py) and [vercel.json](vercel.json):

1. Push this repository to GitHub.
2. In the Vercel Dashboard, click **Add New... -> Project**, import your repository, and click **Deploy**.
3. When `VERCEL=1` is active:
   - `.vercel.app` hostnames (plus `VERCEL_URL` / `WEBSHIELD_ALLOWED_HOSTS`) and `ProxyFix` HTTPS headers are enabled automatically.
   - `ALLOW_LOCALHOST` defaults to `False` for public SSRF safety (override via `WEBSHIELD_ALLOW_LOCALHOST`).
   - `DATABASE_PATH` defaults to `/tmp/webshield.db` (**ephemeral** across cold starts; use an external database or a persistent host like Render/Railway for long-term scan history).
   - Scans automatically submit synchronously (`POST /scan`) instead of background-thread SSE so scans finish inside a single serverless invocation.

## Troubleshooting

- **Port 5000 already in use**: Stop any stray Python process holding port `5000` (`Get-NetTCPConnection -LocalPort 5000`) and restart `python app.py`.
- **In-memory SSE jobs disappear after restart**: Live job state is stored in memory; completed scans are always saved in `webshield.db` and remain accessible under `/history`.
- **PowerShell activation blocked**: Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` or call `.\.venv\Scripts\python.exe` directly.
