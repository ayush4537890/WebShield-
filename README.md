# WebShield v1.0 — Phase 1 (Core Engine + Dark Terminal UI)

WebShield is a lightweight, zero-cost, browser-based non-intrusive web application security and exposure auditing platform built with Python, Flask, SQLite, and vanilla HTML5/CSS3/JS.

## Phase 1 Features

- **Safety & SSRF Guard (`scanner/validator.py`)**: Enforces `http`/`https` schemes, blocks credentials in URLs, checks DNS resolutions against link-local/cloud metadata (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), multicast (`224.0.0.0/4`), and IPv6 link-local (`fe80::/10`) ranges, caps per-scan requests (`MAX_REQUESTS_PER_SCAN = 20`), and re-validates every redirect hop.
- **Mandatory Authorization Gate**: Requires explicit confirmation before dispatching any outbound scan.
- **7 Non-Intrusive Audit Modules (OWASP Top 10:2025 aligned)**:
  1. `01_tls_ssl`: TLS/SSL protocol version, certificate expiry/trust, HTTP-to-HTTPS redirect check, and localhost HSTS awareness.
  2. `02_http_headers`: Evaluates `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
  3. `03_cookie_security`: Multi-`Set-Cookie` extraction (`getlist`) and `HttpOnly`, `Secure`, `SameSite` auditing.
  4. `04_cors_methods`: Origin reflection + credentials check and safe `OPTIONS` risky method check (`PUT`, `DELETE`, `TRACE`, `CONNECT`).
  5. `05_exposed_paths`: Custom-404 (Soft-404) baseline false-positive filter followed by rate-limited checks (`/.env`, `/.git/config`, `/phpinfo.php`, `/server-status`, `/admin`, `/robots.txt`, `/.well-known/security.txt`).
  6. `06_version_disclosure`: Detects explicit server version banners and `X-Powered-By` / framework leaks.
  7. `07_forms_hygiene`: Passive HTML POST anti-CSRF token check and single benign GET canary reflection encoding check with heuristic disclaimer.
- **Scoring & SQLite Persistence (`scanner/scoring.py`, `db.py`)**: 0–100 clamped score, A–F grade bands, and SQLite `scans` + `findings` tables.
- **Built-In Offline Demo Targets (`app.py`)**:
  - `/demo-weak` (Grade **F**, score `< 40`)
  - `/demo-secure` (Grade **A**, score `90–100`)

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
2. Run the automated test suite:
   ```powershell
   pytest -v
   ```
3. Launch WebShield:
   ```powershell
   python app.py
   ```
4. Open `http://127.0.0.1:5000` in your browser and test `/demo-weak` or `/demo-secure` with 1-click buttons.
