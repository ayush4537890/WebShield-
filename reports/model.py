"""Normalized report model builder, redaction filter, filename sanitizer, and results view merger."""

from __future__ import annotations

import logging
import math
import re
import urllib.parse
from typing import Any

import config
import db
from scanner import load_concepts, load_fixes
from scanner.issue_keys import normalize_issue_keys

logger = logging.getLogger(__name__)

SENSITIVE_KEY_TOKENS = ('cookie', 'authorization', 'token', 'secret', 'password', 'api_key')
BODY_KEY_TOKENS = ('body', 'response_text', 'raw_html')
SECRET_KV_RE = re.compile(
    r'(?i)([A-Za-z0-9_]*(?:password|passwd|secret|token|api_key))(\s*[:=]\s*)'
    r'(?:"[^"]*"|\'[^\']*\'|[^\s;,&\r\n]+)'
)

STACK_USAGE_GUIDE = {
    'nginx': {
        'role': 'Web Server / Reverse Proxy',
        'file': 'nginx.conf or /etc/nginx/sites-available/<your-site>',
        'where': 'Open nginx.conf (or sites-available/<site>), paste inside server { ... }, then run nginx -t and reload Nginx.',
    },
    'apache': {
        'role': 'Web Server / Reverse Proxy',
        'file': '.htaccess or <VirtualHost> config',
        'where': 'Open your site .htaccess (or <VirtualHost> block), paste inside, then run apachectl configtest and reload Apache.',
    },
    'express': {
        'role': 'Node.js Backend App',
        'file': 'app.js or server.js (main Express entrypoint)',
        'where': 'Open app.js / server.js, paste near the top before your route definitions, then restart Node.',
    },
    'flask': {
        'role': 'Python Backend App',
        'file': 'app.py (or Flask create_app() factory)',
        'where': 'Open app.py (where app = Flask(...) is defined), paste before routes, then restart Python/Flask.',
    },
}

REPORT_DISCLAIMER = (
    'Authorized-use and heuristic check disclaimer: WebShield performs strictly read-only, '
    'non-intrusive HTTP/TLS checks only against targets authorized by the operator. '
    'Heuristic checks (including Module 07 passive form inspection and benign canary reflection) '
    'highlight potential exposure indicators and require manual developer verification.'
)

MODULE_WEIGHTS = {
    '01_tls_ssl': 20,
    '02_http_headers': 20,
    '03_cookie_security': 20,
    '04_cors_methods': 20,
    '05_exposed_paths': 20,
    '06_version_disclosure': 10,
    '07_forms_hygiene': 20,
}

RADAR_SHORT_LABELS = {
    '01_tls_ssl': 'TLS/SSL',
    '02_http_headers': 'Headers',
    '03_cookie_security': 'Cookies',
    '04_cors_methods': 'CORS',
    '05_exposed_paths': 'Paths',
    '06_version_disclosure': 'Banners',
    '07_forms_hygiene': 'Forms/SRI',
}

HEADER_DISPLAY_ORDER = (
    ('Content-Security-Policy', 'CSP'),
    ('Strict-Transport-Security', 'HSTS'),
    ('X-Frame-Options', 'X-Frame'),
    ('X-Content-Type-Options', 'Nosniff'),
    ('Referrer-Policy', 'Referrer'),
    ('Permissions-Policy', 'Permissions'),
)

HEADER_INSPECTOR_DESCRIPTIONS = {
    'Content-Security-Policy': 'Blocks unapproved JavaScript and XSS payloads from running inside visitor browsers.',
    'Strict-Transport-Security': 'Forces HTTPS on every future visit so Wi-Fi attackers cannot intercept plain HTTP.',
    'X-Frame-Options': 'Stops attacker sites from hiding your login or payment page inside an invisible iframe.',
    'X-Content-Type-Options': 'Forces strict MIME types (nosniff) so uploaded files cannot spoof executable scripts.',
    'Referrer-Policy': 'Strips query paths and internal URLs when visitors click links to outside websites.',
    'Permissions-Policy': 'Locks down hardware APIs (camera, microphone, geolocation) against third-party scripts.',
}

EFFORT_BY_MODULE = {
    '02_http_headers': 0.16,
    '06_version_disclosure': 0.22,
    '04_cors_methods': 0.30,
    '01_tls_ssl': 0.38,
    '05_exposed_paths': 0.44,
    '03_cookie_security': 0.68,
    '07_forms_hygiene': 0.84,
}


def compute_priority_quadrant(ordered_cards: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Plot failing/warning modules onto a deterministic Effort (X) vs Impact (Y) SVG scatter chart."""
    candidates = [c for c in ordered_cards if int(c.get('score_deduction', 0)) > 0]
    if not candidates:
        return []

    nodes: list[dict[str, Any]] = []
    seen_y: dict[int, int] = {}
    for card in candidates:
        mod_id = str(card['module_id'])
        ded = int(card.get('score_deduction', 0))
        eff = EFFORT_BY_MODULE.get(mod_id, 0.5)
        x = 58.0 + (eff * 228.0)
        if ded >= 20:
            base_y = 38
        elif ded >= 10:
            base_y = 78
        else:
            base_y = 114
        slot = seen_y.get(base_y, 0)
        seen_y[base_y] = slot + 1
        y_offset = ((slot % 3) - 1) * 11 if slot > 0 else 0
        nodes.append(
            {
                'module_id': mod_id,
                'short_label': mod_id[:2] + ' ' + RADAR_SHORT_LABELS.get(mod_id, mod_id),
                'module_name': card.get('module_name', mod_id),
                'deduction': ded,
                'severity': card.get('severity', 'Medium'),
                'status': str(card.get('status', 'WARN')).upper(),
                'x': round(x, 1),
                'y': round(base_y + y_offset, 1),
            }
        )
    return nodes


def get_learn_labs() -> dict[str, dict[str, Any]]:
    """Return structured interactive Scrubber, Wipe Slider, and HTTP Playground scenarios for /learn."""
    return {
        '01_tls_ssl': {
            'steps': [
                {'num': 1, 'label': '1. Browser Request', 'caption': 'Step 1: Visitor opens mysite.com login page over public airport Wi-Fi.'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): Traffic starts on http:// plaintext -> sniffer captures email + password.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): Port 80 forces 301 to HTTPS TLS 1.3 + HSTS -> sniffer sees ciphertext only.'},
            ],
            'wipe': {
                'bad_badge': 'HTTP UNENCRYPTED · -20 PTS',
                'bad_line': 'GET http://app.site/login  [No TLS · Readable]',
                'bad_outcome': 'Credentials readable in transit; Chrome flags "Not Secure".',
                'safe_badge': 'HTTPS TLS 1.3 + HSTS · 0 PTS',
                'safe_line': '301 -> https://app.site/login  [AES-256-GCM]',
                'safe_outcome': 'Locked padlock, SAN verified, downgrades blocked.',
            },
            'playground': {
                'response_head': 'HTTP/1.1 200 OK (TLS Check)',
                'checks': [
                    {'id': 'tls_redir', 'label': 'Force HTTP -> HTTPS 301 Redirect', 'line': 'Location: https://example.com/', 'pts': 8},
                    {'id': 'tls_ver', 'label': 'Enforce TLS 1.2 / 1.3 + Strong Cipher', 'line': 'TLS-Negotiated: TLSv1.3 (TLS_AES_256_GCM_SHA384)', 'pts': 7},
                    {'id': 'tls_hsts', 'label': 'Send Strict-Transport-Security', 'line': 'Strict-Transport-Security: max-age=31536000; includeSubDomains', 'pts': 5},
                ],
            },
        },
        '02_http_headers': {
            'steps': [
                {'num': 1, 'label': '1. Page Load', 'caption': 'Step 1: User browser fetches HTML page containing user-supplied search/comment text.'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): Injected <script> executes freely; evil iframe steals button clicks.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): Browser enforces CSP + X-Frame-Options -> rogue script & frame blocked.'},
            ],
            'wipe': {
                'bad_badge': 'NO GUARDRAILS · -20 PTS',
                'bad_line': 'Content-Security-Policy: <missing> · X-Frame-Options: <missing>',
                'bad_outcome': 'Third-party scripts & hidden iframes run unrestricted.',
                'safe_badge': '6 HEADERS ACTIVE · 0 PTS',
                'safe_line': "Content-Security-Policy: default-src 'self' · XFO: DENY",
                'safe_outcome': 'Browser blocks inline XSS, clickjacking, and MIME sniffing.',
            },
            'playground': {
                'response_head': 'HTTP/1.1 200 OK (Browser Headers)',
                'checks': [
                    {'id': 'hdr_csp', 'label': 'Add Content-Security-Policy', 'line': "Content-Security-Policy: default-src 'self'", 'pts': 8},
                    {'id': 'hdr_xfo', 'label': 'Add X-Frame-Options: DENY', 'line': 'X-Frame-Options: DENY', 'pts': 6},
                    {'id': 'hdr_xcto', 'label': 'Add nosniff + Referrer-Policy', 'line': 'X-Content-Type-Options: nosniff; Referrer-Policy: strict-origin-when-cross-origin', 'pts': 6},
                ],
            },
        },
        '03_cookie_security': {
            'steps': [
                {'num': 1, 'label': '1. Login Success', 'caption': 'Step 1: User signs in cleanly and server responds with Set-Cookie: session_id=...'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): A script reads document.cookie OR sends session across forged site requests.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): HttpOnly hides cookie from JS; Secure + SameSite=Strict stops theft.'},
            ],
            'wipe': {
                'bad_badge': 'BARE SESSION COOKIE · -20 PTS',
                'bad_line': 'Set-Cookie: session_id=[REDACTED]; Path=/',
                'bad_outcome': 'document.cookie readable; sent over HTTP and cross-site POSTs.',
                'safe_badge': 'LOCKED FLAGS · 0 PTS',
                'safe_line': 'Set-Cookie: session_id=[REDACTED]; HttpOnly; Secure; SameSite=Strict',
                'safe_outcome': 'Hidden from JavaScript, HTTPS-only, protected against CSRF.',
            },
            'playground': {
                'response_head': 'HTTP/1.1 200 OK (Set-Cookie Flags)',
                'checks': [
                    {'id': 'ck_http', 'label': 'Enable HttpOnly Flag', 'line': 'Set-Cookie: session_id=[REDACTED]; HttpOnly', 'pts': 8},
                    {'id': 'ck_sec', 'label': 'Enable Secure Flag (HTTPS)', 'line': 'Set-Cookie: ...; Secure', 'pts': 7},
                    {'id': 'ck_ss', 'label': 'Set SameSite=Lax / Strict', 'line': 'Set-Cookie: ...; SameSite=Strict; Path=/', 'pts': 5},
                ],
            },
        },
        '04_cors_methods': {
            'steps': [
                {'num': 1, 'label': '1. Cross-Site Fetch', 'caption': 'Step 1: Visitor opens a third-party tab while still logged into your dashboard.'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): Server echoes Access-Control-Allow-Origin + Credentials: true -> data stolen.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): Only trusted origin allowed; OPTIONS locks out PUT / DELETE / TRACE.'},
            ],
            'wipe': {
                'bad_badge': 'WILDCARD CORS + RISKY METHODS · -20 PTS',
                'bad_line': 'Access-Control-Allow-Origin: * · Allow: GET, POST, PUT, DELETE, TRACE',
                'bad_outcome': 'Any external website can read API responses or probe TRACE/PUT.',
                'safe_badge': 'EXACT ALLOWLIST · 0 PTS',
                'safe_line': 'Access-Control-Allow-Origin: https://app.yoursite.com · Allow: GET, POST',
                'safe_outcome': 'Cross-origin spies rejected cleanly by browser CORS engine.',
            },
            'playground': {
                'response_head': 'HTTP/1.1 204 No Content (CORS & OPTIONS)',
                'checks': [
                    {'id': 'cors_strict', 'label': 'Remove Wildcard * & Untrusted Origin Reflection', 'line': 'Access-Control-Allow-Origin: https://app.yoursite.com', 'pts': 12},
                    {'id': 'cors_opts', 'label': 'Disable PUT / DELETE / TRACE on Public Endpoints', 'line': 'Allow: GET, HEAD, POST, OPTIONS', 'pts': 8},
                ],
            },
        },
        '05_exposed_paths': {
            'steps': [
                {'num': 1, 'label': '1. Automated Probe', 'caption': 'Step 1: Automated scanner probes /.env, /.git/config, and error pages.'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): Web server returns 200 OK exposing DB_PASSWORD=[REDACTED] or traceback.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): Dotfiles return 403/404; DEBUG=False hides tracebacks; security.txt live.'},
            ],
            'wipe': {
                'bad_badge': 'EXPOSED SECRET PATHS · -20 PTS',
                'bad_line': 'GET /.env -> 200 OK (DB_PASSWORD=[REDACTED]) · Traceback leaked',
                'bad_outcome': 'Database credentials, source git tree, or Python stack leaked publicly.',
                'safe_badge': 'LOCKED & CLEAN 404 · 0 PTS',
                'safe_line': 'GET /.env -> 404 Not Found · GET /.well-known/security.txt -> 200 OK',
                'safe_outcome': 'Zero leaked files, Soft-404 safe, and debug tracebacks disabled.',
            },
            'playground': {
                'response_head': 'HTTP/1.1 Probe Matrix (Path Hygiene)',
                'checks': [
                    {'id': 'p_dot', 'label': 'Block /.env and /.git/* at Web Server', 'line': 'GET /.env -> 403 Forbidden · GET /.git/config -> 403 Forbidden', 'pts': 10},
                    {'id': 'p_dbg', 'label': 'Set DEBUG=False in Production', 'line': 'GET /missing -> 404 Not Found (Generic clean error page)', 'pts': 10},
                ],
            },
        },
        '06_version_disclosure': {
            'steps': [
                {'num': 1, 'label': '1. Recon Header Grab', 'caption': 'Step 1: Bot reads HTTP headers and HTML <meta name="generator"> tags.'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): "Server: Apache/2.4.49" + "X-Powered-By: PHP/7.4.3" matches known CVEs.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): server_tokens off + unset X-Powered-By leaves zero version blueprint.'},
            ],
            'wipe': {
                'bad_badge': 'EXACT VERSION FINGERPRINT · -10 PTS',
                'bad_line': 'Server: Apache/2.4.49 (Unix) · X-Powered-By: PHP/7.4.3',
                'bad_outcome': 'Bots immediately match CVE-2021-41773 and PHP EOL exploit scripts.',
                'safe_badge': 'MINIMAL HEADERS · 0 PTS',
                'safe_line': 'Server: WebShield-Hardened · X-Powered-By: <omitted>',
                'safe_outcome': 'Software versions stripped from headers and HTML meta tags.',
            },
            'playground': {
                'response_head': 'HTTP/1.1 200 OK (Banner Hygiene)',
                'checks': [
                    {'id': 'b_srv', 'label': 'Strip Server Version Numbers (server_tokens off)', 'line': 'Server: nginx (version suppressed)', 'pts': 5},
                    {'id': 'b_xpb', 'label': 'Unset X-Powered-By & Meta Generator', 'line': 'X-Powered-By: <stripped cleanly>', 'pts': 5},
                ],
            },
        },
        '07_forms_hygiene': {
            'steps': [
                {'num': 1, 'label': '1. Form & CDN Load', 'caption': 'Step 1: Page loads POST form alongside third-party CDN <script> assets.'},
                {'num': 2, 'label': '2. Without Shield', 'caption': 'Step 2 (Attack): Missing CSRF token + tampered CDN JS (no SRI) + unescaped echo.'},
                {'num': 3, 'label': '3. Shield Active', 'caption': 'Step 3 (Protected): Hidden CSRF token + integrity="sha384-..." + auto-escaped HTML.'},
            ],
            'wipe': {
                'bad_badge': 'CSRF / NO SRI / RAW ECHO · -20 PTS',
                'bad_line': '<form method="POST"> + <script src="https://cdn..."> (no integrity=)',
                'bad_outcome': 'Forged POST requests succeed and compromised CDN scripts run unchecked.',
                'safe_badge': 'CSRF + SRI + ESCAPED · 0 PTS',
                'safe_line': '<input type="hidden" name="csrf_token"> + integrity="sha384-..."',
                'safe_outcome': 'Forged actions rejected, tampered CDN blocked, XSS chars escaped.',
            },
            'playground': {
                'response_head': 'HTML Output & Supply-Chain Policy',
                'checks': [
                    {'id': 'f_csrf', 'label': 'Embed Hidden anti-CSRF Token in POST Forms', 'line': '<input type="hidden" name="csrf_token" value="[REDACTED]">', 'pts': 7},
                    {'id': 'f_sri', 'label': 'Add SRI integrity="sha384-..." on CDN Scripts', 'line': '<script src="https://cdn..." integrity="sha384-..." crossorigin="anonymous">', 'pts': 6},
                    {'id': 'f_esc', 'label': 'Contextually Escape Dynamic HTML (< -> &lt;)', 'line': 'Rendered: Search query: &lt;script&gt; (harmless text)', 'pts': 7},
                ],
            },
        },
    }


def _safe_shell_url(target_url: str) -> str:
    """Return a clean scheme://host:port/path string safe for copyable shell verification tips."""
    parsed = urllib.parse.urlsplit(target_url or '')
    scheme = parsed.scheme.lower() if parsed.scheme.lower() in ('http', 'https') else 'https'
    host = re.sub(r'[^A-Za-z0-9._:-]', '', parsed.netloc or '') or 'example.com'
    path = re.sub(r'[^A-Za-z0-9/_.-]', '', parsed.path or '/') or '/'
    return f'{scheme}://{host}{path}'


def _safe_shell_host_port(target_url: str) -> tuple[str, int]:
    """Return sanitized (hostname, port) safe for copyable openssl CLI commands."""
    parsed = urllib.parse.urlsplit(target_url or '')
    host = re.sub(r'[^A-Za-z0-9.-]', '', parsed.hostname or '') or 'example.com'
    port = parsed.port or 443
    return host, int(port)


def _build_verify_cmd(issue_key: str, target_url: str) -> str:
    """Return a copyable curl or openssl one-liner to verify an applied security fix."""
    safe_url = _safe_shell_url(target_url)
    host, port = _safe_shell_host_port(target_url)
    parsed = urllib.parse.urlsplit(safe_url)
    base_origin = f'{parsed.scheme}://{parsed.netloc}'

    cmd_map = {
        'tls_no_https': f'curl -sI http://{host}/ | findstr /I "Location Strict-Transport"',
        'tls_no_https_redirect': f'curl -sI http://{host}/ | findstr /I "HTTP/ Location"',
        'tls_dev_http': f'openssl s_client -connect {host}:{port} -servername {host} < NUL',
        'tls_deprecated_protocol': f'openssl s_client -connect {host}:{port} -tls1_3 -servername {host} < NUL',
        'tls_cert_expired': f'openssl s_client -connect {host}:{port} -servername {host} < NUL',
        'tls_cert_untrusted': f'openssl s_client -connect {host}:{port} -servername {host} < NUL',
        'tls_cert_expiring_soon': f'openssl s_client -connect {host}:{port} -servername {host} < NUL',
        'hdr_csp': f'curl -sI {safe_url} | findstr /I "Content-Security-Policy"',
        'hdr_hsts': f'curl -sI {safe_url} | findstr /I "Strict-Transport-Security"',
        'hdr_xfo': f'curl -sI {safe_url} | findstr /I "X-Frame-Options"',
        'hdr_xcto': f'curl -sI {safe_url} | findstr /I "X-Content-Type-Options"',
        'hdr_referrer': f'curl -sI {safe_url} | findstr /I "Referrer-Policy"',
        'hdr_permissions': f'curl -sI {safe_url} | findstr /I "Permissions-Policy"',
        'cookie_httponly': f'curl -sI {safe_url} | findstr /I "Set-Cookie"',
        'cookie_secure': f'curl -sI {safe_url} | findstr /I "Set-Cookie"',
        'cookie_samesite': f'curl -sI {safe_url} | findstr /I "Set-Cookie"',
        'cors_wildcard': f'curl -sI -H "Origin: https://untrusted.example" {safe_url} | findstr /I "Access-Control"',
        'cors_reflected_credentials': f'curl -sI -H "Origin: https://untrusted.example" {safe_url} | findstr /I "Access-Control"',
        'methods_risky': f'curl -sI -X OPTIONS {safe_url} | findstr /I "Allow Access-Control-Allow-Methods"',
        'exposed_env': f'curl -s -o NUL -w "%{{http_code}}" {base_origin}/.env',
        'exposed_git': f'curl -s -o NUL -w "%{{http_code}}" {base_origin}/.git/config',
        'exposed_phpinfo': f'curl -s -o NUL -w "%{{http_code}}" {base_origin}/phpinfo.php',
        'exposed_server_status': f'curl -s -o NUL -w "%{{http_code}}" {base_origin}/server-status',
        'exposed_admin': f'curl -s -o NUL -w "%{{http_code}}" {base_origin}/admin',
        'paths_debug_leak': f'curl -sI {base_origin}/webshield-nonexistent-check',
        'missing_security_txt': f'curl -sI {base_origin}/.well-known/security.txt',
        'banner_server': f'curl -sI {safe_url} | findstr /I "Server"',
        'banner_framework': f'curl -sI {safe_url} | findstr /I "X-Powered-By X-AspNet"',
        'forms_csrf_missing': f'curl -s {safe_url} | findstr /I "csrf _token"',
        'forms_unencoded_reflection': f'curl -s "{base_origin}/?ws_check=wsProbe" | findstr /I "wsProbe"',
        'forms_supply_chain_sri': f'curl -s {safe_url} | findstr /I "integrity="',
    }
    return cmd_map.get(issue_key, f'curl -sI {safe_url}')


def compute_radar_geometry(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute normalized 7-axis SVG Radar geometry (center 160,160; radius 96)."""
    cx, cy = 160.0, 160.0
    max_r = 96.0
    min_r = 16.0
    by_mod = {str(r.get('module_id')): r for r in results}
    ordered_ids = sorted(MODULE_WEIGHTS.keys())
    n = len(ordered_ids)

    rings: list[str] = []
    for scale in (0.25, 0.50, 0.75, 1.0):
        pts = []
        r_ring = max_r * scale
        for idx in range(n):
            angle = -math.pi / 2.0 + (2.0 * math.pi * idx / n)
            pts.append(f'{cx + r_ring * math.cos(angle):.1f},{cy + r_ring * math.sin(angle):.1f}')
        rings.append(' '.join(pts))

    axes: list[dict[str, Any]] = []
    poly_pts: list[str] = []
    notes: list[str] = []

    for idx, mod_id in enumerate(ordered_ids):
        mod = by_mod.get(mod_id) or {}
        ded = max(0, int(mod.get('score_deduction', 0)))
        max_ded = MODULE_WEIGHTS.get(mod_id, 20)
        pct = round(max(0.0, 1.0 - (ded / max(1, max_ded))) * 100.0)
        status = str(mod.get('status', 'INFO')).upper()
        ev = mod.get('evidence') or {}

        note = ''
        if mod_id == '03_cookie_security' and ev.get('cookie_count') == 0 and status == 'PASS':
            note = '0 cookies on landing page'
            notes.append('Cookies axis shows 100% because no Set-Cookie headers were emitted on the landing page.')

        angle = -math.pi / 2.0 + (2.0 * math.pi * idx / n)
        cos_a = math.cos(angle)
        sin_a = math.sin(angle)

        r_val = min_r + ((max_r - min_r) * (pct / 100.0))
        vx = cx + r_val * cos_a
        vy = cy + r_val * sin_a
        poly_pts.append(f'{vx:.1f},{vy:.1f}')

        x2 = cx + max_r * cos_a
        y2 = cy + max_r * sin_a
        lx = cx + (max_r + 22.0) * cos_a
        ly = cy + (max_r + 18.0) * sin_a
        if abs(cos_a) < 0.25:
            anchor = 'middle'
        elif cos_a > 0:
            anchor = 'start'
        else:
            anchor = 'end'

        axes.append(
            {
                'module_id': mod_id,
                'label': RADAR_SHORT_LABELS.get(mod_id, mod_id),
                'pct': int(pct),
                'status': status,
                'deduction': ded,
                'note': note,
                'x2': round(x2, 1),
                'y2': round(y2, 1),
                'lx': round(lx, 1),
                'ly': round(ly, 1),
                'anchor': anchor,
                'vx': round(vx, 1),
                'vy': round(vy, 1),
            }
        )

    return {
        'rings': rings,
        'axes': axes,
        'polygon_points': ' '.join(poly_pts),
        'notes': notes,
    }


def _compute_owasp_coverage(results: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Map scan outcomes onto OWASP Top 10:2025 categories tracked by WebShield."""
    by_mod = {str(r.get('module_id')): r for r in results}
    all_keys: set[str] = set()
    for r in results:
        all_keys.update(str(k) for k in ((r.get('evidence') or {}).get('issue_keys') or []))

    def _status_for_mods(mod_ids: tuple[str, ...]) -> str:
        statuses = [str((by_mod.get(m) or {}).get('status', 'INFO')).upper() for m in mod_ids]
        if any(s == 'FAIL' for s in statuses):
            return 'fail'
        if any(s == 'WARN' for s in statuses):
            return 'warn'
        return 'pass'

    a03_risk = any('outdated' in str(f).lower() or 'cve-' in str(f).lower() or 'advisory' in str(f).lower()
                   for r in results for f in (r.get('findings') or []))
    a08_risk = 'forms_supply_chain_sri' in all_keys
    a10_risk = 'paths_debug_leak' in all_keys

    return [
        {'code': 'A02:2025', 'name': 'Security Misconfig', 'state': _status_for_mods(('02_http_headers', '03_cookie_security', '04_cors_methods', '05_exposed_paths', '06_version_disclosure'))},
        {'code': 'A03:2025', 'name': 'Supply Chain / CVEs', 'state': 'warn' if a03_risk else 'pass'},
        {'code': 'A04:2025', 'name': 'Crypto Failures', 'state': _status_for_mods(('01_tls_ssl',))},
        {'code': 'A05:2025', 'name': 'Injection / CSRF', 'state': _status_for_mods(('07_forms_hygiene',))},
        {'code': 'A08:2025', 'name': 'Script Integrity', 'state': 'warn' if a08_risk else 'pass'},
        {'code': 'A10:2025', 'name': 'Mishandled Errors', 'state': 'fail' if a10_risk else 'pass'},
    ]


def build_history_charts(
    stats: dict[str, Any],
    trend_series: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute Grade Donut segments and chronological Score Trend SVG points cleanly."""
    grade_counts = dict(stats.get('grade_counts') or {})
    total = max(0, int(stats.get('total') or 0))
    grade_colors = {'A': '#10b981', 'B': '#34d399', 'C': '#f59e0b', 'D': '#fb923c', 'F': '#ef4444'}
    donut_segments: list[dict[str, Any]] = []

    if total > 0:
        offset = 0.0
        for g in ('A', 'B', 'C', 'D', 'F'):
            cnt = int(grade_counts.get(g, 0))
            if cnt <= 0:
                continue
            pct = (cnt / total) * 100.0
            donut_segments.append(
                {
                    'grade': g,
                    'count': cnt,
                    'pct': round(pct, 1),
                    'color': grade_colors[g],
                    'dash': f'{pct:.2f} {100.0 - pct:.2f}',
                    'offset': f'{-offset:.2f}',
                }
            )
            offset += pct

    trend_points: list[dict[str, Any]] = []
    polyline_points = ''
    if len(trend_series) >= 2:
        w = 420.0
        h = 120.0
        pad_x = 24.0
        pad_y = 14.0
        span_x = (w - 2 * pad_x) / max(1, len(trend_series) - 1)
        coords: list[str] = []
        for idx, pt in enumerate(trend_series):
            px = pad_x + idx * span_x
            score_clamped = max(0, min(100, int(pt.get('score', 0))))
            py = pad_y + ((100 - score_clamped) / 100.0) * (h - 2 * pad_y)
            coords.append(f'{px:.1f},{py:.1f}')
            trend_points.append(
                {
                    'id': pt['id'],
                    'x': round(px, 1),
                    'y': round(py, 1),
                    'score': score_clamped,
                    'grade': pt.get('grade', '?'),
                    'target_url': pt.get('target_url', ''),
                }
            )
        polyline_points = ' '.join(coords)

    return {
        'donut_segments': donut_segments,
        'trend_points': trend_points,
        'polyline_points': polyline_points,
    }


def _redact_set_cookie_string(raw_cookie: str) -> str:
    """Keep cookie name and attributes while replacing the cookie value with [REDACTED]."""
    parts = [part.strip() for part in str(raw_cookie).split(';')]
    if not parts:
        return '[REDACTED]'
    first = parts[0]
    if '=' in first:
        cookie_name, _ = first.split('=', 1)
        redacted_first = f'{cookie_name.strip()}=[REDACTED]'
    else:
        redacted_first = '[REDACTED]'
    tail = [p for p in parts[1:] if p]
    return '; '.join([redacted_first, *tail]) if tail else redacted_first


def _redact_string(text: str, *, max_len: int = 500) -> str:
    """Mask inline credential key-value strings and truncate overly long text."""
    cleaned = SECRET_KV_RE.sub(r'\1\2[REDACTED]', text)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + '...[truncated]'
    return cleaned


def redact(value: Any, *, key_name: str = '') -> Any:
    """Recursively redact sensitive keys, Set-Cookie values, credential strings, and response bodies."""
    key_lower = key_name.lower()

    if any(tok in key_lower for tok in BODY_KEY_TOKENS):
        return '[OMITTED]'

    if 'snippet' in key_lower and isinstance(value, str):
        clipped = value[:80]
        return _redact_string(clipped, max_len=80)

    if isinstance(value, dict):
        return {str(k): redact(v, key_name=str(k)) for k, v in value.items()}

    if isinstance(value, list):
        if 'cookie' in key_lower and all(isinstance(item, str) for item in value):
            return [_redact_set_cookie_string(item) for item in value]
        if 'cookie' in key_lower and all(isinstance(item, dict) for item in value):
            return [redact(item, key_name='') for item in value]
        if any(tok in key_lower for tok in SENSITIVE_KEY_TOKENS) and key_lower != 'cookie_count':
            return '[REDACTED]'
        return [redact(item, key_name='') for item in value]

    if any(tok in key_lower for tok in SENSITIVE_KEY_TOKENS) and key_lower != 'cookie_count':
        return '[REDACTED]'

    if isinstance(value, str):
        return _redact_string(value, max_len=500)

    return value


def sanitize_download_filename(target_url: str, scan_id: int, ext: str) -> str:
    """Build a safe Content-Disposition attachment filename derived from target hostname."""
    parsed = urllib.parse.urlsplit(target_url or '')
    raw_host = parsed.hostname or 'target'
    safe_host = re.sub(r'[^A-Za-z0-9._-]', '_', raw_host).strip('._-') or 'target'
    safe_ext = re.sub(r'[^A-Za-z0-9]', '', ext).lower() or 'dat'
    return f'webshield-{safe_host}-{int(scan_id)}.{safe_ext}'


def _split_scannable_findings(findings: list[str], module_status: str) -> tuple[list[dict[str, str]], list[str]]:
    """Split module findings into scannable primary items (bold lead-in + body) and muted metadata notes."""
    primary: list[dict[str, str]] = []
    meta_notes: list[str] = []

    meta_prefixes = (
        'Custom-404 baseline',
        'Optional security hygiene:',
        'Soft-404 baseline filter eliminated',
        'No sensitive configuration,',
        'No cookies issued on initial response',
        'No HTML POST forms found',
        'Server header is omitted',
        'No permissive Access-Control-Allow-Origin',
        'OPTIONS returned HTTP',
        'Allowed HTTP methods are restricted',
        'Benign GET canary via',
    )

    for raw in findings:
        text = str(raw).strip()
        if not text:
            continue

        if any(text.startswith(prefix) for prefix in meta_prefixes):
            meta_notes.append(text)
            continue

        lower = text.lower()
        if (
            text.startswith('CRITICAL')
            or 'vulnerable:' in lower
            or 'unencoded reflection' in lower
            or 'plaintext http' in lower
            or 'failed' in lower
            or 'critical cors' in lower
            or 'expired' in lower
            or 'no strict-transport-security' in lower
        ):
            tone = 'fail'
        elif (
            text.startswith('Missing ')
            or text.startswith('Medium exposure:')
            or 'weak ' in lower
            or 'discloses ' in lower
            or 'exposes ' in lower
            or 'lacking ' in lower
            or 'wildcard cors' in lower
            or 'permissive cors' in lower
            or 'risky http' in lower
            or 'under 30 days' in lower
            or 'loopback' in lower
            or 'below recommended' in lower
        ):
            tone = 'warn' if module_status != 'FAIL' else 'fail'
        elif (
            text.startswith('Positive practice:')
            or ('configured' in lower and not lower.startswith('no '))
            or 'include an anti-csrf' in lower
            or 'sets httponly' in lower
            or 'generic and hides' in lower
            or text.startswith('Negotiated TLS')
            or text.startswith('Clickjacking protection')
        ):
            tone = 'pass'
        else:
            tone = 'info'

        if ': ' in text and text.index(': ') < 42:
            lead, rest = text.split(': ', 1)
            primary.append({'tone': tone, 'lead': lead.strip(), 'text': rest.strip()})
        elif text.startswith('Missing '):
            rest = text[len('Missing '):]
            primary.append({'tone': tone, 'lead': 'Missing', 'text': rest})
        elif text.startswith('Detected '):
            rest = text[len('Detected '):]
            primary.append({'tone': tone, 'lead': 'Detected', 'text': rest})
        else:
            primary.append({'tone': tone, 'lead': '', 'text': text})

    if not primary and meta_notes:
        first_note = meta_notes.pop(0)
        primary.append({'tone': 'pass' if module_status == 'PASS' else 'info', 'lead': 'Verified', 'text': first_note})

    return primary, meta_notes


def build_report_model(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Load scan + findings from SQLite and return the shared normalized report model."""
    scan = db.get_scan(scan_id, db_path=db_path)
    if scan is None:
        return None

    concepts_modules = load_concepts().get('modules', {})
    modules_out: list[dict[str, Any]] = []
    for item in scan['results']:
        raw_evidence = dict(item.get('evidence') or {})
        raw_issue_keys = list(raw_evidence.get('issue_keys') or [])
        valid_keys = normalize_issue_keys(item['module_id'], raw_issue_keys)
        concept_obj = concepts_modules.get(item['module_id']) or {}
        if_not_fixed = list(concept_obj.get('if_not_fixed') or [])
        impact_note = (
            if_not_fixed[0]
            if item.get('status') in ('FAIL', 'WARN') and if_not_fixed
            else ''
        )
        modules_out.append(
            {
                'module_id': item['module_id'],
                'module_name': item['module_name'],
                'status': item['status'],
                'severity': item['severity'],
                'score_deduction': item['score_deduction'],
                'owasp_category': item['owasp_category'],
                'summary': item['summary'],
                'impact_note': impact_note,
                'findings': list(item.get('findings') or []),
                'remediation': list(item.get('remediation') or []),
                'heuristic_note': item.get('heuristic_note'),
                'issue_keys': valid_keys,
                'evidence': redact(raw_evidence),
            }
        )

    return {
        'tool': {
            'name': 'WebShield',
            'version': config.APP_VERSION,
        },
        'report_schema_version': '2.0',
        'scan': {
            'id': scan['id'],
            'target_url': scan['target_url'],
            'scanned_at': scan['created_at'],
            'score': scan['score'],
            'grade': scan['grade'],
            'counts': dict(scan['summary_counts']),
            'duration_ms': scan.get('duration_ms'),
            'requests_used': scan.get('requests_used'),
        },
        'modules': modules_out,
        'disclaimer': REPORT_DISCLAIMER,
    }


def _build_module_ai_prompt(
    target_url: str,
    module_name: str,
    owasp_category: str,
    findings: list[str],
    fix_items: list[dict[str, Any]],
) -> str:
    """Build a beginner-ready prompt to paste into ChatGPT, Cursor, Claude, or Antigravity."""
    if not fix_items:
        return ''

    lines = [
        'I ran a WebShield security check on my website and need help fixing this issue safely.',
        f'Target URL: {target_url}',
        f'Check: {module_name} ({owasp_category})',
        '',
        'Issues detected:',
    ]
    for finding in findings[:6]:
        cleaned = _redact_string(str(finding).strip(), max_len=240)
        if cleaned:
            lines.append(f'- {cleaned}')

    lines.extend(['', 'Required security fixes to apply:'])
    for fi in fix_items:
        lines.append(f"- {fi['title']}: {fi['explain']}")
        lines.append(f"  Verify target: {fi['verify']}")

    lines.extend([
        '',
        'Please inspect my existing codebase (whether Next.js, React, Express, Flask, Nginx, Apache, or Vercel),',
        'tell me which exact file(s) need changes, update them without breaking existing features or demo routes,',
        'and tell me how to verify the fix after updating.',
    ])
    return '\n'.join(lines)


def _build_master_ai_prompt(scan: dict[str, Any], ordered_cards: list[dict[str, Any]]) -> str:
    """Build one combined AI prompt covering all FAIL/WARN modules for the audited site."""
    failing = [card for card in ordered_cards if card.get('status') in ('FAIL', 'WARN') and card.get('fix_items')]
    if not failing:
        return ''

    lines = [
        'I scanned my website with WebShield and want you to fix all detected security issues in my codebase.',
        f"Target URL: {scan['target_url']}",
        f"Current Score: {scan['score']}/100 (Grade {scan['grade']})",
        '',
        'Fix every item below in priority order:',
    ]
    for card in failing:
        lines.append('')
        lines.append(f"## {card['module_name']} [{card['status']} · {card['severity']} · -{card['score_deduction']} pts]")
        for fi in card['fix_items']:
            lines.append(f"- {fi['title']}: {fi['explain']}")
            lines.append(f"  Expected check: {fi['verify']}")

    lines.extend([
        '',
        'Instructions:',
        '1. Detect my framework/host setup (e.g., Flask, Express, Next.js, Vercel, Nginx, Apache).',
        '2. Update the exact project files cleanly without breaking existing routes or functionality.',
        '3. List every modified file and how I can re-test on WebShield to confirm a higher score.',
    ])
    return '\n'.join(lines)


def _build_analyst_verdict(
    scan: dict[str, Any],
    ordered_cards: list[dict[str, Any]],
    top_priorities: list[dict[str, Any]],
    raw_penalty_sum: int,
) -> dict[str, str]:
    """Generate a deterministic, plain-English Audit Analyst summary from actual scan outcomes."""
    score = int(scan.get('score', 0))
    grade = str(scan.get('grade', 'F'))
    failing = [c for c in ordered_cards if c.get('status') in ('FAIL', 'WARN')]
    fail_cnt = sum(1 for c in failing if c.get('status') == 'FAIL')
    warn_cnt = len(failing) - fail_cnt

    if score >= 90:
        tone = 'pass'
        headline = 'Hardened posture — core security defenses verified.'
        if failing:
            top = failing[0]
            summary = (
                f'This target achieved {score}/100 (Grade {grade}) with 0 critical failures and 1 minor advisory '
                f'in {top["plain_title"]}: {top["summary"]}'
            )
        else:
            summary = (
                f'This target achieved {score}/100 (Grade {grade}) across all 7 passive security modules '
                'with zero detected deductions.'
            )
    else:
        tone = 'warn' if score >= 60 else 'fail'
        headline = f'Immediate hardening recommended ({fail_cnt} high-risk fail, {warn_cnt} warning).'
        top_card = next((c for c in failing if top_priorities and c['module_id'] == top_priorities[0]['module_id']), failing[0] if failing else None)
        first_risk = ''
        if top_card:
            first_risk = (top_card.get('if_not_fixed') or [top_card.get('summary', '')])[0]
        top_label = top_card['plain_title'] if top_card else 'security configuration'
        debt_note = (
            f' Total raw deductions (-{raw_penalty_sum} pts) exceed 100, keeping the score clamped at 0/100 until multiple items are fixed.'
            if raw_penalty_sum > 100
            else ''
        )
        summary = (
            f'Scored {score}/100 (Grade {grade}). Biggest priority: {top_label} — {first_risk}{debt_note}'
        )

    return {'tone': tone, 'headline': headline, 'summary': summary}


def _build_scan_qa_data(
    scan: dict[str, Any],
    ordered_cards: list[dict[str, Any]],
    raw_penalty_sum: int,
) -> dict[str, Any]:
    """Build deterministic preset Q&As and searchable module index for Ask About This Scan."""
    score = int(scan.get('score', 0))
    grade = str(scan.get('grade', 'F'))
    counts = scan.get('summary_counts') or {}
    failing = [c for c in ordered_cards if c.get('status') in ('FAIL', 'WARN')]
    passing = [c for c in ordered_cards if c.get('status') == 'PASS']

    clamp_note = (
        f' Because raw deductions total -{raw_penalty_sum} pts (> 100), WebShield clamps the final score at 0/100 until multiple fixes bring remaining debt under 100.'
        if raw_penalty_sum > 100
        else ''
    )
    score_answer = (
        f'WebShield starts every audit at 100 and subtracts risk-weighted penalties across 7 checks: '
        f'{counts.get("pass", 0)} passed, {counts.get("warn", 0)} warned, and {counts.get("fail", 0)} failed '
        f'(total raw penalty: -{raw_penalty_sum} pts, final score: {score}/100, Grade {grade}).{clamp_note}'
    )

    if failing:
        top = failing[0]
        top_risk = (top.get('if_not_fixed') or [top.get('summary', '')])[0]
        top_fix = (top.get('fix_items') or [{}])[0].get('title') or (top.get('remediation') or ['Review recommendations'])[0]
        first_answer = (
            f'Start with {top["plain_title"]} ({top["status"]}, -{top["score_deduction"]} pts). '
            f'Why it matters: {top_risk} Next action: {top_fix}.'
        )
        first_mod = top['module_id']
    else:
        first_answer = 'All 7 audited categories passed with zero active failures or warnings! Use Re-scan after future updates to keep Grade A.'
        first_mod = ordered_cards[0]['module_id'] if ordered_cards else ''

    cookie_card = next((c for c in ordered_cards if c['module_id'] == '03_cookie_security'), None)
    if cookie_card and cookie_card.get('no_cookies_observed'):
        cookie_answer = (
            'The target did not send any Set-Cookie headers on the initial landing page response. '
            'That scores PASS because nothing insecure was exposed unauthenticated, though login/API cookies require authenticated testing.'
        )
    elif passing:
        passed_names = ', '.join(c['plain_title'] for c in passing[:3])
        cookie_answer = f'Currently passing cleanly: {passed_names}. Always preserve TLS/HTTPS, HSTS, CSP, and HttpOnly cookies during deployments.'
    else:
        cookie_answer = (
            'Checks run strictly non-intrusively on public HTTP responses: WebShield never brute-forces logins, '
            'which keeps scans safe and legal without breaking production servers.'
        )

    ai_answer = (
        'Click [copy all fixes as AI prompt] at the top of this page and paste it into ChatGPT, Cursor, Claude, or Antigravity. '
        'Or choose your 1 stack above (Nginx, Apache, Express.js, or Flask) and copy the code snippet into the listed file path, then click "re-scan this url".'
    )

    presets = [
        {'label': f'Why Grade {grade} ({score}/100)?', 'answer': score_answer, 'module_id': ''},
        {'label': 'What should I fix first?', 'answer': first_answer, 'module_id': first_mod},
        {'label': 'What passed / scan limits?', 'answer': cookie_answer, 'module_id': '03_cookie_security'},
        {'label': 'How do I fix with AI or Flask?', 'answer': ai_answer, 'module_id': ''},
    ]

    mod_kw_map = {
        '01_tls_ssl': 'tls ssl https lock encryption certificate cert expired cipher redirect',
        '02_http_headers': 'headers csp hsts x-frame-options clickjacking nosniff referrer permissions',
        '03_cookie_security': 'cookie cookies session httponly secure samesite csrf token',
        '04_cors_methods': 'cors cross-origin origin wildcard methods options put delete trace',
        '05_exposed_paths': 'path env git backup phpinfo admin debug stack trace error swagger',
        '06_version_disclosure': 'banner server apache nginx php werkzeug powered version cve generator',
        '07_forms_hygiene': 'form csrf xss reflection script sri integrity password iframe mixed content',
    }

    modules_qa = []
    for c in ordered_cards:
        fix_title = (c.get('fix_items') or [{}])[0].get('title') or (c.get('remediation') or [''])[0] or 'No changes required.'
        risk_line = (c.get('if_not_fixed') or [c.get('summary', '')])[0]
        modules_qa.append(
            {
                'module_id': c['module_id'],
                'plain_title': c['plain_title'],
                'status': c['status'],
                'deduction': int(c.get('score_deduction', 0)),
                'summary': c['summary'],
                'risk': risk_line,
                'fix': fix_title,
                'keywords': f"{c['module_name'].lower()} {c['plain_title'].lower()} {mod_kw_map.get(c['module_id'], '')}",
            }
        )

    return {'presets': presets, 'modules': modules_qa}


def build_results_view(scan_id: int, db_path: str | None = None) -> dict[str, Any] | None:
    """Merge scan findings with Learn-the-Concept explainers, scannable UI rows, and fix packs."""
    scan = db.get_scan(scan_id, db_path=db_path)
    if scan is None:
        return None

    concepts_data = load_concepts()
    fixes_data = load_fixes()
    concepts_modules = concepts_data.get('modules', {})
    fixes_issues = fixes_data.get('issues', {})
    stacks = list(fixes_data.get('stacks', ['nginx', 'apache', 'express', 'flask']))
    stack_labels = dict(fixes_data.get('stack_labels', {}))
    comment_prefix = dict(fixes_data.get('comment_prefix', {}))

    severity_rank = {'High': 0, 'Medium': 1, 'Low': 2, 'Info': 3}
    status_rank = {'FAIL': 0, 'WARN': 1, 'ERROR': 2, 'INFO': 3, 'PASS': 4}

    enriched_results: list[dict[str, Any]] = []
    priority_candidates: list[dict[str, Any]] = []

    for item in scan['results']:
        module_id = item['module_id']
        raw_evidence = dict(item.get('evidence') or {})
        redacted_evidence = redact(raw_evidence)
        raw_keys = list(redacted_evidence.get('issue_keys') or [])

        fix_items: list[dict[str, Any]] = []
        for issue_key in raw_keys:
            if issue_key not in fixes_issues:
                logger.warning('Unknown issue key %r referenced by module %s', issue_key, module_id)
                continue
            issue_def = fixes_issues[issue_key]
            fix_items.append(
                {
                    'key': issue_key,
                    'title': issue_def['title'],
                    'explain': issue_def['explain'],
                    'snippets': dict(issue_def['snippets']),
                    'verify': issue_def['verify'],
                    'verify_cmd': _build_verify_cmd(issue_key, scan['target_url']),
                }
            )

        merged_stack_snippets: dict[str, str] = {}
        if fix_items:
            for stack in stacks:
                prefix = comment_prefix.get(stack, '#')
                blocks = [
                    f"{prefix} [{fi['key']}] {fi['title']}\n{fi['snippets'].get(stack, '')}"
                    for fi in fix_items
                    if fi['snippets'].get(stack)
                ]
                merged_stack_snippets[stack] = '\n\n'.join(blocks)

        primary_findings, meta_notes = _split_scannable_findings(
            list(item.get('findings') or []),
            str(item.get('status', 'INFO')).upper(),
        )

        # Structured view-safe visual matrices built STRICTLY from redacted_evidence
        header_tiles: list[dict[str, Any]] = []
        cookie_rows: list[dict[str, Any]] = []
        no_cookies_observed = False
        probe_rows: list[dict[str, Any]] = []
        script_nodes: list[dict[str, Any]] = []
        supply_summary: dict[str, Any] = {}
        tls_snapshot: dict[str, Any] = {}
        redirect_chain: list[dict[str, Any]] = []

        if module_id == '01_tls_ssl':
            tls_raw = redacted_evidence.get('tls') or {}
            if tls_raw:
                tls_snapshot = {
                    'protocol': tls_raw.get('protocol_version', 'Unknown'),
                    'cipher_name': (tls_raw.get('cipher') or {}).get('name', ''),
                    'cipher_bits': (tls_raw.get('cipher') or {}).get('bits', 0),
                    'days_remaining': tls_raw.get('days_remaining'),
                    'san_domains': list(tls_raw.get('san_domains') or [])[:6],
                }
            redirect_chain = list(redacted_evidence.get('redirect_chain') or [])

        elif module_id == '02_http_headers':
            hdr_dict = redacted_evidence.get('headers') or {}
            for full_name, short_name in HEADER_DISPLAY_ORDER:
                info = hdr_dict.get(full_name) or {}
                h_status = str(info.get('status') or ('ok' if info.get('present') else 'missing')).lower()
                header_tiles.append(
                    {
                        'name': full_name,
                        'short_name': short_name,
                        'status': h_status,
                        'preview': str(info.get('value') or '')[:48],
                        'desc': HEADER_INSPECTOR_DESCRIPTIONS.get(full_name, ''),
                        'covered_by_csp': bool(info.get('covered_by_csp_frame_ancestors')),
                    }
                )

        elif module_id == '03_cookie_security':
            cookie_count = int(redacted_evidence.get('cookie_count') or 0)
            no_cookies_observed = cookie_count == 0
            for c in (redacted_evidence.get('cookies') or []):
                if isinstance(c, dict):
                    cookie_rows.append(
                        {
                            'name': str(c.get('name', '<unnamed>')),
                            'httponly': bool(c.get('httponly')),
                            'secure': bool(c.get('secure')),
                            'samesite': str(c.get('samesite') or 'Missing'),
                            'is_session_like': bool(c.get('is_session_like')),
                        }
                    )

        elif module_id == '05_exposed_paths':
            probes_dict = redacted_evidence.get('probes') or {}
            for p_path, p_info in probes_dict.items():
                if not isinstance(p_info, dict):
                    continue
                reason = str(p_info.get('filtered_reason') or '')
                if p_info.get('exposed'):
                    p_state = 'info' if p_info.get('tier') == 'info' else 'exposed'
                elif 'soft_404' in reason or 'catchall' in reason:
                    p_state = 'filtered'
                else:
                    p_state = 'clean'
                probe_rows.append(
                    {
                        'path': str(p_path),
                        'tier': str(p_info.get('tier', 'info')),
                        'status_code': p_info.get('status_code'),
                        'state': p_state,
                    }
                )

        elif module_id == '07_forms_hygiene':
            sc = redacted_evidence.get('supply_chain') or {}
            script_nodes = list(sc.get('script_hosts') or [])
            supply_summary = {
                'mixed_css_count': len(sc.get('mixed_content_css') or []),
                'insecure_form_count': len(sc.get('insecure_form_actions') or []),
                'unsandboxed_iframe_count': len(sc.get('unsandboxed_iframes') or []),
            }

        concept_obj = concepts_modules.get(module_id)
        enriched = dict(item)
        enriched['evidence'] = redacted_evidence
        enriched['short_owasp'] = str(item.get('owasp_category', '')).split(' - ')[0]
        enriched['primary_findings'] = primary_findings
        enriched['meta_notes'] = meta_notes
        enriched['concept'] = concept_obj
        enriched['plain_title'] = (concept_obj or {}).get('plain_title') or item['module_name']
        enriched['if_not_fixed'] = list((concept_obj or {}).get('if_not_fixed') or [])
        enriched['fix_items'] = fix_items
        enriched['merged_stack_snippets'] = merged_stack_snippets
        enriched['header_tiles'] = header_tiles
        enriched['cookie_rows'] = cookie_rows
        enriched['no_cookies_observed'] = no_cookies_observed
        enriched['probe_rows'] = probe_rows
        enriched['script_nodes'] = script_nodes
        enriched['supply_summary'] = supply_summary
        enriched['tls_snapshot'] = tls_snapshot
        enriched['redirect_chain'] = redirect_chain
        enriched['ai_prompt'] = _build_module_ai_prompt(
            scan['target_url'],
            item['module_name'],
            item['owasp_category'],
            list(item.get('findings') or []),
            fix_items,
        )
        enriched_results.append(enriched)

        if item['status'] in ('FAIL', 'WARN') and item.get('remediation'):
            priority_candidates.append(
                {
                    'module_id': module_id,
                    'module_name': item['module_name'],
                    'severity': item['severity'],
                    'score_deduction': item['score_deduction'],
                    'action': fix_items[0]['title'] if fix_items else item['remediation'][0],
                    '_rank': (
                        severity_rank.get(item['severity'], 3),
                        -int(item['score_deduction']),
                        module_id,
                    ),
                }
            )

    priority_candidates.sort(key=lambda c: c['_rank'])
    top_priorities = [
        {k: v for k, v in cand.items() if k != '_rank'}
        for cand in priority_candidates[:3]
    ]

    # Sort cards visually: failures/warnings first, passing modules neatly at bottom
    ordered_cards = sorted(
        enriched_results,
        key=lambda r: (status_rank.get(str(r.get('status', 'INFO')).upper(), 3), r['module_id']),
    )

    master_ai_prompt = _build_master_ai_prompt(scan, ordered_cards)
    prev_row = db.get_previous_scan(scan_id, scan['target_url'], db_path=db_path)
    previous_scan = None
    if prev_row is not None:
        previous_scan = {
            'id': prev_row['id'],
            'score': prev_row['score'],
            'grade': prev_row['grade'],
            'delta': int(scan['score']) - int(prev_row['score']),
            'created_at': prev_row['created_at'],
        }

    scan['results'] = enriched_results
    radar_data = compute_radar_geometry(enriched_results)
    owasp_coverage = _compute_owasp_coverage(enriched_results)
    priority_quadrant = compute_priority_quadrant(ordered_cards)
    raw_penalty_sum = sum(max(0, int(r.get('score_deduction', 0))) for r in enriched_results)
    analyst_verdict = _build_analyst_verdict(scan, ordered_cards, top_priorities, raw_penalty_sum)
    qa_data = _build_scan_qa_data(scan, ordered_cards, raw_penalty_sum)
    tls_card = next((c for c in enriched_results if c['module_id'] == '01_tls_ssl'), {})
    return {
        'scan': scan,
        'ordered_cards': ordered_cards,
        'top_priorities': top_priorities,
        'priority_quadrant': priority_quadrant,
        'analyst_verdict': analyst_verdict,
        'qa_data': qa_data,
        'master_ai_prompt': master_ai_prompt,
        'previous_scan': previous_scan,
        'radar': radar_data,
        'owasp_coverage': owasp_coverage,
        'raw_penalty_sum': raw_penalty_sum,
        'redirect_chain': list(tls_card.get('redirect_chain') or []),
        'tls_snapshot': dict(tls_card.get('tls_snapshot') or {}),
        'stacks': stacks,
        'stack_labels': stack_labels,
        'comment_prefix': comment_prefix,
        'stack_guide': STACK_USAGE_GUIDE,
    }


def build_comparison_view(
    scan_a_id: int,
    scan_b_id: int,
    db_path: str | None = None,
) -> dict[str, Any] | None:
    """Build side-by-side Before/After comparison data for any two saved scans."""
    scan_a = db.get_scan(scan_a_id, db_path=db_path)
    scan_b = db.get_scan(scan_b_id, db_path=db_path)
    if scan_a is None or scan_b is None:
        return None

    fixes_issues = load_fixes().get('issues', {})
    concepts_modules = load_concepts().get('modules', {})
    status_weight = {'PASS': 3, 'INFO': 3, 'WARN': 2, 'ERROR': 1, 'FAIL': 0}

    mods_a = {m['module_id']: m for m in scan_a['results']}
    mods_b = {m['module_id']: m for m in scan_b['results']}
    all_mod_ids = sorted(set(mods_a.keys()) | set(mods_b.keys()))

    module_diffs: list[dict[str, Any]] = []
    improved_count = 0
    regressed_count = 0

    for mod_id in all_mod_ids:
        a = mods_a.get(mod_id) or {}
        b = mods_b.get(mod_id) or {}
        st_a = str(a.get('status', 'INFO')).upper()
        st_b = str(b.get('status', 'INFO')).upper()
        ded_a = int(a.get('score_deduction', 0))
        ded_b = int(b.get('score_deduction', 0))

        wa = status_weight.get(st_a, 1)
        wb = status_weight.get(st_b, 1)
        if ded_b < ded_a or (ded_b == ded_a and wb > wa):
            outcome = 'improved'
            improved_count += 1
        elif ded_b > ded_a or (ded_b == ded_a and wb < wa):
            outcome = 'regressed'
            regressed_count += 1
        else:
            outcome = 'unchanged'

        keys_a = list((a.get('evidence') or {}).get('issue_keys') or [])
        keys_b = list((b.get('evidence') or {}).get('issue_keys') or [])
        resolved_titles = [
            fixes_issues.get(k, {}).get('title', k)
            for k in keys_a
            if k not in set(keys_b)
        ]
        new_titles = [
            fixes_issues.get(k, {}).get('title', k)
            for k in keys_b
            if k not in set(keys_a)
        ]

        concept = concepts_modules.get(mod_id) or {}
        module_diffs.append(
            {
                'module_id': mod_id,
                'module_name': b.get('module_name') or a.get('module_name') or mod_id,
                'plain_title': concept.get('plain_title') or b.get('module_name') or mod_id,
                'status_a': st_a,
                'status_b': st_b,
                'deduction_a': ded_a,
                'deduction_b': ded_b,
                'summary_a': a.get('summary', 'Not recorded'),
                'summary_b': b.get('summary', 'Not recorded'),
                'outcome': outcome,
                'resolved_issues': resolved_titles,
                'new_issues': new_titles,
            }
        )

    score_delta = int(scan_b['score']) - int(scan_a['score'])
    ded_a_total = int((scan_a.get('summary_counts') or {}).get('total_deduction', 0))
    ded_b_total = int((scan_b.get('summary_counts') or {}).get('total_deduction', 0))

    radar_a = compute_radar_geometry(scan_a['results'])
    radar_b = compute_radar_geometry(scan_b['results'])

    return {
        'scan_a': scan_a,
        'scan_b': scan_b,
        'same_target': scan_a['target_url'] == scan_b['target_url'],
        'score_delta': score_delta,
        'deduction_delta': ded_b_total - ded_a_total,
        'module_diffs': module_diffs,
        'improved_count': improved_count,
        'regressed_count': regressed_count,
        'radar_a': radar_a,
        'radar_b': radar_b,
    }
