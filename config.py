"""Centralized configuration for WebShield v2.0 (Phase 1 + Phase 2)."""

import os
import urllib.parse

# Deployment environment detection (local default vs Vercel serverless)
IS_VERCEL = (
    os.environ.get('VERCEL', '').strip().lower() in {'1', 'true', 'yes'}
    or bool(os.environ.get('VERCEL_ENV') or os.environ.get('VERCEL_URL'))
)
SERVERLESS_MODE = IS_VERCEL or (
    os.environ.get('WEBSHIELD_SERVERLESS', '').strip().lower() in {'1', 'true', 'yes'}
)

# Phase 1 constants (untouched locally; env-configurable for cloud deployment)
REQUEST_TIMEOUT = 6            # seconds per HTTP/TLS request
MAX_REDIRECTS = 3
MAX_REQUESTS_PER_SCAN = 20
PATH_PROBE_DELAY = 0.12        # seconds between sensitive path probes (polite rate limiting)

_allow_localhost_env = os.environ.get('WEBSHIELD_ALLOW_LOCALHOST')
if _allow_localhost_env is not None:
    ALLOW_LOCALHOST = _allow_localhost_env.strip().lower() in {'1', 'true', 'yes', 'on'}
else:
    ALLOW_LOCALHOST = not IS_VERCEL  # True locally for /demo-weak & /demo-secure; False on public cloud

USER_AGENT = 'WebShield-Audit/1.0 (Non-Intrusive Security Auditor)'
SEVERITY_DEDUCTIONS = {'High': 20, 'Medium': 10, 'Low': 5, 'Info': 0}
GRADE_THRESHOLDS = [(90, 'A'), (80, 'B'), (70, 'C'), (60, 'D'), (0, 'F')]
DATABASE_PATH = os.environ.get('WEBSHIELD_DB_PATH') or (
    '/tmp/webshield.db' if IS_VERCEL else 'webshield.db'
)


def _normalize_host_entry(raw_entry: str) -> str:
    raw = (raw_entry or '').strip().lower()
    if not raw:
        return ''
    if '://' in raw:
        return (urllib.parse.urlsplit(raw).hostname or '').lower()
    return (urllib.parse.urlsplit(f'http://{raw}').hostname or '').lower()


# Phase 2 constants
APP_VERSION = '2.0.0'
DEBUG = os.environ.get('WEBSHIELD_DEBUG', '0') == '1'   # default OFF
ALLOWED_HOSTNAMES = {'127.0.0.1', 'localhost'}

for _env_key in ('VERCEL_URL', 'VERCEL_BRANCH_URL', 'VERCEL_PROJECT_PRODUCTION_URL'):
    _host = _normalize_host_entry(os.environ.get(_env_key, ''))
    if _host:
        ALLOWED_HOSTNAMES.add(_host)

for _extra_host in os.environ.get('WEBSHIELD_ALLOWED_HOSTS', '').split(','):
    _host = _normalize_host_entry(_extra_host)
    if _host:
        ALLOWED_HOSTNAMES.add(_host)

SCAN_MAX_CONCURRENT_JOBS = 3     # extra starts get a friendly HTTP 429
JOB_TTL_SECONDS = 600            # finished jobs are purged after 10 minutes
JOB_MAX_STORED = 50              # hard cap on the in-memory job registry
SSE_HEARTBEAT_SECONDS = 15
SSE_RETRY_MS = 2000
HISTORY_PAGE_SIZE = 15
HISTORY_MAX_QUERY_LEN = 200
LOG_MESSAGE_MAX_CHARS = 160
PDF_MAX_LINES_PER_MODULE = 40

# GitHub Repository Secret Audit settings
GITHUB_TOKEN = os.environ.get('GITHUB_TOKEN', '').strip()
REPO_AUDIT_MAX_FILES = 15
REPO_AUDIT_MAX_FILE_BYTES = 102400  # 100 KB per inspected source file
