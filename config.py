"""Centralized configuration for WebShield v1.0 Phase 1."""

REQUEST_TIMEOUT = 6            # seconds per HTTP/TLS request
MAX_REDIRECTS = 3
MAX_REQUESTS_PER_SCAN = 20
PATH_PROBE_DELAY = 0.12        # seconds between sensitive path probes (polite rate limiting)
ALLOW_LOCALHOST = True         # required for offline /demo-weak and /demo-secure evaluation
USER_AGENT = 'WebShield-Audit/1.0 (Non-Intrusive Security Auditor)'
SEVERITY_DEDUCTIONS = {'High': 20, 'Medium': 10, 'Low': 5, 'Info': 0}
GRADE_THRESHOLDS = [(90, 'A'), (80, 'B'), (70, 'C'), (60, 'D'), (0, 'F')]
DATABASE_PATH = 'webshield.db'
