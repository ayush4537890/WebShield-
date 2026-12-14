"""Single source of truth for issue keys emitted per audit module."""

from __future__ import annotations

ISSUE_KEYS_BY_MODULE: dict[str, tuple[str, ...]] = {
    '01_tls_ssl': (
        'tls_no_https',
        'tls_dev_http',
        'tls_cert_expired',
        'tls_cert_untrusted',
        'tls_deprecated_protocol',
        'tls_cert_expiring_soon',
        'tls_no_https_redirect',
    ),
    '02_http_headers': (
        'hdr_csp',
        'hdr_hsts',
        'hdr_xfo',
        'hdr_xcto',
        'hdr_referrer',
        'hdr_permissions',
    ),
    '03_cookie_security': (
        'cookie_httponly',
        'cookie_secure',
        'cookie_samesite',
    ),
    '04_cors_methods': (
        'cors_reflected_credentials',
        'cors_wildcard',
        'methods_risky',
    ),
    '05_exposed_paths': (
        'exposed_env',
        'exposed_git',
        'exposed_phpinfo',
        'exposed_server_status',
        'exposed_admin',
        'paths_debug_leak',
        'missing_security_txt',
    ),
    '06_version_disclosure': (
        'banner_server',
        'banner_framework',
    ),
    '07_forms_hygiene': (
        'forms_csrf_missing',
        'forms_unencoded_reflection',
        'forms_supply_chain_sri',
    ),
}

ALL_ISSUE_KEYS: frozenset[str] = frozenset(
    key for keys in ISSUE_KEYS_BY_MODULE.values() for key in keys
)


def normalize_issue_keys(module_id: str, raw_keys: list[str]) -> list[str]:
    """Deduplicate issue keys while preserving declaration order and module scope."""
    allowed = set(ISSUE_KEYS_BY_MODULE.get(module_id, ()))
    seen: set[str] = set()
    ordered: list[str] = []
    for key in raw_keys:
        if key in allowed and key not in seen:
            seen.add(key)
            ordered.append(key)
    return ordered
