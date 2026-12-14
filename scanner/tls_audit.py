"""Module 1: TLS/SSL, certificate expiry, protocol version, and HTTPS enforcement audit."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
import urllib.parse
from typing import Any

import config
from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget, SafeRequestError, safe_request

MODULE_ID = '01_tls_ssl'
SECURE_TLS_VERSIONS = {'TLSv1.2', 'TLSv1.3'}
WEAK_CIPHER_TOKENS = ('RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'EXP', 'ANON', 'MD5')
MIN_CIPHER_BITS = 128


def _is_loopback_host(host: str) -> bool:
    """Return True when the hostname is localhost or a loopback IP address."""
    lowered = host.strip().lower()
    if lowered == 'localhost':
        return True
    try:
        return ipaddress.ip_address(lowered).is_loopback
    except ValueError:
        return False


def _has_valid_hsts(headers: Any) -> tuple[bool, str | None]:
    """Check whether headers contain a valid Strict-Transport-Security max-age > 0."""
    for key, value in dict(headers or {}).items():
        if key.lower() == 'strict-transport-security':
            match = re.search(r'max-age\s*=\s*(\d+)', str(value), re.IGNORECASE)
            if match and int(match.group(1)) > 0:
                return True, str(value)
            return False, str(value)
    return False, None


def _inspect_tls_endpoint(host: str, port: int) -> dict[str, Any]:
    """Connect over TLS to inspect protocol version, cipher strength, SANs, and expiry."""
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=config.REQUEST_TIMEOUT) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            protocol = ssock.version() or 'Unknown'
            cert = ssock.getpeercert() or {}
            raw_cipher = ssock.cipher()

    not_after = cert.get('notAfter')
    days_remaining: int | None = None
    if not_after:
        expiry_ts = ssl.cert_time_to_seconds(not_after)
        days_remaining = int((expiry_ts - time.time()) // 86400)

    subject = dict(item[0] for item in cert.get('subject', ()) if item)
    issuer = dict(item[0] for item in cert.get('issuer', ()) if item)
    san_domains = [
        str(val)
        for kind, val in (cert.get('subjectAltName') or ())
        if str(kind).upper() == 'DNS' and val
    ]

    cipher_info: dict[str, Any] | None = None
    if raw_cipher and len(raw_cipher) >= 3:
        cipher_info = {
            'name': str(raw_cipher[0]),
            'protocol': str(raw_cipher[1]),
            'bits': int(raw_cipher[2]) if raw_cipher[2] is not None else 0,
        }

    return {
        'protocol_version': protocol,
        'not_after': not_after,
        'days_remaining': days_remaining,
        'subject': subject,
        'issuer': issuer,
        'cipher': cipher_info,
        'san_domains': san_domains,
    }


def _check_http_to_https_redirect(host: str, budget: RequestBudget) -> dict[str, Any]:
    """Check whether http://<host>/ redirects cleanly to https://."""
    if budget.remaining <= 0:
        return {'checked': False, 'redirects_to_https': None, 'detail': 'Skipped (budget exhausted).'}

    http_url = f'http://{host}/'
    try:
        resp = safe_request('GET', http_url, budget, follow_redirects=False)
    except SafeRequestError as exc:
        return {
            'checked': True,
            'redirects_to_https': None,
            'detail': f'HTTP redirect probe could not reach port 80: {exc}',
        }

    location = resp.headers.get('Location', '')
    resolved_loc = urllib.parse.urljoin(http_url, location) if location else ''
    redirects = resp.status_code in {301, 302, 303, 307, 308} and resolved_loc.lower().startswith('https://')
    return {
        'checked': True,
        'status_code': resp.status_code,
        'location': location,
        'redirects_to_https': redirects,
        'detail': (
            f'HTTP port 80 redirects to HTTPS ({resp.status_code} -> {resolved_loc}).'
            if redirects
            else f'HTTP port 80 returned status {resp.status_code} without redirecting to HTTPS.'
        ),
    }


def _is_weak_cipher(cipher_info: dict[str, Any] | None) -> bool:
    """Return True if negotiated cipher uses weak algorithms or under-128-bit keys."""
    if not cipher_info:
        return False
    name = str(cipher_info.get('name') or '').upper()
    bits = cipher_info.get('bits')
    if any(token in name for token in WEAK_CIPHER_TOKENS):
        return True
    if isinstance(bits, int) and 0 < bits < MIN_CIPHER_BITS:
        return True
    return False


def _evaluate_tls_details(tls_info: dict[str, Any]) -> tuple[str, str, int, list[str], list[str]]:
    """Evaluate TLS version, cipher strength, SAN coverage, and certificate expiry."""
    protocol = tls_info['protocol_version']
    days_remaining = tls_info['days_remaining']
    cipher_info = tls_info.get('cipher')
    san_domains = list(tls_info.get('san_domains') or [])

    findings: list[str] = [
        f"Negotiated TLS protocol: {protocol}.",
    ]
    issue_keys: list[str] = []
    if cipher_info:
        findings.append(
            f"Negotiated cipher suite: {cipher_info.get('name', 'Unknown')} ({cipher_info.get('bits', 0)}-bit)."
        )
    if tls_info.get('issuer'):
        issuer_org = tls_info['issuer'].get('organizationName') or tls_info['issuer'].get('commonName') or 'Unknown'
        findings.append(f"Certificate issuer: {issuer_org}.")
    if san_domains:
        preview = ', '.join(san_domains[:5])
        suffix = f' (+{len(san_domains) - 5} more)' if len(san_domains) > 5 else ''
        findings.append(f'Certificate SAN domains: {preview}{suffix}.')
    if days_remaining is not None:
        findings.append(f"Certificate expires on {tls_info['not_after']} ({days_remaining} days remaining).")

    if protocol not in SECURE_TLS_VERSIONS:
        findings.append(f"Deprecated or weak TLS protocol detected ({protocol}); TLS 1.2 or TLS 1.3 is required.")
        issue_keys.append('tls_deprecated_protocol')
        return 'FAIL', 'High', 20, findings, issue_keys

    if _is_weak_cipher(cipher_info):
        c_name = cipher_info.get('name', 'Unknown') if cipher_info else 'Unknown'
        c_bits = cipher_info.get('bits', 0) if cipher_info else 0
        findings.append(
            f'Weak TLS cipher suite negotiated ({c_name}, {c_bits}-bit); disable RC4/DES/3DES and ciphers under 128 bits.'
        )
        issue_keys.append('tls_deprecated_protocol')
        return 'FAIL', 'High', 20, findings, issue_keys

    if days_remaining is not None and days_remaining < 0:
        findings.append('TLS certificate is expired.')
        issue_keys.append('tls_cert_expired')
        return 'FAIL', 'High', 20, findings, issue_keys

    if days_remaining is not None and days_remaining < 30:
        findings.append(f"Certificate expires in under 30 days ({days_remaining} days left).")
        issue_keys.append('tls_cert_expiring_soon')
        return 'WARN', 'Medium', 10, findings, issue_keys

    return 'PASS', 'Info', 0, findings, issue_keys


def run_audit(
    target_url: str,
    initial_response: Any,
    budget: RequestBudget,
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Run Module 1 (TLS / SSL Audit) on the target URL."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'TLS / SSL Audit')
    owasp_category = knowledge.get('owasp_category', 'A04:2025 - Cryptographic Failures')
    default_remediation = list(knowledge.get('remediation', []))

    parsed = urllib.parse.urlsplit(target_url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ''
    port = parsed.port or (443 if scheme == 'https' else 80)
    redirect_chain = list(getattr(initial_response, '_ws_redirect_chain', []) or [])

    emit_log(log, 'info', f'Inspecting transport scheme {scheme}:// on {host}:{port}')

    if scheme == 'https':
        emit_log(log, 'info', f'Performing TLS handshake and certificate verification on {host}:{port}')
        try:
            tls_info = _inspect_tls_endpoint(host, port)
        except ssl.SSLCertVerificationError as exc:
            emit_log(log, 'error', f'Certificate verification failed for {host}:{port}')
            return build_result(
                module_id=MODULE_ID,
                module_name=module_name,
                status='FAIL',
                severity='High',
                score_deduction=20,
                owasp_category=owasp_category,
                summary='HTTPS TLS certificate verification failed.',
                findings=[f'TLS certificate trust/verification failed for {host}:{port}: {exc}'],
                remediation=default_remediation,
                evidence={
                    'scheme': scheme,
                    'host': host,
                    'port': port,
                    'tls_error': str(exc),
                    'redirect_chain': redirect_chain,
                    'issue_keys': normalize_issue_keys(MODULE_ID, ['tls_cert_untrusted']),
                },
            )
        except (ssl.SSLError, OSError) as exc:
            emit_log(log, 'error', f'TLS handshake failed for {host}:{port}')
            return build_result(
                module_id=MODULE_ID,
                module_name=module_name,
                status='FAIL',
                severity='High',
                score_deduction=20,
                owasp_category=owasp_category,
                summary='Unable to establish a valid TLS handshake with the HTTPS endpoint.',
                findings=[f'TLS connection failed for {host}:{port}: {exc}'],
                remediation=default_remediation,
                evidence={
                    'scheme': scheme,
                    'host': host,
                    'port': port,
                    'tls_error': str(exc),
                    'redirect_chain': redirect_chain,
                    'issue_keys': normalize_issue_keys(MODULE_ID, ['tls_cert_untrusted']),
                },
            )

        status, severity, deduction, findings, issue_keys = _evaluate_tls_details(tls_info)
        emit_log(log, 'info', f'Checking whether http://{host}/ redirects to HTTPS')
        redirect_check = _check_http_to_https_redirect(host, budget)
        findings.append(redirect_check['detail'])
        if redirect_check.get('redirects_to_https') is False:
            issue_keys.append('tls_no_https_redirect')
            emit_log(log, 'warn', f'HTTP port 80 on {host} did not redirect to HTTPS')

        summary_map = {
            'PASS': f'Valid {tls_info["protocol_version"]} configuration with trusted certificate.',
            'WARN': 'TLS certificate is nearing expiration (< 30 days remaining).',
            'FAIL': 'TLS configuration failed security requirements (expired cert or deprecated protocol).',
        }
        remediation = [] if status == 'PASS' else default_remediation

        return build_result(
            module_id=MODULE_ID,
            module_name=module_name,
            status=status,
            severity=severity,
            score_deduction=deduction,
            owasp_category=owasp_category,
            summary=summary_map[status],
            findings=findings,
            remediation=remediation,
            evidence={
                'scheme': scheme,
                'host': host,
                'port': port,
                'tls': tls_info,
                'http_redirect_check': redirect_check,
                'redirect_chain': redirect_chain,
                'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
            },
        )

    # Target starts with http://
    if _is_loopback_host(host):
        headers = getattr(initial_response, 'headers', {}) if initial_response is not None else {}
        has_hsts, hsts_val = _has_valid_hsts(headers)
        if has_hsts:
            emit_log(log, 'warn', 'Loopback target runs over HTTP while HSTS header is pre-configured')
            return build_result(
                module_id=MODULE_ID,
                module_name=module_name,
                status='WARN',
                severity='Low',
                score_deduction=5,
                owasp_category=owasp_category,
                summary='Localhost development server runs over HTTP; HSTS header is configured for production HTTPS deployment.',
                findings=[
                    'Target uses http:// on a loopback address (localhost / 127.0.0.1).',
                    f'Strict-Transport-Security header is already configured ({hsts_val}) for production reverse-proxy TLS termination.',
                ],
                remediation=[
                    'Deploy behind an HTTPS reverse proxy (Nginx, Caddy, or cloud load balancer) with TLS 1.2/1.3 in production.',
                ],
                evidence={
                    'scheme': scheme,
                    'host': host,
                    'is_loopback': True,
                    'hsts_present': True,
                    'hsts_value': hsts_val,
                    'issue_keys': normalize_issue_keys(MODULE_ID, ['tls_dev_http']),
                },
            )

        emit_log(log, 'error', 'Plaintext HTTP detected without TLS or HSTS enforcement')
        return build_result(
            module_id=MODULE_ID,
            module_name=module_name,
            status='FAIL',
            severity='High',
            score_deduction=20,
            owasp_category=owasp_category,
            summary='Target serves traffic over unencrypted HTTP without HTTPS enforcement.',
            findings=[
                f'Target URL {target_url} operates over plaintext HTTP without TLS encryption.',
                'No Strict-Transport-Security (HSTS) header is configured on the response.',
            ],
            remediation=default_remediation,
            evidence={
                'scheme': scheme,
                'host': host,
                'is_loopback': True,
                'hsts_present': False,
                'issue_keys': normalize_issue_keys(MODULE_ID, ['tls_no_https']),
            },
        )

    # Non-localhost domain over http:// — check if it redirects cleanly to https://
    emit_log(log, 'info', 'Testing whether non-loopback HTTP target redirects to HTTPS')
    redirected_https_url: str | None = None
    if initial_response is not None and str(getattr(initial_response, 'url', '')).lower().startswith('https://'):
        redirected_https_url = str(initial_response.url)
    elif budget.remaining > 0:
        try:
            probe = safe_request('GET', target_url, budget, follow_redirects=False)
            loc = probe.headers.get('Location', '')
            resolved = urllib.parse.urljoin(target_url, loc) if loc else ''
            if probe.status_code in {301, 302, 303, 307, 308} and resolved.lower().startswith('https://'):
                redirected_https_url = resolved
        except SafeRequestError:
            redirected_https_url = None

    if redirected_https_url:
        https_parsed = urllib.parse.urlsplit(redirected_https_url)
        https_host = https_parsed.hostname or host
        https_port = https_parsed.port or 443
        emit_log(log, 'info', f'Inspecting redirected HTTPS endpoint {https_host}:{https_port}')
        try:
            tls_info = _inspect_tls_endpoint(https_host, https_port)
        except (ssl.SSLCertVerificationError, ssl.SSLError, OSError) as exc:
            emit_log(log, 'error', f'Redirected HTTPS endpoint TLS handshake failed for {https_host}')
            return build_result(
                module_id=MODULE_ID,
                module_name=module_name,
                status='FAIL',
                severity='High',
                score_deduction=20,
                owasp_category=owasp_category,
                summary='HTTP redirected to HTTPS, but the HTTPS TLS certificate or handshake failed.',
                findings=[
                    f'HTTP redirected cleanly to {redirected_https_url}.',
                    f'TLS inspection on {https_host}:{https_port} failed: {exc}',
                ],
                remediation=default_remediation,
                evidence={
                    'scheme': scheme,
                    'redirected_to': redirected_https_url,
                    'tls_error': str(exc),
                    'issue_keys': normalize_issue_keys(MODULE_ID, ['tls_cert_untrusted']),
                },
            )

        status, severity, deduction, findings, issue_keys = _evaluate_tls_details(tls_info)
        findings.insert(0, f'Initial HTTP request redirected cleanly to {redirected_https_url}.')
        if status == 'PASS':
            status = 'WARN'
            severity = 'Low'
            deduction = 5
            findings.append('Initial target URL used http:// before redirecting; prefer linking directly to https://.')
            summary = 'HTTP redirects cleanly to valid HTTPS, though the submitted URL started over HTTP.'
            issue_keys.append('tls_no_https')
        else:
            summary = 'HTTP redirects to HTTPS, but TLS certificate or protocol issues were found.'

        return build_result(
            module_id=MODULE_ID,
            module_name=module_name,
            status=status,
            severity=severity,
            score_deduction=deduction,
            owasp_category=owasp_category,
            summary=summary,
            findings=findings,
            remediation=default_remediation,
            evidence={
                'scheme': scheme,
                'redirected_to': redirected_https_url,
                'tls': tls_info,
                'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
            },
        )

    emit_log(log, 'error', f'{host} served plaintext HTTP with no HTTPS redirect')
    return build_result(
        module_id=MODULE_ID,
        module_name=module_name,
        status='FAIL',
        severity='High',
        score_deduction=20,
        owasp_category=owasp_category,
        summary='Target serves plaintext HTTP and does not redirect to HTTPS.',
        findings=[
            f'Target URL {target_url} uses unencrypted HTTP without redirecting to HTTPS.',
            'Traffic, credentials, and session cookies can be intercepted or modified in transit.',
        ],
        remediation=default_remediation,
        evidence={
            'scheme': scheme,
            'host': host,
            'is_loopback': False,
            'redirected_to': None,
            'issue_keys': normalize_issue_keys(MODULE_ID, ['tls_no_https', 'tls_no_https_redirect']),
        },
    )
