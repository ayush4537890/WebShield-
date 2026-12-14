"""Module 2: HTTP security headers presence and directive-quality audit."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget

MODULE_ID = '02_http_headers'

SAFE_REFERRER_POLICIES = {
    'no-referrer',
    'no-referrer-when-downgrade',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
}


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Build a lowercase-keyed header dictionary from requests or mock dict headers."""
    return {str(k).lower(): str(v).strip() for k, v in dict(headers or {}).items()}


def run_audit(
    target_url: str,
    initial_response: Any,
    budget: RequestBudget,  # noqa: ARG001 - consistent module interface
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Inspect 6 essential HTTP security headers and evaluate their values."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'HTTP Security Headers')
    owasp_category = knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration')
    header_rules = knowledge.get('headers', {})

    headers = _normalize_headers(getattr(initial_response, 'headers', {}))
    final_url = str(getattr(initial_response, 'url', target_url) or target_url)
    is_https = urllib.parse.urlsplit(final_url).scheme.lower() == 'https'

    emit_log(log, 'info', 'Inspecting Content-Security-Policy, HSTS, and framing headers')

    missing: list[str] = []
    weak: list[str] = []
    findings: list[str] = []
    remediation: list[str] = []
    issue_keys: list[str] = []
    evidence_headers: dict[str, dict[str, Any]] = {}

    # 1. Content-Security-Policy
    csp = headers.get('content-security-policy')
    if not csp:
        missing.append('Content-Security-Policy')
        issue_keys.append('hdr_csp')
        findings.append('Missing Content-Security-Policy (CSP) header.')
        remediation.append(header_rules.get('Content-Security-Policy', {}).get('guidance', 'Define a strict Content-Security-Policy header.'))
        evidence_headers['Content-Security-Policy'] = {'present': False, 'status': 'missing'}
    else:
        csp_issues = []
        csp_tips = []
        csp_lower = csp.lower()
        if "'unsafe-inline'" in csp_lower:
            csp_issues.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_lower:
            csp_issues.append("'unsafe-eval'")
        if re.search(r'(?:^|[\s;:])\*(?:$|[\s;])', csp_lower):
            csp_issues.append("wildcard '*'")
        if re.search(r'(?:default-src|script-src)[^;]*\bdata:', csp_lower):
            csp_issues.append("data: in script/default-src")
        if 'default-src' not in csp_lower and 'script-src' not in csp_lower:
            csp_issues.append("missing script-src / default-src")
        if 'object-src' not in csp_lower and "'none'" not in csp_lower:
            csp_tips.append("add object-src 'none'")
        if 'base-uri' not in csp_lower:
            csp_tips.append("add base-uri 'self'")

        if csp_issues:
            weak.append('Content-Security-Policy')
            issue_keys.append('hdr_csp')
            findings.append(f"Content-Security-Policy is present but uses weak directives ({', '.join(csp_issues)}).")
            remediation.append(header_rules.get('Content-Security-Policy', {}).get('guidance', 'Remove unsafe-inline, unsafe-eval, data:, and wildcard * from CSP.'))
            evidence_headers['Content-Security-Policy'] = {'present': True, 'value': csp, 'status': 'weak', 'issues': csp_issues, 'hardening_tips': csp_tips}
        else:
            findings.append(f'Content-Security-Policy configured: {csp}')
            evidence_headers['Content-Security-Policy'] = {'present': True, 'value': csp, 'status': 'ok', 'hardening_tips': csp_tips}

    # 2. Strict-Transport-Security
    hsts = headers.get('strict-transport-security')
    if not hsts:
        missing.append('Strict-Transport-Security')
        issue_keys.append('hdr_hsts')
        context_note = '' if is_https else ' (Note: browsers only enforce HSTS when received over HTTPS.)'
        findings.append(f'Missing Strict-Transport-Security (HSTS) header.{context_note}')
        remediation.append(header_rules.get('Strict-Transport-Security', {}).get('guidance', 'Enable HSTS with max-age >= 15552000.'))
        evidence_headers['Strict-Transport-Security'] = {'present': False, 'status': 'missing', 'https_context': is_https}
    else:
        match = re.search(r'max-age\s*=\s*(\d+)', hsts, re.IGNORECASE)
        max_age = int(match.group(1)) if match else 0
        min_age = int(header_rules.get('Strict-Transport-Security', {}).get('min_max_age', 15552000))
        if not match or max_age < min_age:
            weak.append('Strict-Transport-Security')
            issue_keys.append('hdr_hsts')
            findings.append(f'Strict-Transport-Security max-age ({max_age}s) is below recommended 15552000s (6 months).')
            remediation.append(header_rules.get('Strict-Transport-Security', {}).get('guidance', 'Increase HSTS max-age to at least 15552000 seconds.'))
            evidence_headers['Strict-Transport-Security'] = {'present': True, 'value': hsts, 'max_age': max_age, 'status': 'weak'}
        else:
            if is_https:
                findings.append(f'Strict-Transport-Security configured cleanly (max-age={max_age}).')
            else:
                findings.append(f'Strict-Transport-Security configured (max-age={max_age}); active once served via HTTPS.')
            evidence_headers['Strict-Transport-Security'] = {'present': True, 'value': hsts, 'max_age': max_age, 'status': 'ok', 'https_context': is_https}

    # 3. X-Frame-Options (or CSP frame-ancestors)
    xfo = headers.get('x-frame-options')
    has_csp_frame_ancestors = bool(csp and re.search(r'\bframe-ancestors\b', csp, re.IGNORECASE))
    if not xfo and not has_csp_frame_ancestors:
        missing.append('X-Frame-Options')
        issue_keys.append('hdr_xfo')
        findings.append('Missing X-Frame-Options header (and no CSP frame-ancestors directive found).')
        remediation.append(header_rules.get('X-Frame-Options', {}).get('guidance', 'Set X-Frame-Options to DENY or SAMEORIGIN.'))
        evidence_headers['X-Frame-Options'] = {'present': False, 'status': 'missing'}
    elif xfo:
        if xfo.upper() not in {'DENY', 'SAMEORIGIN'}:
            weak.append('X-Frame-Options')
            issue_keys.append('hdr_xfo')
            findings.append(f'X-Frame-Options has unexpected value "{xfo}"; expected DENY or SAMEORIGIN.')
            remediation.append(header_rules.get('X-Frame-Options', {}).get('guidance', 'Set X-Frame-Options to DENY or SAMEORIGIN.'))
            evidence_headers['X-Frame-Options'] = {'present': True, 'value': xfo, 'status': 'weak'}
        else:
            findings.append(f'X-Frame-Options configured: {xfo.upper()}.')
            evidence_headers['X-Frame-Options'] = {'present': True, 'value': xfo, 'status': 'ok'}
    else:
        findings.append('Clickjacking protection provided via CSP frame-ancestors directive.')
        evidence_headers['X-Frame-Options'] = {'present': False, 'covered_by_csp_frame_ancestors': True, 'status': 'ok'}

    emit_log(log, 'info', 'Evaluating X-Content-Type-Options, Referrer-Policy, and Permissions-Policy')

    # 4. X-Content-Type-Options
    xcto = headers.get('x-content-type-options')
    if not xcto:
        missing.append('X-Content-Type-Options')
        issue_keys.append('hdr_xcto')
        findings.append('Missing X-Content-Type-Options header.')
        remediation.append(header_rules.get('X-Content-Type-Options', {}).get('guidance', 'Set X-Content-Type-Options: nosniff.'))
        evidence_headers['X-Content-Type-Options'] = {'present': False, 'status': 'missing'}
    elif xcto.lower() != 'nosniff':
        weak.append('X-Content-Type-Options')
        issue_keys.append('hdr_xcto')
        findings.append(f'X-Content-Type-Options has value "{xcto}" instead of "nosniff".')
        remediation.append(header_rules.get('X-Content-Type-Options', {}).get('guidance', 'Set X-Content-Type-Options: nosniff.'))
        evidence_headers['X-Content-Type-Options'] = {'present': True, 'value': xcto, 'status': 'weak'}
    else:
        findings.append('X-Content-Type-Options configured: nosniff.')
        evidence_headers['X-Content-Type-Options'] = {'present': True, 'value': xcto, 'status': 'ok'}

    # 5. Referrer-Policy
    ref_pol = headers.get('referrer-policy')
    if not ref_pol:
        missing.append('Referrer-Policy')
        issue_keys.append('hdr_referrer')
        findings.append('Missing Referrer-Policy header.')
        remediation.append(header_rules.get('Referrer-Policy', {}).get('guidance', 'Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer.'))
        evidence_headers['Referrer-Policy'] = {'present': False, 'status': 'missing'}
    else:
        tokens = [t.strip().lower() for t in ref_pol.split(',') if t.strip()]
        effective = tokens[-1] if tokens else ''
        if effective not in SAFE_REFERRER_POLICIES:
            weak.append('Referrer-Policy')
            issue_keys.append('hdr_referrer')
            findings.append(f'Referrer-Policy "{ref_pol}" may leak sensitive URL or origin details.')
            remediation.append(header_rules.get('Referrer-Policy', {}).get('guidance', 'Use strict-origin-when-cross-origin, no-referrer, or same-origin.'))
            evidence_headers['Referrer-Policy'] = {'present': True, 'value': ref_pol, 'status': 'weak'}
        else:
            findings.append(f'Referrer-Policy configured: {ref_pol}.')
            evidence_headers['Referrer-Policy'] = {'present': True, 'value': ref_pol, 'status': 'ok'}

    # 6. Permissions-Policy
    perm_pol = headers.get('permissions-policy')
    if not perm_pol:
        missing.append('Permissions-Policy')
        issue_keys.append('hdr_permissions')
        findings.append('Missing Permissions-Policy header.')
        remediation.append(header_rules.get('Permissions-Policy', {}).get('guidance', 'Define a Permissions-Policy header restricting unused browser features.'))
        evidence_headers['Permissions-Policy'] = {'present': False, 'status': 'missing'}
    else:
        findings.append(f'Permissions-Policy configured: {perm_pol}.')
        evidence_headers['Permissions-Policy'] = {'present': True, 'value': perm_pol, 'status': 'ok'}

    missing_count = len(missing)
    weak_count = len(weak)

    if missing_count == 0 and weak_count == 0:
        status = 'PASS'
        severity = 'Info'
        deduction = 0
        summary = 'All 6 essential HTTP security headers are present and properly configured.'
        emit_log(log, 'info', 'All 6 essential security headers passed directive checks')
    elif missing_count >= 3:
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = f'{missing_count} of 6 essential security headers are missing.'
        emit_log(log, 'warn', f'Flagged {missing_count} missing and {weak_count} weak header(s)')
    else:
        status = 'WARN'
        severity = 'Medium'
        deduction = 10
        summary = f'Detected {missing_count} missing and {weak_count} weak security header configuration(s).'
        emit_log(log, 'warn', f'Flagged {missing_count} missing and {weak_count} weak header(s)')

    return build_result(
        module_id=MODULE_ID,
        module_name=module_name,
        status=status,
        severity=severity,
        score_deduction=deduction,
        owasp_category=owasp_category,
        summary=summary,
        findings=findings,
        remediation=remediation,
        evidence={
            'missing_headers': missing,
            'weak_headers': weak,
            'headers': evidence_headers,
            'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
        },
    )
