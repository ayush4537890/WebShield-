"""Module 3: Multi-Set-Cookie extraction and HttpOnly/Secure/SameSite flag audit."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget

MODULE_ID = '03_cookie_security'
DEFAULT_SESSION_KEYWORDS = ('session', 'sessionid', 'session_id', 'sid', 'token', 'auth', 'jwt')


def extract_set_cookie_headers(response: Any) -> list[str]:
    """Extract all Set-Cookie header values without breaking on Expires= dates containing commas."""
    if response is None:
        return []

    raw = getattr(response, 'raw', None)
    raw_headers = getattr(raw, 'headers', None) if raw is not None else None
    if raw_headers is not None and hasattr(raw_headers, 'getlist'):
        cookies = list(raw_headers.getlist('Set-Cookie'))
        if cookies:
            return [str(c).strip() for c in cookies if str(c).strip()]

    resp_headers = getattr(response, 'headers', None)
    if resp_headers is not None:
        if hasattr(resp_headers, 'getlist'):
            cookies = list(resp_headers.getlist('Set-Cookie'))
            if cookies:
                return [str(c).strip() for c in cookies if str(c).strip()]

        for key, value in dict(resp_headers).items():
            if str(key).lower() == 'set-cookie' and str(value).strip():
                # Fallback split ONLY on commas immediately preceding a new <cookie_name>= pair
                parts = re.split(r',\s*(?=[A-Za-z0-9!#$%&\'*+.^_`|~-]+=)', str(value).strip())
                return [part.strip() for part in parts if part.strip()]

    return []


def _parse_cookie(raw_cookie: str, session_keywords: tuple[str, ...]) -> dict[str, Any]:
    """Parse cookie name and security flags from a single Set-Cookie header value."""
    segments = [seg.strip() for seg in raw_cookie.split(';') if seg.strip()]
    name_value = segments[0] if segments else ''
    cookie_name = name_value.split('=', 1)[0].strip() if '=' in name_value else name_value

    has_httponly = False
    has_secure = False
    samesite_val: str | None = None

    for attr in segments[1:]:
        lowered = attr.lower()
        if lowered == 'httponly':
            has_httponly = True
        elif lowered == 'secure':
            has_secure = True
        elif lowered.startswith('samesite='):
            samesite_val = attr.split('=', 1)[1].strip()

    is_session_like = any(kw in cookie_name.lower() for kw in session_keywords)
    return {
        'name': cookie_name or '<unnamed>',
        'httponly': has_httponly,
        'secure': has_secure,
        'samesite': samesite_val,
        'is_session_like': is_session_like,
    }


def run_audit(
    target_url: str,
    initial_response: Any,
    budget: RequestBudget,  # noqa: ARG001 - consistent module interface
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Audit all Set-Cookie headers for HttpOnly, Secure, and SameSite protections."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'Cookie Security Flags')
    owasp_category = knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration')
    default_remediation = list(knowledge.get('remediation', []))
    session_keywords = tuple(knowledge.get('session_keywords', DEFAULT_SESSION_KEYWORDS))

    final_url = str(getattr(initial_response, 'url', target_url) or target_url)
    is_http = urllib.parse.urlsplit(final_url).scheme.lower() == 'http'

    emit_log(log, 'info', 'Extracting Set-Cookie response headers for attribute analysis')
    raw_cookies = extract_set_cookie_headers(initial_response)
    if not raw_cookies:
        emit_log(log, 'info', 'No Set-Cookie headers emitted on initial response')
        return build_result(
            module_id=MODULE_ID,
            module_name=module_name,
            status='PASS',
            severity='Info',
            score_deduction=0,
            owasp_category=owasp_category,
            summary='No cookies issued on initial response; no cookie exposure detected.',
            findings=['No cookies issued on initial response; no cookie exposure detected.'],
            remediation=[],
            evidence={'cookies': [], 'issue_keys': []},
        )

    parsed_cookies = [_parse_cookie(raw, session_keywords) for raw in raw_cookies]
    emit_log(log, 'info', f'Evaluating HttpOnly, Secure, and SameSite flags across {len(parsed_cookies)} cookie(s)')
    findings: list[str] = []
    issue_keys: list[str] = []
    missing_httponly_or_secure = False
    high_risk_session_cookie = False
    samesite_issue_only = False

    for cookie in parsed_cookies:
        issues: list[str] = []
        if not cookie['httponly']:
            issues.append('missing HttpOnly')
            missing_httponly_or_secure = True
            issue_keys.append('cookie_httponly')
        if not cookie['secure']:
            if is_http:
                issues.append('missing Secure (note: target is currently served over HTTP/localhost)')
            else:
                issues.append('missing Secure')
            missing_httponly_or_secure = True
            issue_keys.append('cookie_secure')

        samesite = cookie['samesite']
        if not samesite:
            issues.append('missing SameSite')
            samesite_issue_only = True
            issue_keys.append('cookie_samesite')
        elif samesite.lower() == 'none' and not cookie['secure']:
            issues.append('SameSite=None without Secure (rejected or unsafe in browsers)')
            samesite_issue_only = True
            issue_keys.append('cookie_samesite')
        elif samesite.lower() not in {'strict', 'lax', 'none'}:
            issues.append(f'unrecognized SameSite={samesite}')
            samesite_issue_only = True
            issue_keys.append('cookie_samesite')

        if cookie['is_session_like'] and (not cookie['httponly'] and not cookie['secure']):
            high_risk_session_cookie = True

        if issues:
            findings.append(f'Cookie "{cookie["name"]}" is vulnerable: {", ".join(issues)}.')
        else:
            findings.append(
                f'Cookie "{cookie["name"]}" sets HttpOnly, Secure, and SameSite={cookie["samesite"]}.'
            )

    if high_risk_session_cookie:
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = 'Session-like cookie lacks both HttpOnly and Secure flags.'
        remediation = default_remediation
    elif missing_httponly_or_secure:
        status = 'FAIL'
        severity = 'Medium'
        deduction = 10
        summary = 'One or more cookies are missing HttpOnly or Secure attributes.'
        remediation = default_remediation
    elif samesite_issue_only:
        status = 'WARN'
        severity = 'Low'
        deduction = 5
        summary = 'Cookies set HttpOnly and Secure, but SameSite attribute is missing or unsafe.'
        remediation = [
            'Set SameSite=Lax or SameSite=Strict on cookies (use SameSite=None only with Secure).',
        ]
    else:
        status = 'PASS'
        severity = 'Info'
        deduction = 0
        summary = f'All {len(parsed_cookies)} cookie(s) enforce HttpOnly, Secure, and SameSite attributes.'
        remediation = []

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
            'cookies': parsed_cookies,
            'cookie_count': len(parsed_cookies),
            'issue_keys': normalize_issue_keys(MODULE_ID, issue_keys),
        },
    )
