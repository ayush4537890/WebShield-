"""Module 4: CORS policy and risky HTTP methods (OPTIONS) audit."""

from __future__ import annotations

from typing import Any

from scanner import build_result, get_module_knowledge
from scanner.events import LogCallback, emit_log
from scanner.issue_keys import normalize_issue_keys
from scanner.validator import RequestBudget, SafeRequestError, safe_request

MODULE_ID = '04_cors_methods'
AUDIT_ORIGIN = 'https://untrusted-audit-check.example'
RISKY_METHODS = ('PUT', 'DELETE', 'TRACE', 'CONNECT')


def _get_header_ci(headers: Any, name: str) -> str:
    """Retrieve a response header value case-insensitively."""
    target = name.lower()
    for key, value in dict(headers or {}).items():
        if str(key).lower() == target:
            return str(value).strip()
    return ''


def run_audit(
    target_url: str,
    initial_response: Any,  # noqa: ARG001 - consistent module interface
    budget: RequestBudget,
    *,
    log: LogCallback | None = None,
) -> dict[str, Any]:
    """Check Access-Control-Allow-* CORS posture and risky methods advertised by OPTIONS."""
    knowledge = get_module_knowledge(MODULE_ID)
    module_name = knowledge.get('module_name', 'CORS & HTTP Methods')
    owasp_category = knowledge.get('owasp_category', 'A02:2025 - Security Misconfiguration')
    default_remediation = list(knowledge.get('remediation', []))

    findings: list[str] = []
    issue_keys: list[str] = []
    evidence: dict[str, Any] = {'audit_origin': AUDIT_ORIGIN}

    permissive_cors = False
    critical_cors = False
    risky_methods_found: list[str] = []

    # 1. Safe CORS check
    emit_log(log, 'info', f'Probing CORS response with untrusted Origin: {AUDIT_ORIGIN}')
    try:
        cors_resp = safe_request(
            'GET',
            target_url,
            budget,
            headers={'Origin': AUDIT_ORIGIN},
        )
        acao = _get_header_ci(cors_resp.headers, 'Access-Control-Allow-Origin')
        acac = _get_header_ci(cors_resp.headers, 'Access-Control-Allow-Credentials')
        evidence['cors'] = {
            'access_control_allow_origin': acao or None,
            'access_control_allow_credentials': acac or None,
        }

        creds_true = acac.lower() == 'true'
        if acao == AUDIT_ORIGIN and creds_true:
            critical_cors = True
            permissive_cors = True
            issue_keys.append('cors_reflected_credentials')
            findings.append(
                f'Critical CORS flaw: arbitrary Origin "{AUDIT_ORIGIN}" is reflected alongside Access-Control-Allow-Credentials: true.'
            )
        elif acao == AUDIT_ORIGIN:
            permissive_cors = True
            issue_keys.append('cors_wildcard')
            findings.append(
                f'Permissive CORS policy: arbitrary Origin "{AUDIT_ORIGIN}" is reflected in Access-Control-Allow-Origin.'
            )
        elif acao == '*':
            permissive_cors = True
            if creds_true:
                critical_cors = True
                issue_keys.append('cors_reflected_credentials')
                findings.append(
                    'Permissive CORS wildcard Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true.'
                )
            else:
                issue_keys.append('cors_wildcard')
                findings.append('Wildcard CORS header Access-Control-Allow-Origin: * allows any third-party origin to read responses.')
        elif acao:
            findings.append(f'CORS header restricts allowed origin to "{acao}".')
        else:
            findings.append('No permissive Access-Control-Allow-Origin header returned for untrusted origin.')
    except SafeRequestError as exc:
        evidence['cors_error'] = str(exc)
        findings.append(f'CORS probe did not complete: {exc}')

    # 2. Safe OPTIONS check
    emit_log(log, 'info', 'Sending safe OPTIONS request to inspect advertised HTTP methods')
    try:
        opt_resp = safe_request('OPTIONS', target_url, budget)
        allow_hdr = _get_header_ci(opt_resp.headers, 'Allow')
        acam_hdr = _get_header_ci(opt_resp.headers, 'Access-Control-Allow-Methods')
        raw_methods = ','.join(filter(None, [allow_hdr, acam_hdr]))
        advertised = sorted({tok.strip().upper() for tok in raw_methods.split(',') if tok.strip()})
        risky_methods_found = [m for m in RISKY_METHODS if m in advertised]

        evidence['options'] = {
            'status_code': opt_resp.status_code,
            'allow': allow_hdr or None,
            'access_control_allow_methods': acam_hdr or None,
            'advertised_methods': advertised,
            'risky_methods': risky_methods_found,
        }

        if risky_methods_found:
            issue_keys.append('methods_risky')
            findings.append(
                f'OPTIONS response advertises risky HTTP method(s): {", ".join(risky_methods_found)}.'
            )
            emit_log(log, 'warn', f'OPTIONS advertised risky HTTP method(s): {", ".join(risky_methods_found)}')
        elif advertised:
            findings.append(f'Allowed HTTP methods are restricted to safe set: {", ".join(advertised)}.')
        else:
            findings.append(f'OPTIONS returned HTTP {opt_resp.status_code} with no risky methods advertised.')
    except SafeRequestError as exc:
        evidence['options_error'] = str(exc)
        findings.append(f'OPTIONS probe did not complete: {exc}')

    if critical_cors or (permissive_cors and risky_methods_found):
        status = 'FAIL'
        severity = 'High'
        deduction = 20
        summary = 'High-risk CORS policy and/or combined CORS + risky HTTP method exposure detected.'
        remediation = default_remediation
    elif permissive_cors or risky_methods_found:
        status = 'WARN'
        severity = 'Medium'
        deduction = 10
        summary = 'Overly permissive CORS header or risky HTTP methods detected.'
        remediation = default_remediation
    else:
        status = 'PASS'
        severity = 'Info'
        deduction = 0
        summary = 'CORS configuration and allowed HTTP methods adhere to least-privilege defaults.'
        remediation = []

    evidence['issue_keys'] = normalize_issue_keys(MODULE_ID, issue_keys)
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
        evidence=evidence,
    )
